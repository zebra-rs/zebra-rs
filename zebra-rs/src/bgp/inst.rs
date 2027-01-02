use super::peer::{BgpTop, Event, PeerBfdConfig, fsm};
use super::peer_map::PeerMap;
use super::route::LocalRib;
use super::shard::BgpShard;
use super::{BGP_PORT, BgpAttrStore};
use crate::bgp::peer::accept;
use crate::bgp::tracing::{Direction, PacketKind};
use crate::bgp::{InOut, peer};
use crate::config::{
    Args, ConfigChannel, ConfigOp, ConfigRequest, DisplayRequest, ShowChannel, path_from_command,
};
use crate::context::{ProtoContext, Task};
use crate::policy::com_list::CommunityListMap;
use crate::policy::{self, PolicyRxChannel};
use crate::rib::api::{FdbEntry, RibRx};
use crate::{
    bgp_bfd_trace, bgp_fsm_trace, bgp_label_trace, bgp_packet_trace, bgp_srv6_trace, bgp_vpn_trace,
    bgp_vrf_trace,
};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{Ipv4Addr, SocketAddr};
use tokio::net::TcpStream;
use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};

/// Map a `/clear/bgp[/<afi>]/neighbor[/soft[/in|out]]` path (from
/// zebra-bgp-clear.yang) to the (AFI/SAFI filter, op) pair the BGP
/// runtime understands. The AFI segment is optional — the AFI-less
/// `clear bgp <peer-or-all>` form returns `None` for the filter,
/// meaning every AFI/SAFI. Returns None for unrecognised paths.
fn parse_clear_bgp_path(
    path: &str,
) -> Option<(
    Option<(bgp_packet::Afi, bgp_packet::Safi)>,
    peer::BgpClearOp,
)> {
    use bgp_packet::{Afi, Safi};
    use peer::BgpClearOp;

    let rest = path.strip_prefix("/clear/bgp/")?;
    let (afi_safi, tail) = if rest == "neighbor" || rest.starts_with("neighbor/") {
        (None, rest)
    } else {
        let (afi_str, tail) = rest.split_once('/')?;
        let pair = match afi_str {
            "ipv4" => (Afi::Ip, Safi::Unicast),
            "ipv6" => (Afi::Ip6, Safi::Unicast),
            "vpnv4" => (Afi::Ip, Safi::MplsVpn),
            "evpn" => (Afi::L2vpn, Safi::Evpn),
            _ => return None,
        };
        (Some(pair), tail)
    };
    let op = match tail {
        "neighbor" => BgpClearOp::Hard,
        "neighbor/soft" => BgpClearOp::SoftBoth,
        "neighbor/soft/in" => BgpClearOp::SoftIn,
        "neighbor/soft/out" => BgpClearOp::SoftOut,
        _ => return None,
    };
    Some((afi_safi, op))
}

/// Tier 1b sync backpressure: park the IPv4 sync cursor once this many
/// UPDATE messages are queued (not yet written) toward a peer, so a slow
/// socket can't let a large session-up dump outrun it and grow memory
/// unboundedly. At ~max-packet UPDATEs this caps in-flight bytes at a
/// few hundred KB. Re-polled every `SYNC_PARK_MS` while parked.
/// Overridable via `ZEBRA_BGP_SYNC_EGRESS_HIGH` (default 64).
fn sync_egress_high_water() -> usize {
    use std::sync::OnceLock;
    static W: OnceLock<usize> = OnceLock::new();
    *W.get_or_init(|| {
        std::env::var("ZEBRA_BGP_SYNC_EGRESS_HIGH")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(64)
    })
}
const SYNC_PARK_MS: u64 = 20;

#[derive(Debug)]
pub enum Message {
    Event(usize, Event),
    Accept(TcpStream, SocketAddr),
    /// Adv-debounce timer expired for an IPv4-unicast update-group:
    /// drain the group's pending cache, encode one UPDATE per attr
    /// bucket, and ship to each member with split-horizon pruning.
    FlushUpdateGroupIpv4(super::update_group::UpdateGroupId),
    FlushUpdateGroupIpv6(super::update_group::UpdateGroupId),
    /// A blocking-pool worker finished an update-group flush
    /// (sharding plan Phase A.2): merge the counter deltas, release
    /// the group's in-flight latch, replay withdraws parked during
    /// the flight, and re-run the flush if the debounce timer fired
    /// while the job was out.
    FlushDoneIpv4(
        super::update_group::UpdateGroupId,
        super::update_group::UpdateGroupCounters,
    ),
    FlushDoneIpv6(
        super::update_group::UpdateGroupId,
        super::update_group::UpdateGroupCounters,
    ),
    /// BGP Link-State (RFC 9552) objects produced by the local IS-IS task
    /// and pushed over the IS-IS→BGP channel. `add` are originated into the
    /// `bgp_ls` Loc-RIB; `withdraw` are removed. The IS-IS producer diffs
    /// against its own last-advertised set and sends only deltas, so this
    /// carries exactly the change for one trigger.
    BgpLs {
        add: Vec<(bgp_packet::BgpLsNlri, bgp_packet::BgpLsAttr)>,
        withdraw: Vec<bgp_packet::BgpLsNlri>,
    },
    /// A session/association change reported by the in-process MUP
    /// controller (`src/mup_c/`), which the BGP task spawns when
    /// `router bgp mup-c enabled true` is committed and hands
    /// `self.tx`. Recorded in [`Bgp::mup_c_view`] for `show bgp
    /// mup-c`; MUP route origination from these lands in a
    /// follow-up. Mirrors the IS-IS `BgpLs` producer seam.
    MupC(crate::mup_c::inst::MupCEvent),
    /// A BMP target task reports that its session to the monitoring
    /// station opened or closed ([`super::bmp::BmpNotice`]).
    Bmp(super::bmp::BmpNotice),
    /// BMP: an egress task that holds IPv4 unicast Adj-RIBs-Out says what
    /// changed in them, or answers the dump of a station's session
    /// ([`super::bmp::egress::SentNote`]).
    BmpSent(super::bmp::egress::SentNote),
    /// `router bgp port <0-65535>` changed: close the BGP listen
    /// sockets and reopen them on the (new) configured port — or leave
    /// them closed when the port is 0. Sent by the config callback
    /// because the rebind is async (`Bgp::listen`) while callbacks are
    /// sync; handled directly in [`Bgp::event_loop`], which awaits
    /// [`Bgp::relisten`].
    Relisten,
    /// An Ethernet Segment's startup hold (`ethernet-segment <name>
    /// df-election startup-delay`) elapsed: put its ES routes back on the
    /// wire and re-run DF election for the VPWS services on it. Sent by the
    /// timer [`Bgp::es_arm_hold`] spawns. `until` is the deadline that timer
    /// was armed for — the identity of the hold, so a wake-up for a hold that
    /// has since been cleared or re-armed is discarded rather than ending one
    /// it does not own.
    EsHoldExpired {
        name: String,
        until: std::time::Instant,
    },
    /// A session without End-of-RIB may count by now as one that has
    /// delivered its routes (`network … wait-for`).
    NetworksWake {
        due: std::time::Instant,
    },
    /// A timed EVPN duplicate-address freeze elapsed (`dup-addr-detection
    /// freeze <secs>`): release the address and re-run its routes. Sent by
    /// the timer [`super::evpn_dad::EvpnDad::arm`] keeps; `until` is the
    /// deadline it was armed for, so a wake-up already on its way when the
    /// freeze was cleared or re-detected is discarded.
    EvpnDadRecover {
        key: super::evpn_dad::DadKey,
        until: std::time::Instant,
    },
    /// RFC 9722: a segment's carving instant (or its skew-adjusted lead) has
    /// arrived. `at` is the deadline this wake-up was armed for — the identity
    /// of the carve, so a wake-up for one that has since been superseded by a
    /// later announcement is discarded rather than carving against it.
    EsCarveDue {
        esi: [u8; 10],
        at: std::time::Instant,
    },
}

pub type Callback = fn(&mut Bgp, Args, ConfigOp) -> Option<()>;
pub type PCallback = fn(&mut CommunityListMap, Args, ConfigOp) -> Option<()>;
pub type ShowCallback = fn(&Bgp, Args, bool) -> std::result::Result<String, std::fmt::Error>;

/// Insert (or refresh) the `peer_index` row claiming `addr` for
/// `vrf`. Warns and overrides when a different VRF already owned
/// the address — matches FRR behaviour for the same conflict.
pub(crate) fn peer_index_register(
    index: &mut BTreeMap<std::net::IpAddr, String>,
    vrf: String,
    addr: std::net::IpAddr,
) {
    if let Some(prev) = index.insert(addr, vrf.clone())
        && prev != vrf
    {
        tracing::warn!(
            peer = %addr,
            old_vrf = %prev,
            new_vrf = %vrf,
            "bgp: peer address claimed by multiple VRFs; most recent wins",
        );
    }
}

/// Inverse of [`peer_index_register`]: drop the `peer_index` row for
/// `addr` only when it is still claimed by `vrf`. The guard avoids a
/// stale RemovePeer for `vrfA` clobbering a fresh claim `vrfB` made on
/// the same address after a move — the most-recent-writer semantics of
/// `peer_index_register` win.
pub(crate) fn peer_index_unregister(
    index: &mut BTreeMap<std::net::IpAddr, String>,
    vrf: &str,
    addr: std::net::IpAddr,
) {
    if index.get(&addr).is_some_and(|owner| owner == vrf) {
        index.remove(&addr);
    }
}

/// Drop the forwarding attributes a VRF route carries from the path it was
/// learned on, before this PE originates it into the VPN under its own RD:
/// the Prefix-SID (the SRv6 L3 Service SID of the PE that advertised it)
/// and the BGP Encapsulation (RFC 9012) and Router's MAC (RFC 9135)
/// extended communities. They tell a receiver how to tunnel and to whom,
/// and on an `inter-as-hybrid` re-export of an imported route they describe
/// the PE it was imported from: a receiver would track that PE's SID or
/// tunnel to its VTEP instead of using this PE's label. The export attaches
/// this PE's own afterwards: an SRv6 VRF's SID (`srv6_export_nexthop`), a
/// symmetric-IRB Type-5's Router's MAC and VXLAN encapsulation
/// (`Bgp::evpn_originate_type5`).
pub(crate) fn clear_learned_forwarding_attrs(attr: &mut bgp_packet::BgpAttr) {
    attr.prefix_sid = None;
    if let Some(ecom) = attr.ecom.as_mut() {
        ecom.0
            .retain(|v| !(v.high_type == 0x03 && v.low_type == 0x0c) && !v.is_router_mac());
        if ecom.0.is_empty() {
            attr.ecom = None;
        }
    }
}

/// Append `export_rts` to `attr.ecom` as Route-Target extended
/// communities (RFC 4360 §4.1 — subtype `0x02`). RTs share the
/// 6-octet on-wire encoding with RDs; the `From<RouteDistinguisher>`
/// impl picks the right high_type (Two-Octet-AS vs IPv4) but
/// leaves `low_type = 0`, so this helper sets it to `0x02` to mark
/// each entry as RT. Returns `attr` unchanged when the export-RT
/// set is empty.
pub(crate) fn tag_attr_with_export_rts(
    mut attr: bgp_packet::BgpAttr,
    export_rts: &std::collections::BTreeSet<bgp_packet::RouteDistinguisher>,
) -> bgp_packet::BgpAttr {
    use bgp_packet::ExtCommunityValue;

    if export_rts.is_empty() {
        return attr;
    }
    let mut ecom = attr.ecom.take().unwrap_or_default();
    for rt in export_rts {
        let mut val: ExtCommunityValue = (*rt).into();
        // RFC 4360 §4 — Route Target sub-type. The `From<RD>` impl
        // sets `high_type` per ASN-vs-IPv4 RD but leaves the
        // sub-type at the default 0; flipping it here is what
        // distinguishes RT from Route-Origin (sub-type 0x03).
        val.low_type = 0x02;
        ecom.0.insert(val);
    }
    attr.ecom = Some(ecom);
    attr
}

/// Build a BGP Prefix-SID attribute carrying one SRv6 L3 Service TLV
/// (RFC 9252 §2) for a per-VRF End.DT46 service `sid`. The full SID is
/// in the TLV (transposition length 0 — no label transposition), with
/// an optional SID Structure sub-sub-TLV derived from the locator when
/// known. This is the attribute an `encapsulation srv6` VRF attaches to
/// every VPNv4 / VPNv6 route it originates.
/// Precomputed advertise-time SRv6 data for the global IPv6 unicast
/// table, derived from the resolved locator + the allocated End.DT6 SID.
/// Held on [`Bgp`] and borrowed into [`super::peer::BgpTop`] so the
/// egress path (`route_update_ipv6`) can stamp locally-originated routes
/// with the Prefix-SID + locator next-hop without re-deriving it per
/// route. `None` whenever `segment-routing srv6 ipv6-unicast` is off or
/// the locator is unresolved.
#[derive(Debug, Clone)]
pub struct Srv6Ipv6Export {
    /// BGP Prefix-SID attribute (SRv6 L3 Service TLV, End.DT6 SID).
    pub prefix_sid: bgp_packet::PrefixSid,
    /// PE locator next-hop advertised alongside the SID (the remote PE
    /// H.Encaps to this address, then the local End.DT6 decaps into the
    /// main table).
    pub nexthop: std::net::Ipv6Addr,
}

/// The label a local VRF's own VPN row leaks into a sibling VRF with:
/// the one its transposed SRv6 SID needs to be put back together (RFC
/// 9252 §4), else 0 — a local leak carries no MPLS transport, so it has
/// no use for an MPLS service label.
pub(super) fn local_leak_label(
    attr: &bgp_packet::BgpAttr,
    label: Option<bgp_packet::Label>,
) -> u32 {
    if attr
        .prefix_sid
        .as_ref()
        .is_some_and(|ps| ps.has_transposed_sid())
    {
        label.map(|l| l.label).unwrap_or(0)
    } else {
        0
    }
}

/// What [`Bgp::srv6_export_nexthop`] gives an SRv6 VRF's exported route
/// besides its Prefix-SID: the next-hop and the NLRI label.
#[derive(Debug, Clone, Copy)]
pub struct Srv6VpnExport {
    /// The PE's locator node address.
    pub nexthop: std::net::Ipv6Addr,
    /// The VPNv4 / VPNv6 (and EVPN Type-5) NLRI label: the transposed
    /// Function, or Implicit NULL.
    pub label: u32,
}

impl Srv6VpnExport {
    pub fn label_obj(&self) -> bgp_packet::Label {
        bgp_packet::Label {
            label: self.label,
            exp: 0,
            bos: true,
        }
    }
}

pub(super) fn srv6_l3_service_prefix_sid(
    sid: std::net::Ipv6Addr,
    structure: Option<crate::rib::SidStructure>,
    behavior: u16,
) -> bgp_packet::PrefixSid {
    let structure = structure.map(|s| bgp_packet::Srv6SidStructure {
        locator_block_len: s.lb_bits,
        locator_node_len: s.ln_bits,
        function_len: s.fun_bits,
        argument_len: s.arg_bits,
        transposition_len: 0,
        transposition_offset: 0,
    });
    bgp_packet::PrefixSid {
        tlvs: vec![bgp_packet::PrefixSidTlv::Srv6L3Service(
            bgp_packet::Srv6ServiceTlv {
                sids: vec![bgp_packet::Srv6SidInfo::new(sid, 0, behavior, structure)],
                ..Default::default()
            },
        )],
    }
}

/// The label of an SRv6 VPN route whose SID is not transposed: Implicit
/// NULL (RFC 9252 §5.1, §5.2).
pub(super) const SRV6_VPN_WHOLE_SID_LABEL: u32 = 3;

/// The Prefix-SID and the NLRI label of a VPNv4 / VPNv6 route served by
/// the SRv6 L3 Service `sid` (RFC 9252 §5). With `transpose`, and a SID
/// structure whose Function fits the 20-bit Label Value, the Function
/// moves into the label and the SID carries the locator alone (RFC 9252
/// §4): the label then names the service, the way FRR and the vendor
/// stacks send it. Otherwise the SID goes whole and the label is
/// Implicit NULL. A Function that would leave the label a reserved value
/// (below 16) is never transposed.
pub(super) fn srv6_l3_vpn_service(
    sid: std::net::Ipv6Addr,
    structure: Option<crate::rib::SidStructure>,
    behavior: u16,
    transpose: bool,
) -> (bgp_packet::PrefixSid, u32) {
    if transpose && let Some((info, label)) = srv6_transposed_sid(sid, structure, behavior) {
        let ps = bgp_packet::PrefixSid {
            tlvs: vec![bgp_packet::PrefixSidTlv::Srv6L3Service(
                bgp_packet::Srv6ServiceTlv {
                    sids: vec![info],
                    ..Default::default()
                },
            )],
        };
        return (ps, label);
    }
    (
        srv6_l3_service_prefix_sid(sid, structure, behavior),
        SRV6_VPN_WHOLE_SID_LABEL,
    )
}

/// The SID Information of `sid` with its Function moved out (RFC 9252
/// §4), and the 20-bit Label Value that carries the Function high-order.
/// `None` when the SID cannot be transposed: no SID structure, a
/// Function wider than the Label Value, or a label that would be a
/// reserved value (below 16).
fn srv6_transposed_sid(
    sid: std::net::Ipv6Addr,
    structure: Option<crate::rib::SidStructure>,
    behavior: u16,
) -> Option<(bgp_packet::Srv6SidInfo, u32)> {
    let s = structure?;
    let (bare, label) = bgp_packet::srv6_sid_transpose(
        sid,
        s.lb_bits + s.ln_bits,
        s.fun_bits,
        bgp_packet::SRV6_TRANSPOSITION_LABEL_BITS,
    )?;
    if label < 16 {
        return None;
    }
    let st = bgp_packet::Srv6SidStructure {
        locator_block_len: s.lb_bits,
        locator_node_len: s.ln_bits,
        function_len: s.fun_bits,
        argument_len: s.arg_bits,
        transposition_len: s.fun_bits,
        transposition_offset: s.lb_bits + s.ln_bits,
    };
    Some((
        bgp_packet::Srv6SidInfo::new(bare, 0, behavior, Some(st)),
        label,
    ))
}

/// The Prefix-SID of an EVPN route served by the SRv6 L2 Service `sid`
/// (RFC 9252 §6), and the route's 24-bit label field when the SID is
/// transposed: the Function's 20-bit Label Value in the high-order bits,
/// where FRR and the vendor stacks read it (Label1 of a Type-1 or
/// Type-2, the PMSI Tunnel label of a Type-3). `None` for the label when
/// the SID goes whole. Callers supply Implicit NULL for A-D and MAC/IP
/// routes or zero for ingress replication.
pub(super) fn srv6_l2_evpn_service(
    sid: std::net::Ipv6Addr,
    structure: Option<crate::rib::SidStructure>,
    behavior: u16,
    transpose: bool,
) -> (bgp_packet::PrefixSid, Option<u32>) {
    if transpose && let Some((info, label)) = srv6_transposed_sid(sid, structure, behavior) {
        let ps = bgp_packet::PrefixSid {
            tlvs: vec![bgp_packet::PrefixSidTlv::Srv6L2Service(
                bgp_packet::Srv6ServiceTlv {
                    sids: vec![info],
                    ..Default::default()
                },
            )],
        };
        return (ps, Some(label << 4));
    }
    (srv6_l2_service_prefix_sid(sid, structure, behavior), None)
}

/// Build an SRv6 **L2** Service Prefix-SID (RFC 9252 §6) carrying a single
/// service SID — used for the EVPN `End.DT2M` SID on a Type-3 IMET route.
/// Mirrors [`srv6_l3_service_prefix_sid`] but emits the L2 Service TLV.
pub(super) fn srv6_l2_service_prefix_sid(
    sid: std::net::Ipv6Addr,
    structure: Option<crate::rib::SidStructure>,
    behavior: u16,
) -> bgp_packet::PrefixSid {
    let structure = structure.map(|s| bgp_packet::Srv6SidStructure {
        locator_block_len: s.lb_bits,
        locator_node_len: s.ln_bits,
        function_len: s.fun_bits,
        argument_len: s.arg_bits,
        transposition_len: 0,
        transposition_offset: 0,
    });
    bgp_packet::PrefixSid {
        tlvs: vec![bgp_packet::PrefixSidTlv::Srv6L2Service(
            bgp_packet::Srv6ServiceTlv {
                sids: vec![bgp_packet::Srv6SidInfo::new(sid, 0, behavior, structure)],
                ..Default::default()
            },
        )],
    }
}

/// Walk `vrf_index` and return every VRF name whose
/// IPv4 import RTs for `source` ([`RibKnownVrf::import_rts`]) intersect
/// the route's Route-Target extended
/// communities in `ecom`. RTs on the wire are distinguished from
/// other extended communities by the (`high_type`, `low_type`)
/// pair — RFC 4360 §4.1 puts the sub-type at `low_type = 0x02`.
/// Routes with no RT extcomms match no VRF; routes with RTs that
/// no configured VRF imports match no VRF either (and the global
/// VPNv4 row sits in `shard.v4vpn` unimported).
pub(crate) fn matching_import_vrfs(
    vrf_index: &BTreeMap<String, RibKnownVrf>,
    source: super::vrf::ImportSource,
    ecom: &Option<bgp_packet::ExtCommunity>,
) -> Vec<String> {
    let route_rts = route_rts_from_ecom(ecom);
    if route_rts.is_empty() {
        return Vec::new();
    }
    vrf_index
        .iter()
        .filter(|(_, info)| {
            !info
                .import_rts(bgp_packet::Afi::Ip, source)
                .is_disjoint(&route_rts)
        })
        .map(|(name, _)| name.clone())
        .collect()
}

/// VPNv6 counterpart of [`matching_import_vrfs`] — intersects against
/// each VRF's IPv6 import RTs instead of the IPv4 ones.
pub(crate) fn matching_import_vrfs_v6(
    vrf_index: &BTreeMap<String, RibKnownVrf>,
    source: super::vrf::ImportSource,
    ecom: &Option<bgp_packet::ExtCommunity>,
) -> Vec<String> {
    let route_rts = route_rts_from_ecom(ecom);
    if route_rts.is_empty() {
        return Vec::new();
    }
    vrf_index
        .iter()
        .filter(|(_, info)| {
            !info
                .import_rts(bgp_packet::Afi::Ip6, source)
                .is_disjoint(&route_rts)
        })
        .map(|(name, _)| name.clone())
        .collect()
}

/// MUP (SAFI 85) counterpart of [`matching_import_vrfs`] — intersects
/// against each VRF's `mup_import_rts` (the top-level `vrf <name> mup
/// route-target import` set). Drives the display-only mirror of
/// peer-learned MUP best-paths into per-VRF tasks for
/// `show bgp vrf <name> mup`.
pub(crate) fn matching_import_vrfs_mup(
    vrf_index: &BTreeMap<String, RibKnownVrf>,
    ecom: &Option<bgp_packet::ExtCommunity>,
) -> Vec<String> {
    let route_rts = route_rts_from_ecom(ecom);
    if route_rts.is_empty() {
        return Vec::new();
    }
    vrf_index
        .iter()
        .filter(|(_, info)| !info.mup_import_rts.is_disjoint(&route_rts))
        .map(|(name, _)| name.clone())
        .collect()
}

/// The set of per-VRF tasks a MUP best-path should be mirrored into: the
/// RT-importing VRFs ([`matching_import_vrfs_mup`]) plus the originating
/// VRF `origin_vrf` when set. The originating VRF (the one whose `rd`
/// equals the route's RD) is included **regardless of route-targets** —
/// a route is always shown in the VRF that originated it, even with no
/// import/export configured, mirroring VPNv4/v6 where a VRF owns the
/// routes it originates. The receive path passes `origin_vrf = None`
/// (a peer-learned route has no local originating VRF).
pub(crate) fn mup_dispatch_targets(
    vrf_index: &BTreeMap<String, RibKnownVrf>,
    ecom: &Option<bgp_packet::ExtCommunity>,
    origin_vrf: Option<&str>,
) -> Vec<String> {
    let mut targets = matching_import_vrfs_mup(vrf_index, ecom);
    if let Some(origin) = origin_vrf
        && !targets.iter().any(|n| n == origin)
    {
        targets.push(origin.to_string());
    }
    targets
}

/// Build the config-derived MUP segment catalog: one entry per VRF whose
/// `afi-safi mup segment` declares it an interwork or direct segment AND
/// whose kernel table is known (`rib_known_vrfs` — the table id is what the
/// `dataplane gtp` reconcilers scope matches and decap targets by, so an
/// entry without one is unusable; it appears when `VrfAdd` lands). A
/// `segment direct` without `mup-ext-comm` is skipped — nothing can
/// correlate to it. Pure so the catalog rules are unit-testable without a
/// `Bgp` (the [`mup_dispatch_targets`] pattern).
pub(crate) fn mup_segment_catalog_from(
    vrfs: &BTreeMap<String, super::vrf_config::BgpVrfConfig>,
    known: &BTreeMap<String, RibKnownVrf>,
) -> super::vrf_config::MupSegmentCatalog {
    use super::vrf_config::{MupDirectEntry, MupInterworkEntry, MupSegmentMode};
    let mut catalog = super::vrf_config::MupSegmentCatalog::default();
    for (name, cfg) in vrfs {
        let Some(mode) = cfg.mobile_uplane.segment else {
            continue;
        };
        let Some(kernel) = known.get(name) else {
            continue;
        };
        match mode {
            MupSegmentMode::Interwork => {
                // The GTP-side routing context: the named
                // `lookup-network-instance` VRF when set (the
                // split/GTP-gateway shape — the declaring VRF advertises
                // the downlink entry point while GTP-U rides a separate
                // N3 VRF), else the declaring VRF itself. The entry is
                // only usable once the context's kernel table is known.
                let context = match &cfg.mobile_uplane.interwork_lookup_ni {
                    Some(ni) => known.get(ni),
                    None => Some(kernel),
                };
                let Some(context) = context else {
                    continue;
                };
                catalog.interwork.push(MupInterworkEntry {
                    vrf: name.clone(),
                    table_id: context.table_id,
                    prefix: cfg.mobile_uplane.interwork_prefix,
                });
            }
            MupSegmentMode::Direct => {
                let Some(id) = cfg.mobile_uplane.mup_ext_comm else {
                    continue;
                };
                catalog.direct.push(MupDirectEntry {
                    vrf: name.clone(),
                    table_id: kernel.table_id,
                    segment_id: id.val,
                });
            }
        }
    }
    catalog
}

/// Extract the route-target set a route carries: every extended
/// community with RT sub-type (`low_type == 0x02`), reinterpreted as a
/// `RouteDistinguisher` (RT and RD share the on-wire 6-octet shape).
pub(super) fn route_rts_from_ecom(
    ecom: &Option<bgp_packet::ExtCommunity>,
) -> std::collections::BTreeSet<bgp_packet::RouteDistinguisher> {
    let Some(ecom) = ecom else {
        return std::collections::BTreeSet::new();
    };
    ecom.0
        .iter()
        .filter(|v| v.low_type == 0x02)
        .map(|v| {
            use bgp_packet::RouteDistinguisherType;
            // high_type 0x00 = Two-Octet AS, 0x01 = IPv4, 0x02 =
            // Four-Octet AS (RFC 5668). Each carries the same
            // 6-octet value layout as the matching RD type, so map
            // them across directly: `RouteDistinguisher`'s Eq/Ord
            // include `typ`, and the configured RTs come from
            // `RouteDistinguisher::from_str`, so a mismatched `typ`
            // here would make a 4-byte-AS RT silently fail to
            // intersect the identical configured RT. Future/unknown
            // high_types keep the historical ASN default.
            let typ = match v.high_type {
                0x01 => RouteDistinguisherType::IP,
                0x02 => RouteDistinguisherType::ASN4,
                _ => RouteDistinguisherType::ASN,
            };
            let mut rd = bgp_packet::RouteDistinguisher::new(typ);
            rd.val = v.val;
            rd
        })
        .collect()
}

/// Compute the fan-out target VRFs for a VPNv4 route: every VRF
/// [`matching_import_vrfs`] returns, minus `skip_vrf`. The skip
/// excludes the VRF a locally-exported route originated from, so a
/// VRF whose import-RT set overlaps its own export-RTs (e.g.
/// `rt both 1:1`) doesn't re-import the route it just exported.
/// `None` on the remote-VPNv4 ingress path (no originating local
/// VRF).
pub(crate) fn import_targets(
    vrf_index: &BTreeMap<String, RibKnownVrf>,
    source: super::vrf::ImportSource,
    ecom: &Option<bgp_packet::ExtCommunity>,
    skip_vrf: Option<&str>,
) -> Vec<String> {
    matching_import_vrfs(vrf_index, source, ecom)
        .into_iter()
        .filter(|name| Some(name.as_str()) != skip_vrf)
        .collect()
}

/// Review finding #24: whether a route with `attr`'s RTs was imported under
/// the `old` import RTs and is under the `new` ones.
fn import_rt_matches(
    old: &std::collections::BTreeSet<bgp_packet::RouteDistinguisher>,
    new: &std::collections::BTreeSet<bgp_packet::RouteDistinguisher>,
    attr: &bgp_packet::BgpAttr,
) -> (bool, bool) {
    let route_rts = route_rts_from_ecom(&attr.ecom);
    (!old.is_disjoint(&route_rts), !new.is_disjoint(&route_rts))
}

/// VPNv6 counterpart of [`import_targets`].
pub(crate) fn import_targets_v6(
    vrf_index: &BTreeMap<String, RibKnownVrf>,
    source: super::vrf::ImportSource,
    ecom: &Option<bgp_packet::ExtCommunity>,
    skip_vrf: Option<&str>,
) -> Vec<String> {
    matching_import_vrfs_v6(vrf_index, source, ecom)
        .into_iter()
        .filter(|name| Some(name.as_str()) != skip_vrf)
        .collect()
}

/// Inter-AS Option AB: does the route's RT fall in the import set of any
/// `inter-as-hybrid` VRF? Such a received route is propagated by that
/// VRF's re-export (an `Originated` row with next-hop-self), and itself
/// only reflected from iBGP to iBGP peers, so the
/// receive path marks it [`super::route::BgpRib::vrf_transit_only`] and
/// the advertise path suppresses the transparent relay — otherwise the
/// same prefix would reach a peer under several RDs and thrash the
/// prefix-keyed VRF import.
pub(crate) fn rt_imported_by_hybrid_vrf_v4(
    vrf_index: &BTreeMap<String, RibKnownVrf>,
    ecom: &Option<bgp_packet::ExtCommunity>,
) -> bool {
    let route_rts = route_rts_from_ecom(ecom);
    !route_rts.is_empty()
        && vrf_index
            .values()
            .any(|info| info.inter_as_hybrid && !info.import_rts_v4.is_disjoint(&route_rts))
}

/// VPNv6 counterpart of [`rt_imported_by_hybrid_vrf_v4`].
pub(crate) fn rt_imported_by_hybrid_vrf_v6(
    vrf_index: &BTreeMap<String, RibKnownVrf>,
    ecom: &Option<bgp_packet::ExtCommunity>,
) -> bool {
    let route_rts = route_rts_from_ecom(ecom);
    !route_rts.is_empty()
        && vrf_index
            .values()
            .any(|info| info.inter_as_hybrid && !info.import_rts_v6.is_disjoint(&route_rts))
}

type RouteTargets = std::collections::BTreeSet<bgp_packet::RouteDistinguisher>;

impl RibKnownVrf {
    /// The route targets that import a `source` route into this VRF.
    pub fn import_rts(
        &self,
        afi: bgp_packet::Afi,
        source: super::vrf::ImportSource,
    ) -> &RouteTargets {
        let vpn = match afi {
            bgp_packet::Afi::Ip6 => &self.import_rts_v6,
            _ => &self.import_rts_v4,
        };
        Self::rts(source, vpn, &self.evpn_import_rts)
    }

    /// The route targets this VRF's exports into the `source` table carry.
    pub fn export_rts(
        &self,
        afi: bgp_packet::Afi,
        source: super::vrf::ImportSource,
    ) -> &RouteTargets {
        let vpn = match afi {
            bgp_packet::Afi::Ip6 => &self.export_rts_v6,
            _ => &self.export_rts_v4,
        };
        Self::rts(source, vpn, &self.evpn_export_rts)
    }

    fn rts<'a>(
        source: super::vrf::ImportSource,
        vpn: &'a RouteTargets,
        evpn: &'a RouteTargets,
    ) -> &'a RouteTargets {
        match source {
            super::vrf::ImportSource::Evpn if !evpn.is_empty() => evpn,
            _ => vpn,
        }
    }

    /// What this VRF adds to our RTC membership for `afi`. RFC 4684 does
    /// not say which SAFIs a route target is wanted for, so the EVPN ones
    /// are in it: a neighbor may filter its EVPN routes by it too.
    pub fn rtc_rts(
        &self,
        afi: bgp_packet::Afi,
    ) -> impl Iterator<Item = bgp_packet::RouteDistinguisher> + '_ {
        let vpn = self.import_rts(afi, super::vrf::ImportSource::Vpn);
        let evpn = self.import_rts(afi, super::vrf::ImportSource::Evpn);
        vpn.union(evpn).copied()
    }
}

/// What lost its SRv6 SID to the function a VRF is configured with
/// ([`Bgp::vrf_sids_release`]), and is to get another.
#[derive(Debug, Default)]
struct MovedSids {
    vrfs: Vec<String>,
    /// An EVPN VNI's End.DT2U or End.DT2M.
    l2: bool,
    /// The VPWS services.
    vpws: Vec<String>,
    /// The End.DT6 of the global IPv6 unicast table.
    ipv6_unicast: bool,
}

/// Kernel VRF master info as observed by `Bgp` via
/// `RibRx::VrfAdd` and the matching RT sets observed via
/// `RibRx::VrfRouteTargets`. Used by
/// [`Bgp::maybe_respawn_vrf_with_kernel_ctx`] to lift a placeholder
/// `ProtoContext` to a real
/// `ProtoContext::for_vrf(rib, table_id, name)`; the Export
/// pipeline reads `export_rts_v4`/`v6` and the Import pipeline
/// reads `import_rts_v4`/`v6`.
#[derive(Debug, Clone, Default)]
pub struct RibKnownVrf {
    pub table_id: u32,
    pub ifindex: u32,
    pub import_rts_v4: std::collections::BTreeSet<bgp_packet::RouteDistinguisher>,
    pub export_rts_v4: std::collections::BTreeSet<bgp_packet::RouteDistinguisher>,
    pub import_rts_v6: std::collections::BTreeSet<bgp_packet::RouteDistinguisher>,
    pub export_rts_v6: std::collections::BTreeSet<bgp_packet::RouteDistinguisher>,
    /// MUP (mup / SAFI 85) RT sets from the top-level
    /// `vrf <name> mup route-target {import,export}`. The
    /// export set tags the controller-originated ST routes; the import
    /// set is reserved for the MUP import dispatch follow-up.
    pub mup_import_rts: std::collections::BTreeSet<bgp_packet::RouteDistinguisher>,
    pub mup_export_rts: std::collections::BTreeSet<bgp_packet::RouteDistinguisher>,
    /// EVPN Type-5 RT sets from the top-level `vrf <name> evpn
    /// route-target {import,export}`, as configured. Read them through
    /// [`Self::import_rts`] and [`Self::export_rts`]: an empty one means
    /// the IPv4 / IPv6 set.
    pub evpn_import_rts: std::collections::BTreeSet<bgp_packet::RouteDistinguisher>,
    pub evpn_export_rts: std::collections::BTreeSet<bgp_packet::RouteDistinguisher>,
    /// Inter-AS Option AB: copied from the VRF's BGP config
    /// (`inter_as_hybrid`). Lets the shared VPNv4/VPNv6 receive path
    /// (which only borrows `rib_known_vrfs`, not the config map) tell
    /// whether a route's RT is imported by a hybrid VRF — and therefore
    /// must be propagated only via that VRF's re-export, not transparently
    /// relayed. See [`super::route::BgpRib::vrf_transit_only`].
    pub inter_as_hybrid: bool,
    /// The RIB has announced the VRF's deletion (`RibRx::VrfGoing`) and
    /// the deletion itself (`RibRx::VrfDel`, which takes the row away)
    /// has not followed yet. The row stays for what reads the route
    /// targets, but the VRF is not there any more for a task to be
    /// started in ([`Bgp::spawn_vrf_task`]).
    pub going: bool,
}

/// Process-global shard count, frozen once at BGP instance spawn by
/// [`init_shard_count`]. A `OnceLock` (not a per-call env read) so the value
/// the shard pool spawns with is the exact same one `egress_pool()`
/// (route.rs) reads when sizing itself — they must agree or shards + egress
/// workers oversubscribe the cores (the Phase E.2 invariant).
static SHARD_COUNT: std::sync::OnceLock<usize> = std::sync::OnceLock::new();

/// The `ZEBRA_BGP_SHARDS` environment variable (the pre-C.4 form, now the
/// fallback when the YANG `shards` leaf is unset). `None` if unset/invalid.
fn shard_count_env() -> Option<usize> {
    std::env::var("ZEBRA_BGP_SHARDS")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
}

/// Pure resolution policy (unit-tested): the YANG `router bgp sharding rib-sharding <n>`
/// leaf (C.4) wins over the env var, which wins over the default `1`. The
/// chosen value is clamped to `1..=64` (so `0` and out-of-range fold to the
/// nearest valid degree).
fn resolve_shard_count(config_shards: Option<usize>, env_shards: Option<usize>) -> usize {
    config_shards
        .or(env_shards)
        .map(|n| n.clamp(1, 64))
        .unwrap_or(1)
}

/// Freeze the shard count at instance spawn from the YANG `shards` leaf
/// (else `ZEBRA_BGP_SHARDS`, else `1`). Called once from `spawn_bgp` before
/// [`Bgp::new`] constructs the pool; the result is stored process-globally
/// so [`shard_count`] returns it everywhere (the shard pool and the egress
/// pool alike). Idempotent — `spawn_bgp` short-circuits a re-spawn, and the
/// first frozen value wins regardless.
pub fn init_shard_count(config_shards: Option<usize>) -> usize {
    let n = resolve_shard_count(config_shards, shard_count_env());
    let _ = SHARD_COUNT.set(n);
    let n = shard_count();
    let source = if config_shards.is_some() {
        "config"
    } else if shard_count_env().is_some() {
        "ZEBRA_BGP_SHARDS"
    } else {
        "default"
    };
    // Gated on the process-global `sharding` category rather than a
    // `BgpTracing`: this runs inside `spawn_bgp`, before `Bgp::new`
    // builds one. `spawn_bgp` seeds the global from the candidate
    // config first, so a `router bgp tracing sharding` in the same
    // commit is already visible here.
    if crate::bgp::tracing::trace_sharding() {
        if n > 1 {
            tracing::info!(
                proto = "bgp",
                category = "sharding",
                "BGP RIB sharding: {n} shards (from {source})"
            );
        } else {
            tracing::info!(
                proto = "bgp",
                category = "sharding",
                "BGP RIB sharding: 1 shard, synchronous (from {source})"
            );
        }
    }
    n
}

/// Number of parallel RIB shards (RIB sharding Phase C). Returns the value
/// frozen at spawn by [`init_shard_count`]; before any instance spawns
/// (unit tests / env-only paths) it falls back to `ZEBRA_BGP_SHARDS`, then
/// `1`. `1` keeps the synchronous single-shard path (BDD-safe); `> 1` fans
/// ingest out by prefix hash across that many worker threads. Startup-only —
/// live resharding is out of scope (the pool spawns in [`Bgp::new`] before
/// any route state). Always in `1..=64`.
pub fn shard_count() -> usize {
    SHARD_COUNT
        .get()
        .copied()
        .unwrap_or_else(|| resolve_shard_count(None, shard_count_env()))
}

/// A2 step ① — per-`req_id` barrier for in-flight `DumpV4` dumps. Each
/// session-up dump is fanned to the N pool shards (`broadcast_dump_v4`);
/// every `ShardOut::DumpDoneV4` decrements that request's outstanding-ack
/// count, and the last ack returns a [`DumpDoneSummaryV4`] so main can
/// record the dump's `adj_out` deltas + emit EoR (step ③/④). `req_id`s are
/// a monotonic counter (no wall-clock), so the sequence is deterministic.
#[derive(Default)]
struct DumpBarrierV4 {
    next_req_id: u64,
    inflight: std::collections::HashMap<u64, DumpStateV4>,
}

struct DumpStateV4 {
    /// The peer this dump targets (`Peer::ident`).
    ident: usize,
    /// Shard acks still outstanding — starts at N, hits 0 on completion.
    remaining: usize,
    /// UPDATEs enqueued so far, summed across shards (for the EoR log).
    sent: usize,
    /// The RFC 8950 extended next-hop the shards built the dump with.
    enhe: super::route::EnheNextHop,
}

/// Returned by [`DumpBarrierV4::ack`] on the final ack of a `req_id`.
struct DumpDoneSummaryV4 {
    ident: usize,
    sent: usize,
    enhe: super::route::EnheNextHop,
}

impl DumpBarrierV4 {
    /// Register a dump fanned to `n` shards for `ident`, built with extended
    /// next-hop `enhe`; returns its `req_id`. Called from
    /// `Bgp::broadcast_dump_v4` at session-up (N>1).
    fn start(&mut self, ident: usize, n: usize, enhe: super::route::EnheNextHop) -> u64 {
        let req_id = self.next_req_id;
        self.next_req_id += 1;
        self.inflight.insert(
            req_id,
            DumpStateV4 {
                ident,
                remaining: n,
                sent: 0,
                enhe,
            },
        );
        req_id
    }

    /// Record one shard's ack (`sent` UPDATEs). Returns `Some` summary on
    /// the last outstanding ack of `req_id`, else `None`. An ack for an
    /// unknown `req_id` (already completed, or never started) is ignored.
    fn ack(&mut self, req_id: u64, sent: usize) -> Option<DumpDoneSummaryV4> {
        let state = self.inflight.get_mut(&req_id)?;
        state.sent += sent;
        state.remaining = state.remaining.saturating_sub(1);
        if state.remaining > 0 {
            return None;
        }
        let state = self.inflight.remove(&req_id)?;
        Some(DumpDoneSummaryV4 {
            ident: state.ident,
            sent: state.sent,
            enhe: state.enhe,
        })
    }
}

/// RFC 9574 Optimized Ingress Replication role for the local speaker,
/// configured under `router bgp afi-safi evpn assisted-replication`.
/// Distinct from the on-wire [`bgp_packet::AssistedReplicationType`] the
/// codec uses: this is the operator-facing config knob and has no
/// `Reserved` value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AssistedReplicationRole {
    /// Regular NVE — plain ingress replication (RFC 7432). The default.
    #[default]
    None,
    /// AR-REPLICATOR — advertise a Replicator-AR IMET (tunnel type 0x0A,
    /// next hop = the configured AR-IP).
    Replicator,
    /// AR-LEAF — advertise a Regular-IR IMET flagged as AR-LEAF.
    Leaf,
}

/// Inclusive BUM P-tunnel mode advertised in the Type-3 IMET PMSI Tunnel
/// attribute, configured under `router bgp afi-safi evpn bum-tunnel-type`.
/// Ingress Replication (optionally optimized by Assisted Replication via
/// [`AssistedReplicationRole`]) is the default; the SR P2MP modes bind BUM
/// delivery to an RFC 9524 replication tree
/// (draft-ietf-bess-mvpn-evpn-sr-p2mp), with the local node as the tree Root.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EvpnBumTunnel {
    /// Ingress Replication (PMSI tunnel type 0x06, or Assisted Replication
    /// 0x0A per the AR role). The default.
    #[default]
    IngressReplication,
    /// SR-MPLS P2MP tree (PMSI tunnel type 0x0C).
    SrMplsP2mp,
    /// SRv6 P2MP tree (PMSI tunnel type 0x0D).
    SrV6P2mp,
}

/// Overlay encapsulation for EVPN's L2 services (Type-2 MAC/IP, Type-3
/// Inclusive Multicast), configured under `router bgp afi-safi evpn
/// encapsulation`. Type-5 (IP Prefix) is unaffected — it is an L3 service and
/// takes its encapsulation from the VRF's own `encapsulation` leaf.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EvpnEncap {
    /// VXLAN tunnels (RFC 8365) — the kernel bridge/VXLAN FDB data plane, and
    /// the default. The service identifier on the wire is the VNI, derived
    /// from the route target.
    #[default]
    Vxlan,
    /// SRv6 (RFC 9252) — a per-VNI `End.DT2U` SID on Type-2 and an `End.DT2M`
    /// SID on Type-3, carved from the BGP SRv6 locator.
    Srv6,
    /// MPLS (RFC 7432) — the base encapsulation: routes carry a per-EVI MPLS
    /// service label and the egress PE pops it into a bridge domain. The L2
    /// data plane is the cradle eBPF tee; the kernel has no MPLS-to-bridge
    /// action.
    Mpls,
}

impl EvpnEncap {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "vxlan" => Some(Self::Vxlan),
            "srv6" => Some(Self::Srv6),
            "mpls" => Some(Self::Mpls),
            _ => None,
        }
    }

    /// True when locally originated L2 routes carry an SRv6 L2 service SID.
    pub fn is_srv6(&self) -> bool {
        matches!(self, Self::Srv6)
    }

    /// True when locally originated L2 routes carry a VXLAN VNI.
    pub fn is_vxlan(&self) -> bool {
        matches!(self, Self::Vxlan)
    }

    /// True when locally originated L2 routes carry an MPLS service label.
    // Consumed by the Type-2/Type-3 originate path, which lands with the
    // label allocator; the config surface is separated out to keep the
    // encapsulation refactor reviewable on its own.
    #[allow(dead_code)]
    pub fn is_mpls(&self) -> bool {
        matches!(self, Self::Mpls)
    }
}

/// One EVPN Instance declared under `router bgp afi-safi evpn evi <id>`.
///
/// Only meaningful with `encapsulation mpls`: the VXLAN and SRv6 paths infer
/// the service identifier from a local VXLAN device's VNI, but an MPLS EVI has
/// no VNI to read, so the operator names the bridge and the EVI id explicitly.
/// The EVI id doubles as the bridge domain and as the low 24 bits of the
/// auto-derived RD (`<router-id>:<evi>`) and RT (`<as>:<evi>`), keeping it
/// interchangeable with a VNI everywhere else in the EVPN path.
#[derive(Debug, Clone, Default)]
pub struct EviConfig {
    /// Bridge interface whose L2 domain this EVI carries.
    pub bridge: Option<String>,
    /// MPLS service label advertised for this EVI, allocated from the BGP
    /// dynamic label block. `None` until the block arrives.
    // Filled in by the label allocator in the follow-up; declared here so the
    // EVI's shape is settled in one place.
    #[allow(dead_code)]
    pub label: Option<u32>,
}

/// What the RIB says of a route it delivers to `redistribute`: its cost,
/// its tag and its subtype (`Bgp::redist_origination`).
type RedistCost = (u32, u32, crate::rib::RibSubType);

/// A path of a VRF that its Type-5 is made of, and made of again when what it
/// is made with changes.
struct VrfType5 {
    attr: std::sync::Arc<bgp_packet::BgpAttr>,
    label: u32,
    via_ibgp: bool,
    /// The path is a local import, and goes over VXLAN or not at all.
    local_import: bool,
    /// What goes in the place of a local import while VXLAN is not there.
    other: Option<Box<VrfType5>>,
}

pub struct Bgp {
    pub asn: u32,
    /// Effective BGP Identifier — what OPENs, EVPN RDs and the show
    /// paths use. Derived: configured `global router-id` wins, else
    /// the RIB-derived value, else 0.0.0.0. Mutate via
    /// `refresh_router_id` (or `set_router_id` for the propagation
    /// side effects), never directly.
    pub router_id: Ipv4Addr,
    /// Operator-configured `router bgp global router-id`. Wins over
    /// the RIB-derived value; deleting it falls back (same
    /// configured-vs-derived split IS-IS uses for te-router-id).
    pub router_id_config: Option<Ipv4Addr>,
    /// Last RIB-derived router-id (`RibRx::RouterIdUpdate`), kept
    /// even while a configured identifier overrides it so a later
    /// `delete ... router-id` can fall back without waiting for the
    /// next RIB push.
    pub rib_router_id: Option<Ipv4Addr>,
    /// FRR-style `advertise-all-vni` knob under `router bgp afi-safi
    /// evpn`. When true, every locally-configured VXLAN VNI
    /// participates in EVPN advertisement: Type-2 (MAC/IP) routes
    /// from the kernel's bridge FDB and Type-3 (Inclusive Multicast)
    /// routes per local VTEP. Bridge -> VNI mapping is inferred from
    /// the kernel (each bridge's VXLAN slave supplies the VNI). RD =
    /// router-id:VNI; RT-import / RT-export = local-AS:VNI per
    /// RFC 8365 §5.1.2.
    ///
    /// Schema-only in the PR that introduced this — no consumer yet.
    /// The Rib::neighbors -> EvpnPrefix::MacIp pipeline that reads
    /// this lands separately.
    pub advertise_all_vni: bool,
    /// When true, attach the EVPN Multicast Flags Extended Community
    /// (RFC 9251 §6, IGMP + MLD proxy capability) to every locally
    /// originated Type-3 (IMET) route. Signals to peers that this PE
    /// performs IGMP/MLD proxying, so they may send selective (SMET)
    /// multicast toward it. Drives `evpn_originate_imet`; toggling it
    /// re-originates all IMET routes via `reoriginate_all_imet`.
    pub igmp_mld_proxy: bool,
    /// RFC 9572 §8: advertise BUM tunnel **segmentation** support by setting
    /// bit 8 of the Multicast Flags Extended Community on every originated
    /// Type-3 (IMET) route. Signals to peers / Regional Border Routers that
    /// this PE supports the RFC 9572 segmentation procedures. Drives
    /// `evpn_originate_imet`; toggling it re-originates all IMET routes via
    /// `reoriginate_all_imet`.
    pub segmentation: bool,
    /// MUP controller (`router bgp mup-c`) config, staged by
    /// the config callbacks and applied at `CommitEnd` by
    /// [`Self::apply_mup_c_commit_diff`].
    pub mup_c_config: crate::mup_c::inst::MupCConfig,
    /// Running MUP controller handle, or `None` when disabled. Dropping it
    /// aborts the controller task (the VRF-handle idiom).
    pub mup_c: Option<crate::mup_c::inst::MupCHandle>,
    /// Read-only snapshot of the controller's sessions / associations,
    /// fed by `Message::MupC` and rendered by `show bgp mup
    /// mup-c`.
    pub mup_c_view: crate::mup_c::inst::MupCView,
    /// Set by the MUP-C config callbacks when a `mup-c` leaf changed this
    /// commit; consumed (and cleared) at `CommitEnd` to decide whether to
    /// reconfigure a running controller.
    pub mup_c_dirty: bool,
    /// BGP Monitoring Protocol (`router bgp bmp`): the staged targets,
    /// the running ones, and what they are told about the Established
    /// sessions. Empty, and every tap a no-op, while no target is
    /// configured.
    pub bmp: super::bmp::Bmp,
    pub snmp: super::snmp::Snmp,
    /// VRF-first MUP Segment Discovery change-detection: keyed by VRF name →
    /// the last resolved segment inputs [`Bgp::reconcile_mup_segment`]
    /// dispatched to that VRF (RD, NLRI, End.DT46 SID, export RTs, and the
    /// Direct-segment ext-comm). The reconcile only re-dispatches a
    /// `MupSegmentOriginate` when this key changes, so a locator-driven SID
    /// change *or* a later RT / router-id / `mup-ext-comm` change refreshes the
    /// route while an unrelated commit doesn't churn a re-advertise. A VRF has
    /// at most one segment (its `segment` is direct XOR interwork).
    pub mup_segment_desired: BTreeMap<String, super::route::MupSegmentKey>,
    /// Last MUP segment catalog pushed to the per-VRF tasks
    /// ([`mup_segment_catalog_from`]) — the diff base for
    /// [`Self::push_mup_segment_catalog`], and the seed a freshly spawned
    /// task receives ([`Self::seed_mup_segment_catalog`]).
    pub mup_segment_catalog: super::vrf_config::MupSegmentCatalog,
    /// Local bridge FDB shadow keyed by `(vni, mac)`. Populated from
    /// every `RibRx::FdbAdd`, removed on `RibRx::FdbDel`. We need
    /// durable state (not just one-shot event handling) because the
    /// FDB events from `Rib::subscribe` / `fib_dump` race with the
    /// config commit that flips `advertise_all_vni` to true: at cold
    /// start, fib_dump's netlink walk almost always finishes before
    /// `config.load_config` does, so the FdbAdd messages arrive while
    /// the gate is still false and `evpn_originate_macip` drops them.
    /// With the shadow, the config callback can replay every cached
    /// entry on the false→true transition (and withdraw on true→false),
    /// so origination becomes deterministic regardless of which
    /// channel wins the boot race.
    pub local_fdb: super::local_fdb::LocalFdb,
    /// Local VXLAN VTEP shadow keyed by VNI, value = local VTEP IP
    /// (the VXLAN device's `IFLA_VXLAN_LOCAL` / `LOCAL6`). Populated
    /// from `RibRx::VxlanAdd`, removed on `RibRx::VxlanDel`. Drives
    /// Type-3 (Inclusive Multicast) origination — one IMET per VNI
    /// — and replays on `advertise_all_vni` / `router_id` transitions
    /// just like `local_fdb`.
    pub local_vxlans: BTreeMap<u32, std::net::IpAddr>,
    /// Which L2VPN EVIs each bridge port participates in, from
    /// `RibRx::L2PortEvis`. The RIB resolves it (only it knows what a
    /// bridge is); this is the mirror an Ethernet Segment's access port is
    /// looked up in to decide which per-EVI Type-1 A-D routes to originate
    /// (RFC 7432 §8.4). Absent means "no EVI", which is also what a port
    /// that left its bridge reports.
    pub l2_port_evis: BTreeMap<u32, std::collections::BTreeSet<u32>>,
    /// What the E-LAN DF tee last pushed to the cradle datapath per
    /// Ethernet Segment (`evpn_es_df_sync` diffs against it, RFC 7432
    /// §8.5 non-DF filter). Keyed by ESI.
    pub es_df_sent: BTreeMap<[u8; 10], super::ethernet_segment::EsTeeState>,
    /// The Ethernet Segment nexthop groups last teed to cradle per
    /// `(ESI, EVI)` (`evpn_es_nhg_sync` diffs against it, RFC 7432 §8.4).
    /// `(ESI, EVI)` → `(single_active, ordered members)`.
    pub es_nhg_sent: BTreeMap<([u8; 10], u32), (bool, Vec<crate::rib::EsNhgMember>, bool)>,
    /// The last diagnostic verdict reported for each single-active group —
    /// `(reason, members advertising a malformed role)`. Diffed separately
    /// from `es_nhg_sent` because a conflict can appear without the teed
    /// member list changing: a second PE claiming primary leaves the lowest
    /// address at slot 0 either way.
    #[allow(clippy::type_complexity)]
    /// The derived per-`(ESI, bridge domain)` view behind each single-active
    /// group: who contributed, what each advertised, how many copies of it
    /// we hold, and — carried forward rather than derived — the incumbent
    /// and a generation. See `docs/design/bgp-evpn-single-active-plan.md`
    /// §4.3.
    pub es_remote: BTreeMap<([u8; 10], u32), super::ethernet_segment::EsRemoteBd>,
    /// Forwarder-move counter per `(ESI, bridge domain)`, kept apart from
    /// `es_remote` so it survives the derived view being dropped — a group
    /// that momentarily disappears, or goes all-active and comes back, must
    /// not restart at zero. A number that can be reused is no use to the
    /// completion barrier this exists for. Bounded by the distinct segments
    /// and bridge domains this node has seen.
    pub es_gen: BTreeMap<([u8; 10], u32), super::ethernet_segment::EsGenState>,
    /// RFC 9722: the carving instant each segment is currently waiting for.
    /// Present only while one is pending; dropped once it has passed.
    pub es_carve: BTreeMap<[u8; 10], super::ethernet_segment::EsCarve>,
    /// The announcement a segment has already carved at. An instant is
    /// honoured once: without this, retiring a carve would depend on the wall
    /// clock having passed the announced time, and clock jitter either side of
    /// it could re-adopt the same announcement and park the segment's roles
    /// again.
    pub es_carve_done: BTreeMap<[u8; 10], bgp_packet::SctEc>,
    /// The last carving instant a segment rejected, for `show` — a rejected
    /// SCT is not an error to retry, it just means that segment carved
    /// immediately, and an operator needs to be able to see that it did.
    pub es_sct_reject: BTreeMap<[u8; 10], super::ethernet_segment::SctReject>,
    pub es_nhg_diag: BTreeMap<
        ([u8; 10], u32),
        (
            super::ethernet_segment::SaSelectReason,
            Vec<std::net::IpAddr>,
        ),
    >,
    /// Access-side links currently down, by name — maintained from
    /// `RibRx::LinkAdd` (the link's flags), `LinkDown`, `LinkUp` and
    /// `LinkDel`. An Ethernet Segment whose port is here withholds its ES
    /// routes (RFC 7432 §8.2) and is never DF; a VPWS service whose
    /// attachment circuit is here advertises no Type-1 (RFC 8214 §3 — and
    /// the RFC 8584 §4 AC-DF trigger). By name rather than ifindex so a
    /// link deleted and re-created under a new ifindex resolves the same
    /// way.
    pub links_down: std::collections::BTreeSet<String>,
    /// Local snooped IGMP/MLD membership shadow, keyed by
    /// `(vni, group, source)` → local VTEP IP. Populated from
    /// `RibRx::SnoopJoin`, removed on `RibRx::SnoopLeave`. Drives
    /// Type-6 (SMET) origination and replays on `igmp_mld_proxy`
    /// transitions, mirroring `local_vxlans`/`local_fdb`.
    pub local_smet: BTreeMap<(u32, std::net::IpAddr, Option<std::net::IpAddr>), std::net::IpAddr>,
    /// Locally-configured EVPN Ethernet Segments (RFC 7432) keyed by the
    /// operator-chosen name, from `router bgp afi-safi evpn ethernet-segment`.
    /// Config + state only in this phase — Type-4 discovery and DF election
    /// are later phases.
    pub ethernet_segments: BTreeMap<String, super::ethernet_segment::EthernetSegment>,
    /// EVPN E-Tree (RFC 8317) leaf attachment circuits, by interface name,
    /// from `router bgp afi-safi evpn etree leaf-interface <name>`. Every
    /// other AC is a root. A MAC learned on one is advertised with the
    /// E-Tree EC's Leaf-Indication flag (§4.1). The cradle supervisor reads
    /// the same config and programs the port's role into the datapath.
    pub etree_leaf_ifs: BTreeSet<String>,
    /// EVPN E-Tree over MPLS (RFC 8317 §4.2.1): this PE's leaf label, drawn
    /// from the service labels while the encapsulation is MPLS and an EVI
    /// has a leaf AC (`etree_label_reconcile`). Advertised in the
    /// leaf-label route and teed to cradle for decap; no ILM.
    pub etree_leaf_label: Option<u32>,
    /// The leaf-label routes last originated, one per chunk of RTs (RD
    /// `<router-id>:i`): an RD no longer wanted is withdrawn, and an
    /// unchanged route is not re-sent.
    pub(super) etree_leaf_ad: Vec<super::route::EtreeLeafAd>,
    /// The leaf label last teed to cradle (`Some(0)` = none). `None` until
    /// a tee exists to take it, and again when a new one comes up
    /// (`RibRx::CradleUp`): a label teed before that never arrived.
    pub(super) etree_leaf_label_teed: Option<u32>,
    /// The leaf-label replication slots last teed: `(bd, PE, its BUM
    /// label, its leaf label)`.
    pub(super) etree_slots_sent: BTreeSet<(u32, std::net::IpAddr, u32, u32)>,
    /// EVPN E-Tree over SRv6 (plan §8.6, D6): this PE's leaf argument,
    /// [`super::route::ETREE_LEAF_ARG`] while the encapsulation is SRv6, an
    /// EVI has a leaf AC and the locator leaves room for the argument.
    pub etree_leaf_arg: Option<u32>,
    /// The leaf argument last teed to cradle (`Some(0)` = none); `None`
    /// until a tee exists, as for the leaf label.
    pub(super) etree_leaf_arg_teed: Option<u32>,
    /// The VNIs whose End.DT2M carries an argument (installed at LOC:FUNC,
    /// advertised with the argument length): those with a leaf AC.
    pub(super) etree_dt2m_arg_vnis: BTreeSet<u32>,
    /// The SRv6 leaf slots last teed: `(bd, PE's End.DT2M SID, leaf SID)`.
    pub(super) etree_srv6_slots_sent: BTreeSet<(u32, std::net::Ipv6Addr, std::net::Ipv6Addr)>,
    /// The End.DT2M SIDs last teed root-only (`SetEtreeRootOnly`): PEs
    /// whose leaf argument cannot be placed get no leaf BUM (RFC 9819
    /// §3.2).
    pub(super) etree_srv6_root_only_sent: BTreeSet<std::net::Ipv6Addr>,
    /// The E-Tree role conflicts last logged, by ESI
    /// (`etree_role_conflict_reconcile` logs onset and clear once each).
    pub(super) etree_role_conflicts_logged: BTreeSet<[u8; 10]>,
    /// EVPN E-Tree over VXLAN (the V1+ scheme, plan §8.5): the VNIs whose
    /// ACs on this PE are all leaves, so whose IMET carries the E-Tree EC
    /// with the Leaf flag (`etree_imet_reconcile`).
    pub(super) etree_imet_leaf_vnis: BTreeSet<u32>,
    /// Configured hostname for the local BGP speaker. Advertised in
    /// the FQDN capability (capability code 73). When None, falls back
    /// to `system hostname` and then to the OS hostname; if that also
    /// fails, no FQDN capability is emitted. See `Bgp::hostname()` for
    /// the resolution order.
    pub hostname: Option<String>,
    /// `system hostname`, as the RIB reports it
    /// (`RibRx::HostnameUpdate`): the router's name for whatever has none
    /// of its own configured.
    pub system_hostname: Option<String>,
    /// `router bgp global no-fib-install`. When true, this instance's
    /// `ctx.rib` drops every forwarding install (IPv4/IPv6 unicast plus
    /// VPN/EVPN/labeled-unicast MPLS ILMs) so selected routes never
    /// reach the kernel FIB. The Loc-RIB is still built and routes are
    /// still reflected/advertised — this is the pure route-reflector
    /// mode for a speaker out of the forwarding path. The actual gate
    /// lives on the shared `RibClient` flag
    /// ([`crate::rib::client::RibClient::set_suppress_install`]); this
    /// field mirrors it for `show` / re-application. Scope is the
    /// default-VRF instance; per-VRF suppression is a follow-up.
    pub no_fib_install: bool,
    /// `router bgp global fast-external-failover` (IOS-XR
    /// `bgp fast-external-fallover`, on by default): on
    /// `RibRx::LinkDown`/`LinkDel`, immediately hard-reset every
    /// single-hop eBGP session riding the downed interface instead of
    /// waiting out the hold timer. See [`Self::link_down_failover`].
    pub fast_external_failover: bool,
    /// `router bgp as-sets-withdraw` (zebra-bgp-as-sets-withdraw.yang).
    /// When true (default), enforce RFC 9774: treat received UPDATEs
    /// whose AS_PATH carries AS_SET or AS_CONFED_SET as withdraw, and
    /// do not advertise such segments on egress.
    pub as_sets_withdraw: bool,
    pub peers: PeerMap,
    /// Instance-level BFD defaults (`router bgp { bfd {} }`), inherited by
    /// every neighbor and overridden per neighbor (see
    /// [`super::peer::PeerBfdConfig::resolve`]).
    pub bfd: PeerBfdConfig,
    /// Bounded channel for BGP events (capacity: 8192)
    pub tx: mpsc::Sender<Message>,
    pub rx: mpsc::Receiver<Message>,
    /// Session resets [`Self::stop_peer`] could not put on `tx` because it
    /// was full. The event loop runs them before its next message.
    pub(super) pending_stops: BTreeSet<usize>,
    /// Priority lane for session-liveness events (keepalive / hold
    /// timer fires). During a heavy ingest burst `rx` backs up with
    /// thousands of queued UPDATEs; timer events queued behind them
    /// would not be serviced for minutes and every quiet-but-alive
    /// session would die of hold-timer expiry on the remote side.
    /// The event loop drains this lane at the top of every turn, so
    /// timer latency is bounded by one `process_msg` call.
    pub ptx: mpsc::Sender<Message>,
    pub prx: mpsc::Receiver<Message>,
    /// Unbounded self-signal for the resumable IPv4 sync cursor (Tier
    /// 1a). Dedicated + unbounded so a continuation tick can never be
    /// dropped on a full `tx`; carries the peer `ident`. Idle (never
    /// fed) when `ZEBRA_BGP_SYNC_CHUNK` is unset.
    pub sync_tick_tx: mpsc::UnboundedSender<usize>,
    pub sync_tick_rx: mpsc::UnboundedReceiver<usize>,
    pub cm: ConfigChannel,
    pub show: ShowChannel,
    pub show_cb: HashMap<String, ShowCallback>,
    /// Sender to the config manager, used to (de)register this
    /// instance's per-VRF show channels so `show bgp vrf <name> …`
    /// can be redirected into the matching VRF task.
    pub manager_tx: mpsc::Sender<crate::config::Message>,
    /// Spawn-time runtime context. Bundles the `RibClient` (sends
    /// to RIB through `self.ctx.rib`) with the VRF identity the
    /// socket factories on `ctx` consult — so BGP code calls
    /// `self.ctx.tcp_listen(...)` / `self.ctx.tcp_socket_v*()`
    /// without ever branching on whether it's the default routing
    /// table or a future VRF instance.
    pub ctx: ProtoContext,
    pub rib_rx: UnboundedReceiver<RibRx>,
    /// Next-Hop Tracking cache (global instance only). Populated by the
    /// received-route path and updated by `RibRx::NexthopUpdate`.
    pub nexthop_cache: super::nht::NexthopCache,
    pub callbacks: HashMap<String, Callback>,
    pub pcallbacks: HashMap<String, PCallback>,
    /// BGP Local RIB (Loc-RIB) for best path selection
    pub local_rib: LocalRib,
    /// Shard-scope Loc-RIB tables (unicast/LU/VPN). The route pipeline
    /// applies ingest to these through [`BgpShard::handle`] — building a
    /// `ShardMsg`, dispatching it synchronously, and acting on the
    /// returned `ShardOut` delta (RIB sharding B.3, sync-dispatch). The
    /// same `handle` becomes the body of the shard *task* when C.1
    /// introduces real parallelism. See [`super::shard::BgpShard`] for
    /// the partition.
    ///
    /// [`BgpShard::handle`]: super::shard::BgpShard::handle
    pub shard: BgpShard,
    /// Parallel shard worker pool (RIB sharding Phase C). `None` when
    /// [`shard_count`]` == 1` — the synchronous `shard` field above is used
    /// and nothing is spawned. `Some` when `> 1`: N worker threads, each
    /// owning a `BgpShard`, with the ingest fanned out by prefix hash and
    /// their best-path deltas drained on `shard_results_rx`.
    pub shards: Option<super::shard::pool::ShardPool>,
    /// Merged best-path deltas from every shard worker, drained by the
    /// event loop's `select!`. Closed and idle when `shard_count() == 1`.
    pub shard_results_rx: UnboundedReceiver<super::shard::pool::ShardResult>,
    /// A2 step ① — per-`req_id` barrier for in-flight `DumpV4` dumps: counts
    /// the `ShardOut::DumpDoneV4` acks still outstanding for each session-up
    /// dump, so main records the dump's `adj_out` deltas + emits EoR once
    /// every shard has finished its slice (step ③/④).
    pending_dumps_v4: DumpBarrierV4,
    /// `router bgp port <0-65535>`: TCP port the BGP listener binds
    /// (IPv4 and IPv6 both), default [`BGP_PORT`] (179). 0 disables
    /// listening entirely — no server socket is open, so every session
    /// must be dialed by this router. A config change closes and
    /// reopens the listeners via [`Message::Relisten`] →
    /// [`Bgp::relisten`]; established sessions are not touched. Scope
    /// is this instance's listener (per-VRF tasks keep the default).
    pub port: u16,
    pub listen_task: Option<Task<()>>,
    pub listen_task6: Option<Task<()>>,
    pub listen_err: Option<anyhow::Error>,
    // Raw fds of the IPv4 / IPv6 BGP listening sockets, captured in
    // listen() before the TcpListeners are moved into their accept
    // tasks. Used by config callbacks to install or remove TCP MD5 /
    // TCP-AO keys per-peer on the passive side — the kernel requires
    // the key to be on the listener before the peer's SYN arrives;
    // a post-accept() setsockopt is too late. See TCP-MD5-AO.md
    // "Passive vs active side placement".
    pub listen_fd_v4: Option<std::os::fd::RawFd>,
    pub listen_fd_v6: Option<std::os::fd::RawFd>,
    /// Snapshot of `/key-chains/key-chain <name>` entries pushed
    /// here by the policy actor via `PolicyRx::KeyChain`. The
    /// canonical map lives in `policy::Policy`; this is the
    /// per-neighbor-subscribed view BGP consults when resolving a
    /// peer's `tcp-ao/key-chain <name>` leafref. Updated by
    /// `process_policy_msg`.
    pub key_chains: BTreeMap<String, crate::policy::KeyChain>,

    /// IOS-XR-style `neighbor-group` definitions
    /// (zebra-bgp-neighbor-group.yang). Each entry holds the
    /// group's overridable defaults; field-level inheritance into
    /// peers that reference a group via `PeerConfig::neighbor_group`
    /// is not wired in the runtime yet — that lands in a follow-up.
    pub neighbor_groups: BTreeMap<String, super::neighbor_group::NeighborGroup>,

    /// Instance-level graceful restart (`router bgp graceful-restart …`).
    /// Resolved onto every peer's `PeerConfig::gr_global` by
    /// `graceful_restart_resync`, because `build_open_packet` sees only
    /// the peer.
    pub graceful_restart: super::peer::GracefulRestartGlobal,
    /// `graceful-restart-disable`: hard off, outranking `enabled`.
    /// Separate from `graceful_restart.enabled` because SONiC sets the
    /// two from different roles — a ToRRouter turns GR on, an
    /// UpperRegionalHub turns it off — and collapsing them would make
    /// the resulting state depend on config order.
    pub graceful_restart_disable: bool,

    /// `router bgp bestpath always-compare-med` / `... med
    /// missing-as-worst` (zebra-bgp-bestpath.yang). The configured values;
    /// selection reads the process-wide copy installed from these
    /// ([`super::route::MedPolicy`]).
    pub bestpath_med: super::route::MedPolicy,

    /// Color → Flex-Algorithm binding table
    /// (zebra-bgp-color-policy.yang). The colour-aware nexthop
    /// resolver consults this to pick a per-algo entry from
    /// `flex_algo_routes` when a route carries a Color extcomm.
    pub color_policy: super::color_policy::ColorPolicy,

    /// Local shadow of `Rib::flex_algo_routes`, populated by
    /// `RibRx::FlexAlgoRouteAdd/Del` events emitted from IS-IS via
    /// RIB. Outer key is the IS-IS Flex-Algorithm id; inner
    /// map is the per-algo IPv4 RIB. The colour-aware resolver does
    /// a longest-prefix match on the BGP next-hop against the
    /// inner map for the algo bound to the route's Color extcomm,
    /// and pushes the resulting outer MPLS label onto the FIB
    /// install.
    pub flex_algo_routes:
        BTreeMap<u8, prefix_trie::PrefixMap<ipnet::Ipv4Net, crate::rib::api::FlexAlgoNexthop>>,
    /// SRv6 twin of `flex_algo_routes`, populated by
    /// `RibRx::FlexAlgoSrv6RouteAdd/Del`. Maps a destination prefix
    /// reachable in algo-N to the advertising node's algo-N End SID; the
    /// colour-aware resolver LPMs the BGP next-hop here and imposes an
    /// H.Encap toward the End SID instead of pushing an MPLS label.
    pub flex_algo_srv6_routes: super::color_policy::FlexAlgoSrv6Shadow,
    /// `dynamic-neighbors` runtime (zebra-bgp-dynamic-neighbors.yang).
    /// Holds the configured listen-ranges and the soft cap on
    /// materialized passive peers. `dynamic_peer_count` is bumped on
    /// accept-time materialization (`peer::try_dynamic_accept`) and
    /// decremented when a slot frees:
    /// [`Self::gc_dynamic_peer_if_session_ended`] on session end,
    /// `dynamic_neighbors::sweep_range_peers` on range delete /
    /// group unbind.
    pub dynamic_neighbors: super::dynamic_neighbors::DynamicNeighbors,
    pub dynamic_peer_count: u32,
    /// Watch idents handed to the policy actor for `neighbor-group`
    /// TCP-AO key-chain subscriptions, allocated per group name and
    /// never reused. A group has no `PeerMap` ident of its own, and
    /// the actor's unregister matches on `(proto, ident,
    /// policy_type)`, so two groups sharing one chain must not share
    /// an ident — otherwise unbinding either would silently drop the
    /// other's watch and stop key updates reaching the listener.
    pub group_keychain_watch: BTreeMap<String, usize>,
    pub group_keychain_watch_next: usize,
    /// `interface-neighbor` config — operator types
    /// `set router bgp interface-neighbor <name>`. Lookup key is the
    /// interface name; the runtime resolves to ifindex via
    /// [`Self::link_index_by_name`] when an RA arrives and triggers
    /// peer materialization. Materialization itself happens in
    /// [`super::interface_neighbor::materialize_peer`].
    pub interface_neighbors: BTreeMap<String, super::interface_neighbor::InterfaceNeighborCfg>,
    /// Staged per-VRF BGP intent — populated by the callbacks for
    /// `/router/bgp/vrf/<name>/...` (zebra-bgp-vrf.yang). Diffed
    /// against [`Self::vrf_registry`] at each `CommitEnd` to drive
    /// [`super::vrf::spawn_bgp_vrf`] and
    /// [`super::vrf::despawn_bgp_vrf`].
    pub vrfs: BTreeMap<String, super::vrf_config::BgpVrfConfig>,
    /// Between a transaction's `CommitStart` and its `CommitEnd`. A
    /// router-id change inside one leaves the VRF respawn to `CommitEnd`;
    /// one outside respawns them at once (review finding #21). A task
    /// spawned mid-transaction misses its `CommitStart`, which is harmless:
    /// no VRF task runs before the first `CommitEnd`.
    pub(super) commit_open: bool,
    /// Candidate snapshot captured at `CommitStart`. At `CommitEnd`, an
    /// existing VRF whose spawn-time structure differs is safely despawned
    /// and spawned again.
    pub(crate) vrf_commit_baseline: BTreeMap<String, super::vrf_config::BgpVrfConfig>,
    /// Neighbor-group snapshot paired with `vrf_commit_baseline`. Per-VRF
    /// peers resolve group remote-AS and AFI/SAFI opinions at spawn time, so
    /// the structural diff must compare effective values from both sides of
    /// the transaction.
    pub(crate) vrf_neighbor_group_commit_baseline:
        BTreeMap<String, super::neighbor_group::NeighborGroup>,
    /// Per-VRF tasks currently running. The diff against
    /// [`Self::vrfs`] at `CommitEnd` spawns the names that show up
    /// in the desired set but not here, and despawns names that
    /// show up here but not in the desired set. The spawn site
    /// lifts the placeholder `ProtoContext::default_table_no_rib`
    /// to a real `ProtoContext::for_vrf(rib, table_id, name)` when
    /// [`Self::rib_known_vrfs`] gains the matching kernel info via
    /// `RibRx::VrfAdd`.
    pub vrf_registry: BTreeMap<String, super::vrf::BgpVrfHandle>,
    pub(super) local_imports: super::vrf::local::LocalImports,
    /// Kernel VRF master devices RIB has told us about, keyed by
    /// VRF name. Populated by `RibRx::VrfAdd` (and replayed from
    /// `Rib::subscribe`). The per-VRF spawn site consults this to
    /// build a real `ProtoContext::for_vrf`; when the kernel info
    /// isn't yet known the spawn falls back to a placeholder
    /// context and the entry gets a respawn the moment `VrfAdd`
    /// arrives.
    pub rib_known_vrfs: BTreeMap<String, RibKnownVrf>,
    /// Send-capable RIB-subscription handle, cloned from
    /// `ConfigManager::rib_subscriber()` at spawn time. The
    /// per-VRF spawn site uses this to mint a fresh `RibClient`
    /// plus `Subscribe` with the VRF's kernel `table_id`, so the
    /// inbound dispatcher routes route installs into
    /// `vrf_tables[table_id]`.
    pub rib_subscriber: crate::config::RibSubscriber,
    /// The per-object MPLS labels: one per VRF (stamped onto every
    /// `BgpGlobalMsg::Export` the VRF emits, and the PE's decap ILM), per
    /// EVI, per Ethernet Segment (its ESI label) and per VPWS service.
    /// Taken at configuration from chunks of the RIB's label space
    /// (docs/design/mpls-label-allocation.md §5.2), so an object has its
    /// label at once; with the dynamic range full it goes without (a VRF
    /// spawns with label 0) until room returns
    /// (`service_labels_reconcile`). The per-prefix LU/VPN transit labels
    /// live on `BgpShard::labels`, in chunks of their own.
    pub service_labels: super::label_chunks::LabelChunks,
    /// Configured SRv6 locator name (`router bgp segment-routing
    /// srv6 locator <name>`). When set, BGP watches this locator on the
    /// RIB and (in a follow-up) carves per-VRF End.DT46 service SIDs
    /// from it for `encapsulation srv6` VRFs. `None` until configured.
    pub srv6_locator_name: Option<String>,
    /// SRv6 locator updates from the RIB segment-routing manager,
    /// established once via `Message::SrSubscribe` in [`Self::new`].
    /// Drained in the event loop; resolution drives per-VRF End.DT46
    /// SID (re)allocation.
    pub srv6_locator_rx: UnboundedReceiver<crate::rib::RibSrRx>,
    /// Resolved [`crate::rib::Locator`] for [`Self::srv6_locator_name`],
    /// `None` until it resolves (or after withdrawal). `encapsulation
    /// srv6` VRFs carve their per-VRF End.DT46 SID from this locator's
    /// prefix; a prefix change re-seeds the pool and re-allocates.
    pub srv6_locator: Option<crate::rib::Locator>,
    /// First-fit function allocator for the per-VRF End.DT46 service
    /// SIDs carved from [`Self::srv6_locator`]. Reset when the locator
    /// prefix changes (every prior SID address is then invalid).
    pub srv6_sid_pool: super::vrf::BgpSidPool,
    /// `segment-routing srv6 ipv6-unicast` — when `true`, the global
    /// IPv6 unicast table originates routes with an SRv6 End.DT6 service
    /// SID (the default-table analogue of a per-VRF `encapsulation srv6`).
    pub srv6_ipv6_unicast: bool,
    /// `segment-routing srv6 transposition` — whether VPN routes carry
    /// their service SID with the Function moved into the label (RFC 9252
    /// §4 Transposition Scheme). On unless configured off: FRR and the
    /// vendor stacks transpose, and the RFC recommends it.
    pub srv6_transposition: bool,
    /// The instance End.DT6 SID for the global IPv6 unicast table:
    /// `(addr, function)`, carved from [`Self::srv6_locator`] when
    /// [`Self::srv6_ipv6_unicast`] is on and the locator has resolved.
    /// `None` otherwise. The `function` is borrowed from
    /// [`Self::srv6_sid_pool`], same as a per-VRF SID.
    pub srv6_ipv6_sid: Option<(std::net::Ipv6Addr, u16)>,
    /// Per-VNI `End.DT2M` service SID `(addr, function)` for EVPN BUM
    /// replication over SRv6 (RFC 9252 §6.4), carved from
    /// [`Self::srv6_locator`] and advertised on the VNI's Type-3 IMET when
    /// the BUM tunnel mode is SRv6 P2MP. The `function` is borrowed from
    /// [`Self::srv6_sid_pool`] (same band as a per-VRF SID) and freed when
    /// the VNI stops originating.
    pub evpn_dt2m_sids: BTreeMap<u32, (std::net::Ipv6Addr, u16)>,
    /// Per-VNI `End.DT2U` service SID `(addr, function)` for EVPN unicast
    /// over SRv6 (RFC 9252 §6.1/§6.2), carved like the DT2M SID and
    /// advertised on every Type-2 the VNI originates when
    /// [`Self::evpn_encap_srv6`] is set.
    pub evpn_dt2u_sids: BTreeMap<u32, (std::net::Ipv6Addr, u16)>,
    /// `router bgp afi-safi evpn encapsulation {vxlan|srv6|mpls}` — the
    /// overlay locally originated and received L2 routes ride.
    pub evpn_encap: EvpnEncap,
    /// `router bgp afi-safi evpn vtep-source` — the VTEP (either family)
    /// advertised as the next hop of originated EVPN routes whose VNI has
    /// no local VXLAN device to take one from (a VPWS E-Line under
    /// `encapsulation vxlan`); `None` falls back to the router-id.
    pub evpn_vtep_source: Option<std::net::IpAddr>,
    /// EVPN Instances declared under `router bgp afi-safi evpn evi <id>`,
    /// keyed by EVI id. Populated only for `encapsulation mpls`, where there
    /// is no VXLAN device to infer a service identifier from. See
    /// [`EviConfig`].
    pub evpn_evis: BTreeMap<u32, EviConfig>,
    /// Precomputed advertise-time data derived from
    /// [`Self::srv6_ipv6_sid`] and the locator, borrowed into
    /// [`super::peer::BgpTop`] so the egress path stamps
    /// locally-originated IPv6 routes without re-deriving it per route.
    /// Kept in lock-step with `srv6_ipv6_sid`.
    pub srv6_ipv6_export: Option<Srv6Ipv6Export>,
    /// Locally-originated IPv6 unicast `network` prefixes, so they can be
    /// re-originated (SRv6 End.DT6 SID re-stamped) when the locator
    /// resolves after the `network` was configured. Redistributed
    /// prefixes are tracked separately in `redist_v6`.
    pub networks_v6: std::collections::BTreeSet<ipnet::Ipv6Net>,
    /// The `network` statements, and which of them are originated.
    pub networks: super::network_wait::Networks,
    /// Inbound `:179` dispatch index — peer source IP to VRF name.
    /// Populated by [`super::vrf::BgpGlobalMsg::RegisterPeer`]
    /// each per-VRF task emits at spawn / materialise time, and
    /// drained on `UnregisterPeer`. The accept handler consults
    /// this: a connection from an IP claimed by some VRF is
    /// forwarded via `BgpVrfMsg::Accept` to that VRF's task; every
    /// other connection falls through to the existing
    /// global-instance accept path.
    ///
    /// This is the PRE-RESPAWN fallback for per-VRF passive accept —
    /// a per-VRF task's own VRF-bound listener wins for its
    /// interfaces once it is open, so this map only routes inbound
    /// during the placeholder-ctx window before the listener exists.
    /// See the `Message::Accept` handler for why it is retained.
    pub peer_index: BTreeMap<std::net::IpAddr, String>,
    /// Outbound sender every per-VRF task uses to push messages
    /// back to the global runtime — peer registration, exports,
    /// withdraws. Cloned into [`super::vrf::BgpVrf::global_tx`] at
    /// spawn time so all VRFs fan in to one channel here.
    pub vrf_global_tx: UnboundedSender<super::vrf::BgpGlobalMsg>,
    /// Receiver paired with [`Self::vrf_global_tx`], drained in
    /// the event loop. Handlers cover peer register / accept
    /// dispatch and export -> VPNv4/v6.
    pub vrf_global_rx: UnboundedReceiver<super::vrf::BgpGlobalMsg>,
    /// What each VRF exports as an EVPN Type-5: the attributes, before this
    /// PE's route targets and encapsulation, and the VRF's MPLS label. The
    /// Type-5 routes are made from it again when those change. A gateway
    /// PE's export may be in the EVPN table and not in the VPN one, or
    /// wait here for the VXLAN device.
    vrf_type5: BTreeMap<String, BTreeMap<ipnet::IpNet, VrfType5>>,
    /// `if-name` → `ifindex` mirror fed by `RibRx::LinkAdd`. Needed
    /// because the YANG callback receives a name but
    /// `PeerKey::Interface` keys on ifindex. Lookups that miss
    /// (config staged before the link surfaces) defer materialization
    /// until the next link-add event.
    pub link_index_by_name: BTreeMap<String, u32>,
    /// ifindex → name, the inverse mirror, and ifindex → enslaving master
    /// (a bridge, for an EVPN access port), both fed by `RibRx::LinkAdd`.
    /// Together they name the bridge a port sits in, which is how an EVI
    /// declared by bridge name (`evi <id> bridge <name>`, the MPLS shape —
    /// no VXLAN device on the bridge for the RIB to derive the EVI from)
    /// is attributed to the port (`Bgp::port_evis`).
    pub link_name_by_index: BTreeMap<u32, String>,
    pub link_master: BTreeMap<u32, u32>,
    /// The last name of every bridge, kept when it is gone: one that joins
    /// a VRF looks deleted to BGP (`Bgp::port_evis`).
    pub bridge_last_name: BTreeMap<u32, String>,
    /// The links that are VXLAN devices (`Link.vni` set), from
    /// `RibRx::LinkAdd`. A VXLAN device is a port of its bridge, so it is
    /// in `l2_port_evis` with its VNI, but it is not an attachment circuit
    /// (`Bgp::etree_ac_vnis`). `RibRx::VxlanAdd` carries no ifindex.
    pub vxlan_links: BTreeSet<u32>,
    /// Per-ifindex IPv6 link-local registry, populated from
    /// `RibRx::AddrAdd`/`AddrDel`. Source of the v6 next-hop emitted
    /// in MP_REACH for IPv4-unicast advertisements on interface peers
    /// (RFC 8950). See [`super::interface_addrs`].
    pub interface_addrs: super::interface_addrs::InterfaceAddrs,
    /// Directly-connected subnets, populated from `RibRx::AddrAdd`/`AddrDel`.
    /// Backs the eBGP connected check: a single-hop eBGP peer whose address
    /// is not covered here is held down unless it has `disable-connected-check`
    /// (see [`super::connected`] and [`Self::refresh_connected`]).
    pub connected_subnets: super::connected::ConnectedSubnets,
    /// IOS-XR-style update-groups, keyed by `(AfiSafi, signature)`.
    /// Signature + membership tracking only — the advertise pipeline
    /// does not yet share work across members. See
    /// `docs/design/bgp-update-groups.md`.
    pub update_groups: super::update_group::UpdateGroupMap,
    /// Peers whose update-groups were re-formed during the current commit
    /// (`config::regroup_stale_peers`), drained by
    /// `config::finish_commit_regroup` at `CommitEnd`, which re-syncs each
    /// of them under its new egress transform.
    pub regroup_resync: std::collections::BTreeSet<usize>,
    /// Instance-wide conditional tracing config (zebra-bgp-tracing.yang
    /// `router bgp tracing`). Written by the tracing config dispatch;
    /// read by the gated `bgp_*_trace!` macros (follow-up).
    #[allow(dead_code)]
    pub tracing: super::tracing::BgpTracing,
    pub policy_tx: UnboundedSender<policy::Message>,
    pub policy_rx: UnboundedReceiver<policy::PolicyRx>,
    /// Changes of the VRPs, from the RPKI task, for the routes they
    /// may give another origin validation state. Closed and idle until
    /// [`Bgp::rpki_attach`].
    pub rpki_rx: UnboundedReceiver<crate::rpki::RpkiRx>,
    /// The RPKI task's handle, kept for the VRFs: each VRF's task is
    /// given it when it is started ([`Bgp::spawn_vrf_task`]) and
    /// subscribes for itself.
    pub rpki_handle: Option<crate::rpki::Handle>,
    /// Handle into the BFD instance's client-request channel — used
    /// by the per-neighbor `bfd { enabled }` path to submit
    /// `ClientReq::Subscribe` / `Unsubscribe`. `None` means BFD has
    /// not (yet) been configured: BGP silently skips its BFD attach
    /// logic in that case. Captured at spawn time from
    /// `ConfigManager::bfd_client_tx`; not refreshed if BFD respawns
    /// later (late-binding work is a follow-up).
    pub bfd_client_tx: Option<UnboundedSender<crate::bfd::inst::ClientReq>>,
    /// Sender half of the per-instance `BfdEvent` channel. Cloned and
    /// handed to BFD as the `notifier` on every `Subscribe`, so all
    /// state-change events for BGP-attached BFD sessions land on the
    /// matching `bfd_event_rx` below.
    pub bfd_event_tx: UnboundedSender<crate::bfd::inst::BfdEvent>,
    /// Receive half drained by the BGP event loop in
    /// [`Self::event_loop`]. Events are logged today; a future
    /// pass will replace the log with neighbor teardown on
    /// `BfdEvent::Down`.
    pub bfd_event_rx: UnboundedReceiver<crate::bfd::inst::BfdEvent>,
    /// Receive half of the ND `NeighborDiscovered` subscription. ND's
    /// engine sends here whenever a Router Advertisement arrives on
    /// an interface; the BGP event loop drains it and materializes
    /// an interface-keyed Peer for any matching `interface-neighbor`
    /// config.
    pub nd_event_rx: UnboundedReceiver<crate::nd::engine::NdEvent>,
    // BgpAttr shared storage.
    pub attr_store: BgpAttrStore,

    /// Per-AFI redistribution configuration. Populated by the
    /// `/router/bgp/afi-safi/redistribute/<source>...` callbacks
    /// (zebra-bgp-redistribute.yang); one entry per (AfiSafi, source)
    /// pair, holding policy / metric / multipath plus per-source
    /// extras (IS-IS level filter, OSPF match types).
    ///
    /// Each commit converts these into wire-level RedistAdd /
    /// RedistUpdate / RedistDel messages bound for RIB; the per-AFI
    /// snapshots below catch the route deliveries that come back.
    pub redistribute: BTreeMap<
        (bgp_packet::AfiSafi, super::config::BgpRedistSource),
        super::config::BgpRedistribute,
    >,

    /// Redistribute snapshot — routes the RIB delivered via
    /// `RouteAdd`/`RouteDel` for our `RedistAdd` subscriptions.
    /// Keyed by `(RibType, prefix)` so different source protocols
    /// advertising the same prefix stay distinct (each row carries
    /// its own policy / metric / multipath override at Loc-RIB
    /// injection time). Read again whenever a row changes
    /// (`Bgp::redist_resync`).
    pub redist_v4: BTreeMap<(crate::rib::RibType, ipnet::Ipv4Net), crate::rib::RouteEntryV4>,
    pub redist_v6: BTreeMap<(crate::rib::RibType, ipnet::Ipv6Net), crate::rib::RouteEntryV6>,
    /// The `redistribute` rows whose `metric` changed, or whose
    /// `policy` was taken away, in the commit under way: their routes
    /// are run again at `CommitEnd`, once the whole commit is in. Not at
    /// once: a commit that deletes the whole row deletes its `policy`
    /// too, and would otherwise originate, for a moment, every route the
    /// policy kept out.
    pub redist_resync_pending:
        std::collections::BTreeSet<(bgp_packet::AfiSafi, super::config::BgpRedistSource)>,
    /// The redistribution subscriptions asked of the RIB, one per AFI
    /// and source: the families of the AFI share it
    /// (`config::send_redist`).
    pub redist_subscribed:
        std::collections::BTreeSet<(bgp_packet::Afi, super::config::BgpRedistSource)>,

    /// Global MinRouteAdvertisementInterval (MRAI) per RFC 4271
    /// §9.2.1.1, split by peer type. Source of truth for the per-Peer
    /// / per-UpdateGroup `adv_interval` snapshots. Configured under
    /// `router bgp timer adv-interval { ibgp; ebgp; }`.
    pub adv_interval: super::timer::AdvInterval,
}

impl Bgp {
    pub fn new(
        ctx: ProtoContext,
        rib_rx: UnboundedReceiver<RibRx>,
        rib_subscriber: crate::config::RibSubscriber,
        policy_tx: UnboundedSender<policy::Message>,
        bfd_client_tx: Option<UnboundedSender<crate::bfd::inst::ClientReq>>,
        nd_client_tx: Option<UnboundedSender<crate::nd::inst::NdClientReq>>,
        manager_tx: mpsc::Sender<crate::config::Message>,
    ) -> Self {
        let policy_chan = PolicyRxChannel::new();
        let msg = policy::Message::Subscribe {
            proto: "bgp".into(),
            tx: policy_chan.tx.clone(),
        };
        let _ = policy_tx.send(msg);

        let (tx, rx) = mpsc::channel(8192);
        // Liveness-timer traffic is tiny (a few events per peer per
        // keepalive interval); 1024 absorbs any realistic burst.
        let (ptx, prx) = mpsc::channel(1024);
        let (sync_tick_tx, sync_tick_rx) = mpsc::unbounded_channel();
        let (bfd_event_tx, bfd_event_rx) = mpsc::unbounded_channel();
        // Fan-in channel: every per-VRF task gets a clone of
        // `vrf_global_tx_init` at spawn time, so all VRF→global
        // messages land on one receiver in the global event loop.
        let (vrf_global_tx_init, vrf_global_rx_init) = mpsc::unbounded_channel();

        // Subscribe to ND `NeighborDiscovered` events so the BGP
        // unnumbered runtime can materialize an interface-keyed Peer
        // when an RA reveals the remote's link-local. If ND failed
        // to start (no `CAP_NET_RAW`), the channel pair is created
        // but no events ever arrive — the BGP event loop just sits
        // on a dead arm.
        let (nd_event_tx, nd_event_rx) = mpsc::unbounded_channel();
        if let Some(ref tx) = nd_client_tx {
            let _ = tx.send(crate::nd::inst::NdClientReq::SetNotifier { tx: nd_event_tx });
        }
        // SRv6 locator subscription. Register the SR return channel
        // once up front (mirrors IS-IS); the per-locator interest is
        // expressed later via `SrLocatorWatch` when the operator sets
        // `router bgp segment-routing srv6 locator <name>`.
        let (srv6_sr_tx, srv6_locator_rx) = mpsc::unbounded_channel();
        // Parallel shard pool (RIB sharding Phase C). With `shard_count()`
        // == 1 (default) the synchronous `shard` field is used and no pool
        // is spawned — dropping `shard_results_tx` here closes the channel
        // so the event loop's drain arm stays idle. With `> 1` the pool
        // spawns N worker threads and owns the sender clones.
        let (shard_results_tx, shard_results_rx) = mpsc::unbounded_channel();
        let n_shards = shard_count();
        let shards = (n_shards > 1).then(move || {
            let workers = (0..n_shards)
                .map(|_| BgpShard {
                    nht: super::shard::ShardNht::Pool,
                    ..BgpShard::default()
                })
                .collect();
            super::shard::pool::ShardPool::spawn(workers, shard_results_tx)
        });
        // The global instance's transit labels (LU, VPN Option B) come from
        // chunks of the RIB's label space, taken without a round trip
        // (docs/design/mpls-label-allocation.md §5.2).
        let shard = BgpShard {
            labels: super::shard::ShardLabelPool::new(super::label_chunks::LabelChunks::new(
                rib_subscriber.label_space().clone(),
                "bgp",
                ctx.rib.proto_id(),
            )),
            nht: super::shard::ShardNht::Inline,
            ..BgpShard::default()
        };
        let service_labels = super::label_chunks::LabelChunks::new(
            rib_subscriber.label_space().clone(),
            "bgp",
            ctx.rib.proto_id(),
        );
        let mut bgp = Self {
            graceful_restart: super::peer::GracefulRestartGlobal::default(),
            graceful_restart_disable: false,
            bestpath_med: super::route::MedPolicy::default(),
            asn: 0,
            router_id: Ipv4Addr::UNSPECIFIED,
            router_id_config: None,
            rib_router_id: None,
            advertise_all_vni: false,
            igmp_mld_proxy: false,
            segmentation: false,
            mup_c_config: crate::mup_c::inst::MupCConfig::default(),
            mup_c: None,
            mup_c_view: crate::mup_c::inst::MupCView::default(),
            mup_c_dirty: false,
            snmp: Default::default(),
            bmp: Default::default(),
            mup_segment_desired: BTreeMap::new(),
            mup_segment_catalog: Default::default(),
            local_fdb: Default::default(),
            local_vxlans: BTreeMap::new(),
            l2_port_evis: BTreeMap::new(),
            es_df_sent: BTreeMap::new(),
            es_nhg_sent: BTreeMap::new(),
            es_remote: BTreeMap::new(),
            es_gen: BTreeMap::new(),
            es_carve: BTreeMap::new(),
            es_carve_done: BTreeMap::new(),
            es_sct_reject: BTreeMap::new(),
            es_nhg_diag: BTreeMap::new(),
            links_down: std::collections::BTreeSet::new(),
            local_smet: BTreeMap::new(),
            ethernet_segments: BTreeMap::new(),
            etree_leaf_ifs: BTreeSet::new(),
            etree_leaf_label: None,
            etree_leaf_ad: Vec::new(),
            etree_leaf_label_teed: None,
            etree_slots_sent: BTreeSet::new(),
            etree_leaf_arg: None,
            etree_leaf_arg_teed: None,
            etree_dt2m_arg_vnis: BTreeSet::new(),
            etree_srv6_slots_sent: BTreeSet::new(),
            etree_srv6_root_only_sent: BTreeSet::new(),
            etree_role_conflicts_logged: BTreeSet::new(),
            etree_imet_leaf_vnis: BTreeSet::new(),
            hostname: None,
            system_hostname: None,
            no_fib_install: false,
            fast_external_failover: true,
            as_sets_withdraw: true,
            peers: PeerMap::new(),
            bfd: PeerBfdConfig::default(),
            tx,
            rx,
            ptx,
            prx,
            sync_tick_tx,
            sync_tick_rx,
            local_rib: LocalRib::default(),
            shard,
            shards,
            shard_results_rx,
            pending_dumps_v4: DumpBarrierV4::default(),
            pending_stops: BTreeSet::new(),
            ctx,
            rib_rx,
            nexthop_cache: super::nht::NexthopCache::default(),
            cm: ConfigChannel::new(),
            show: ShowChannel::new(),
            show_cb: HashMap::new(),
            manager_tx,
            callbacks: HashMap::new(),
            pcallbacks: HashMap::new(),
            port: BGP_PORT,
            listen_task: None,
            listen_task6: None,
            listen_err: None,
            listen_fd_v4: None,
            listen_fd_v6: None,
            key_chains: BTreeMap::new(),
            neighbor_groups: super::neighbor_group::empty_map(),
            color_policy: super::color_policy::ColorPolicy::new(),
            flex_algo_routes: BTreeMap::new(),
            flex_algo_srv6_routes: Default::default(),
            dynamic_neighbors: super::dynamic_neighbors::DynamicNeighbors::default(),
            dynamic_peer_count: 0,
            group_keychain_watch: BTreeMap::new(),
            group_keychain_watch_next: 0,
            interface_neighbors: super::interface_neighbor::empty_map(),
            vrfs: BTreeMap::new(),
            commit_open: false,
            vrf_commit_baseline: BTreeMap::new(),
            vrf_neighbor_group_commit_baseline: BTreeMap::new(),
            vrf_registry: BTreeMap::new(),
            local_imports: Default::default(),
            rib_known_vrfs: BTreeMap::new(),
            rib_subscriber,
            service_labels,
            srv6_locator_name: None,
            srv6_locator_rx,
            srv6_locator: None,
            srv6_sid_pool: super::vrf::BgpSidPool::new(),
            srv6_ipv6_unicast: false,
            srv6_transposition: true,
            srv6_ipv6_sid: None,
            evpn_dt2m_sids: BTreeMap::new(),
            evpn_dt2u_sids: BTreeMap::new(),
            evpn_encap: EvpnEncap::default(),
            evpn_vtep_source: None,
            evpn_evis: BTreeMap::new(),
            srv6_ipv6_export: None,
            networks_v6: std::collections::BTreeSet::new(),
            networks: Default::default(),
            peer_index: BTreeMap::new(),
            vrf_global_tx: vrf_global_tx_init,
            vrf_global_rx: vrf_global_rx_init,
            vrf_type5: BTreeMap::new(),
            link_index_by_name: BTreeMap::new(),
            link_name_by_index: BTreeMap::new(),
            bridge_last_name: BTreeMap::new(),
            link_master: BTreeMap::new(),
            vxlan_links: BTreeSet::new(),
            interface_addrs: super::interface_addrs::InterfaceAddrs::new(),
            connected_subnets: super::connected::ConnectedSubnets::new(),
            update_groups: super::update_group::empty_map(),
            regroup_resync: std::collections::BTreeSet::new(),
            tracing: super::tracing::BgpTracing::default(),
            policy_tx,
            policy_rx: policy_chan.rx,
            // The sender is dropped here: nothing arrives until
            // `rpki_attach` puts a subscribed channel in its place.
            rpki_rx: mpsc::unbounded_channel().1,
            rpki_handle: None,
            bfd_client_tx,
            bfd_event_tx,
            bfd_event_rx,
            nd_event_rx,
            attr_store: BgpAttrStore::new(),
            redistribute: BTreeMap::new(),
            redist_v4: BTreeMap::new(),
            redist_v6: BTreeMap::new(),
            redist_resync_pending: Default::default(),
            redist_subscribed: Default::default(),
            adv_interval: super::timer::AdvInterval::default(),
        };
        bgp.callback_build();
        bgp.show_build();
        // One-time SR subscription so subsequent `SrLocatorWatch`
        // requests get a return channel; the RIB replies on
        // `srv6_locator_rx`.
        let _ = bgp.ctx.rib.send(crate::rib::Message::SrSubscribe {
            proto: "bgp".into(),
            tx: srv6_sr_tx,
        });
        // The `default` block's SRLB is where a received SR Policy's
        // SR-MPLS Binding-SID label is claimed (RFC 9256 §6.2).
        let _ = bgp.ctx.rib.send(crate::rib::Message::SrBlockWatch {
            proto: "bgp".into(),
            name: crate::rib::DEFAULT_BLOCK_NAME.into(),
        });
        bgp
    }

    pub fn callback_add(&mut self, path: &str, cb: Callback) {
        self.callbacks.insert(path.to_string(), cb);
    }

    /// The instance-level graceful-restart state as it applies to a
    /// peer: `graceful-restart-disable` outranks `enabled`. This is
    /// what `graceful_restart_resync` pushes onto existing peers — and
    /// what every peer-creation site must seed, because a peer created
    /// AFTER the GR config callbacks ran (startup configs apply
    /// `/router/bgp/graceful-restart` before `/router/bgp/neighbor`;
    /// listen-range peers materialize on accept) would otherwise keep
    /// the default and advertise no GR capability in its OPEN — turning
    /// warm reboot into a full route flush.
    pub(super) fn gr_global_resolved(&self) -> super::peer::GracefulRestartGlobal {
        let mut resolved = self.graceful_restart;
        resolved.enabled = resolved.enabled && !self.graceful_restart_disable;
        resolved
    }

    /// Resolve the hostname to advertise in the FQDN capability.
    /// `router bgp global hostname` wins, then `system hostname`;
    /// otherwise we fall back to the OS hostname. None means "skip the
    /// FQDN capability entirely".
    pub fn hostname(&self) -> Option<String> {
        if let Some(name) = self.hostname.as_ref().or(self.system_hostname.as_ref()) {
            return Some(name.clone());
        }
        hostname::get()
            .ok()
            .and_then(|s| s.into_string().ok())
            .filter(|s| !s.is_empty())
    }

    /// Update the configured hostname and propagate the resolved
    /// value to every peer's `local_hostname` snapshot. Existing
    /// sessions keep using the value they captured at OPEN; the
    /// next OPEN this peer sends (after a reset / re-establishment)
    /// will pick up the new one.
    pub fn config_set_hostname(&mut self, value: Option<String>) {
        if self.hostname == value {
            return;
        }
        self.hostname = value;
        self.refresh_local_hostname();
    }

    /// `RibRx::HostnameUpdate` handler: `system hostname` is the name
    /// the FQDN capability carries when BGP has none of its own. As for
    /// a configured one, a session keeps the name its OPEN carried and
    /// the next OPEN has the new one. The RIB also sends it, unchanged,
    /// when the system itself was renamed (`--feature insomnia`), so the
    /// snapshots are refreshed whether or not the value moved: under
    /// both names is the OS one.
    pub fn rib_hostname_update(&mut self, hostname: Option<String>) {
        self.system_hostname = hostname;
        self.refresh_local_hostname();
    }

    /// Give every peer the hostname its next OPEN advertises.
    fn refresh_local_hostname(&mut self) {
        let resolved = self.hostname();
        for (_, peer) in self.peers.iter_mut_all() {
            peer.local_hostname = resolved.clone();
        }
        // It is also the sysName of a BMP Initiation: a session that is
        // up says so again (RFC 7854 §4.3).
        if self.bmp.is_active() {
            let sys = self.bmp_sys_info();
            for target in self.bmp.targets.values() {
                target.set_sys_info(sys.clone());
            }
        }
    }

    /// BMP: a session of the default instance began or ended in the FSM
    /// step that just ran. `prev` is the state before it; `received` is
    /// the NOTIFICATION the step's event carried, if it was one.
    fn bmp_session_transition(
        &mut self,
        ident: usize,
        prev: Option<super::peer::State>,
        received: Option<bytes::Bytes>,
    ) {
        let up = self.bmp.session_transition(
            &mut self.peers,
            &self.update_groups,
            ident,
            prev,
            received,
        );
        // The shard workers are told before anything the session sends
        // is handed to them: what they say of the neighbor's Adj-RIB-In
        // from here on is of this session, and is marked so.
        if let Some(epoch) = up
            && let Some(pool) = &self.shards
        {
            pool.broadcast(|| super::shard::ShardMsg::BmpPeer { ident, epoch });
        }
    }

    /// BMP: who the Loc-RIB's peer says it is (RFC 9069 §5.1) — the
    /// router's AS and BGP Identifier. `None` in the middle of a commit:
    /// a statement that is replaced is deleted first, so for a moment
    /// `router-id` is the one the RIB picked, and a station is not to be
    /// told of a router that never was.
    pub(crate) fn bmp_identity(&self) -> Option<super::bmp::LocRibIdentity> {
        (!self.commit_open).then_some(super::bmp::LocRibIdentity {
            asn: self.asn,
            router_id: self.router_id,
        })
    }

    /// BMP: report what this turn of the loop changed in the RIBs the
    /// targets are shown: the Adj-RIBs-In and the Loc-RIB.
    fn bmp_upkeep(&mut self) {
        if self.bmp.is_active() {
            let identity = self.bmp_identity();
            self.bmp.upkeep(&mut self.shard, identity);
            self.bmp.held_upkeep(&mut self.local_rib);
            self.bmp.adj_rib_out_upkeep(&mut self.peers);
        }
    }

    /// BMP: a round of Statistics Reports is due on a session. With
    /// shard workers the IPv4 unicast Adj-RIBs-In are theirs: each is
    /// asked for its part, and the round goes out with the last answer
    /// ([`Self::process_shard_result`]). Without, the numbers are all
    /// here.
    fn bmp_stats_due(&mut self, due: super::bmp::StatsDue) {
        match &self.shards {
            None => self.bmp_stats_report(due, None),
            Some(pool) => {
                if let Some(round) = self.bmp.stats_gather(due, pool.n()) {
                    let add_path = self.bmp.add_path_v4();
                    pool.broadcast(|| super::shard::ShardMsg::BmpStatsV4 {
                        round,
                        add_path: add_path.clone(),
                    });
                }
            }
        }
    }

    /// BMP: one chunk of the initial dump of every session that has
    /// one running, from the tables of the instance: the shard's, and
    /// the EVPN ones, which are held beside it.
    pub(crate) fn bmp_dump_tick(&mut self) {
        let ribs = super::bmp::Ribs::new(&self.shard, &self.local_rib, &self.peers)
            .with_groups(&self.update_groups);
        self.bmp.dump_tick(ribs, self.shards.as_ref());
    }

    /// BMP: queue the round `due`. `gathered` is what the shard workers
    /// counted, when there are any: a neighbor that carries IPv4 unicast
    /// and whose session is not the one they counted is left out of the
    /// round.
    fn bmp_stats_report(
        &mut self,
        due: super::bmp::StatsDue,
        gathered: Option<&super::bmp::stats::StatsGather>,
    ) {
        let (peers, shard, groups) = (&self.peers, &self.shard, &self.update_groups);
        let ribs = super::bmp::Ribs::new(shard, &self.local_rib, peers);
        self.bmp.stats_report(due, ribs, |ident, epoch| {
            let peer = peers.get_by_idx(ident)?;
            let pooled_v4 = match gathered {
                Some(gathered)
                    if peer.is_afi_safi(bgp_packet::Afi::Ip, bgp_packet::Safi::Unicast) =>
                {
                    Some(gathered.v4_unicast(ident, epoch)?)
                }
                _ => None,
            };
            let mut stats = super::bmp::stats::neighbor(peer, shard.adj_in(ident), pooled_v4);
            let egress_v4 = super::bmp::egress::count(peer, groups);
            stats.extend(super::bmp::stats::sent(peer, egress_v4));
            Some(stats)
        });
    }

    /// BMP: a neighbor is being removed from the configuration. If its
    /// session was reported up, it is reported down: the connection is
    /// about to be closed without a NOTIFICATION.
    pub(crate) fn bmp_peer_removed(&mut self, ident: usize) {
        if self.bmp.is_active() {
            self.bmp
                .peer_down(ident, super::bmp::DownCause::deconfigured());
        }
    }

    /// Update the configured global SRv6 locator name and (un)watch it
    /// on the RIB. Mirrors IS-IS `reconcile_locator_watch`: unwatch the
    /// previous name, watch the new one. The resolved [`Locator`]
    /// arrives asynchronously on [`Self::srv6_locator_rx`].
    pub fn set_srv6_locator(&mut self, name: Option<String>) {
        if self.srv6_locator_name == name {
            return;
        }
        if let Some(prev) = self.srv6_locator_name.take() {
            let _ = self.ctx.rib.send(crate::rib::Message::SrLocatorUnwatch {
                proto: "bgp".into(),
                name: prev,
            });
        }
        if let Some(next) = name {
            let _ = self.ctx.rib.send(crate::rib::Message::SrLocatorWatch {
                proto: "bgp".into(),
                name: next.clone(),
            });
            self.srv6_locator_name = Some(next);
        }
    }

    /// Handle an SRv6 locator update from the RIB segment-routing
    /// manager. Stores the resolved [`crate::rib::Locator`] and, when
    /// the usable *prefix* changes (resolved / withdrawn / moved),
    /// re-seeds the SID pool and re-allocates every `encapsulation
    /// srv6` VRF's End.DT46 service SID so it tracks the new locator.
    pub(super) fn process_sr_rx(&mut self, msg: crate::rib::RibSrRx) {
        match msg {
            crate::rib::RibSrRx::Locator { name, locator } => {
                // Ignore stale updates for a locator we no longer watch.
                if self.srv6_locator_name.as_deref() != Some(name.as_str()) {
                    return;
                }
                let new_prefix = locator.as_ref().and_then(|l| l.prefix);
                let old_prefix = self.srv6_locator.as_ref().and_then(|l| l.prefix);
                // Always store the latest (behavior may change without
                // the prefix moving), but only reconcile SIDs on a
                // material prefix change — the RIB re-sends the same
                // locator on every watcher add, and a needless respawn
                // would bounce CE sessions.
                self.srv6_locator = locator;
                if new_prefix == old_prefix {
                    return;
                }
                match new_prefix {
                    Some(prefix) => {
                        bgp_srv6_trace!(self.tracing, locator = %name, %prefix, "bgp: SRv6 locator resolved");
                    }
                    None => {
                        bgp_srv6_trace!(self.tracing, locator = %name, "bgp: SRv6 locator withdrawn");
                    }
                }
                self.reconcile_srv6_vrfs();
                // Re-allocate the global IPv6 unicast End.DT6 SID against
                // the new locator prefix. `reconcile_srv6_vrfs` just
                // reset the pool, so the old function is gone — withdraw
                // without releasing (mirrors resid_vrf), then re-install.
                self.withdraw_srv6_ipv6_sid(false);
                self.install_srv6_ipv6_sid();
                // Re-stamp originated IPv6 routes now the SID exists (the
                // route delivery may have raced ahead of locator resolution).
                self.reoriginate_srv6_ipv6();
                // EVPN: per-EVI A-Ds / Type-2s / IMETs originated before the
                // locator resolved went out without their DT2U/DT2M SIDs (or
                // carry stale ones after a prefix move) — re-originate them
                // so the SIDs are (re)attached. The per-VNI allocators
                // re-allocate lazily inside the origination path
                // (`reconcile_srv6_vrfs` above just cleared them).
                self.evpn_reoriginate_l2();
                // VPWS Type-1s carry a per-service End.DX2 SID from the
                // same pool — re-originate so each re-allocates under the
                // new prefix (the reconcile above cleared them).
                let vpws_names: Vec<String> =
                    self.local_rib.evpn_vpws.services.keys().cloned().collect();
                for name in vpws_names {
                    self.vpws_reconcile(&name);
                }
            }
            crate::rib::RibSrRx::Block { name, block } => {
                if name != crate::rib::DEFAULT_BLOCK_NAME {
                    return;
                }
                let srlb = block
                    .and_then(|b| b.local)
                    .and_then(|lb| Some((lb.start, lb.last()?)));
                let space = self.rib_subscriber.label_space();
                let rib = &self.ctx.rib;
                self.local_rib
                    .sr_policy
                    .set_bsid_srlb(srlb, |first, last| space.pool_for(first, last, rib));
                let mut top = self.nht_install_top();
                super::route::sr_policy_sync_reselected(&mut top);
            }
        }
    }

    /// Is `name` configured as an `encapsulation srv6` VRF?
    fn is_srv6_vrf(&self, name: &str) -> bool {
        self.vrfs.get(name).map(|c| c.encapsulation)
            == Some(super::vrf_config::BgpVrfEncapsulation::Srv6)
    }

    /// Allocate a per-VRF End.DT46 service SID from the resolved
    /// locator, with the function the VRF is configured with or else a
    /// free one. `None` when the VRF isn't srv6-mode, the locator hasn't
    /// resolved, or the function space is exhausted — the VRF then spawns
    /// SID-less and is reconciled on the next locator update.
    ///
    /// While the configured function is in use, or held for the one that
    /// had it, the VRF has an allocated one. It gets its own when that is
    /// free ([`Self::srv6_sid_hold_tick`]).
    fn alloc_vrf_sid(
        &mut self,
        name: &str,
        cfg: &super::vrf_config::BgpVrfConfig,
    ) -> Option<super::vrf::Srv6VrfSid> {
        if cfg.encapsulation != super::vrf_config::BgpVrfEncapsulation::Srv6 {
            return None;
        }
        let loc_name = self.srv6_locator_name.clone()?;
        let prefix = self.srv6_locator.as_ref().and_then(|l| l.prefix)?;
        let user = super::vrf::SidUser::Vrf(name.to_string());
        let function = match cfg.srv6_function {
            Some(function) if self.srv6_sid_pool.claim(function, user.clone()) => function,
            _ => self.srv6_sid_pool.allocate(user)?,
        };
        match crate::isis::srv6::function_addr(prefix, function) {
            Some(addr) => Some(super::vrf::Srv6VrfSid {
                addr,
                function,
                locator: loc_name,
                fixed: cfg.srv6_function == Some(function),
            }),
            None => {
                // Prefix too long to carry a 16-bit function — give the
                // function back so it isn't leaked.
                self.srv6_sid_pool.cancel(function);
                None
            }
        }
    }

    /// Register a per-VNI L2 service SID (`End.DT2U`/`End.DT2M`) with the
    /// RIB SID registry — `table_id` carries the VNI (the bridge domain).
    /// The kernel has no L2 seg6local actions, so `route_sid_install`
    /// skips netlink for these; the cradle eBPF tee is the data plane.
    pub(super) fn send_vni_l2_sid_add(
        &self,
        vni: u32,
        addr: std::net::Ipv6Addr,
        behavior: crate::rib::SidBehavior,
    ) {
        let sid = crate::rib::Sid {
            addr,
            behavior,
            context: crate::rib::SidContext::None,
            owner: crate::rib::SidOwner::new("bgp", 0),
            locator: self.srv6_locator_name.clone().unwrap_or_default(),
            allocation_type: crate::rib::SidAllocationType::Dynamic,
            ifindex: 0,
            nh6: None,
            // An End.DT2M in a VNI with a leaf AC carries its argument
            // shape, so it installs at LOC:FUNC and cradle reads the leaf
            // argument (plan §8.6, D6).
            structure: (behavior == crate::rib::SidBehavior::EndDT2M
                && self.etree_dt2m_arg_vnis.contains(&vni))
            .then(|| self.etree_arg_structure())
            .flatten(),
            table_id: vni,
            segs: Vec::new(),
            flavors: 0,
        };
        let _ = self.ctx.rib.send(crate::rib::Message::SidAdd { sid });
    }

    /// Allocate (or return the existing) `End.DT2M` SID for `vni`, carved from
    /// the resolved locator. Stable per VNI for as long as it originates;
    /// `None` when no locator has resolved or the function band is exhausted.
    fn alloc_vni_dt2m_sid(&mut self, vni: u32) -> Option<std::net::Ipv6Addr> {
        if let Some((addr, _function)) = self.evpn_dt2m_sids.get(&vni) {
            return Some(*addr);
        }
        let prefix = self.srv6_locator.as_ref().and_then(|l| l.prefix)?;
        let function = self
            .srv6_sid_pool
            .allocate(super::vrf::SidUser::Dt2m(vni))?;
        match crate::isis::srv6::function_addr(prefix, function) {
            Some(addr) => {
                self.evpn_dt2m_sids.insert(vni, (addr, function));
                // Program the local End.DT2M leaf datapath via the SID registry
                // / cradle tee: a replicated copy addressed to this SID is
                // decapsulated and BD-flooded by the cradle engine (srv6_dt2u).
                self.send_vni_l2_sid_add(vni, addr, crate::rib::SidBehavior::EndDT2M);
                Some(addr)
            }
            None => {
                self.srv6_sid_pool.cancel(function);
                None
            }
        }
    }

    /// Release `vni`'s `End.DT2M` SID back to the pool (it stopped
    /// originating). No-op if it had none (e.g. no locator was resolved).
    pub(super) fn free_vni_dt2m_sid(&mut self, vni: u32) {
        if let Some((addr, function)) = self.evpn_dt2m_sids.remove(&vni) {
            self.srv6_sid_pool.release(function);
            let _ = self.ctx.rib.send(crate::rib::Message::SidDel { addr });
        }
    }

    /// Allocate (or return the existing) `End.DT2U` SID for `vni` — the
    /// EVPN-over-SRv6 unicast service SID (RFC 9252 §6.1/§6.2), advertised
    /// on every Type-2 the VNI originates under `encapsulation srv6`.
    fn alloc_vni_dt2u_sid(&mut self, vni: u32) -> Option<std::net::Ipv6Addr> {
        if let Some((addr, _function)) = self.evpn_dt2u_sids.get(&vni) {
            return Some(*addr);
        }
        let prefix = self.srv6_locator.as_ref().and_then(|l| l.prefix)?;
        let function = self
            .srv6_sid_pool
            .allocate(super::vrf::SidUser::Dt2u(vni))?;
        match crate::isis::srv6::function_addr(prefix, function) {
            Some(addr) => {
                self.evpn_dt2u_sids.insert(vni, (addr, function));
                self.send_vni_l2_sid_add(vni, addr, crate::rib::SidBehavior::EndDT2U);
                Some(addr)
            }
            None => {
                self.srv6_sid_pool.cancel(function);
                None
            }
        }
    }

    /// Release `vni`'s `End.DT2U` SID back to the pool.
    pub(super) fn free_vni_dt2u_sid(&mut self, vni: u32) {
        if let Some((addr, function)) = self.evpn_dt2u_sids.remove(&vni) {
            self.srv6_sid_pool.release(function);
            let _ = self.ctx.rib.send(crate::rib::Message::SidDel { addr });
        }
    }

    /// Build the SRv6 L2 Service Prefix-SID attribute advertised on `vni`'s
    /// Type-2 MAC/IP and per-EVI A-D routes — this PE's `End.DT2U` SID for
    /// the VNI — with the label field its transposition needs
    /// ([`srv6_l2_evpn_service`]). `None` when no locator has resolved.
    pub(super) fn vni_dt2u_prefix_sid(
        &mut self,
        vni: u32,
    ) -> Option<(bgp_packet::PrefixSid, Option<u32>)> {
        let sid = self.alloc_vni_dt2u_sid(vni)?;
        let structure = self
            .srv6_locator
            .as_ref()
            .and_then(|l| l.service_sid_structure());
        Some(srv6_l2_evpn_service(
            sid,
            structure,
            bgp_packet::SRV6_BEHAVIOR_END_DT2U,
            self.srv6_transposition,
        ))
    }

    /// Build the SRv6 L2 Service Prefix-SID attribute advertised on `vni`'s
    /// Type-3 IMET — this PE's `End.DT2M` SID for the VNI — with the PMSI
    /// Tunnel label its transposition needs. RFC 9252 §6.3 transposes only
    /// into the label of an ingress-replication PMSI, so a caller with any
    /// other tunnel passes `ingress_replication` false and the SID goes
    /// whole. `None` when no locator has resolved (the IMET is advertised
    /// SID-less and reconciled on the next locator update).
    pub(super) fn vni_dt2m_prefix_sid(
        &mut self,
        vni: u32,
        ingress_replication: bool,
    ) -> Option<(bgp_packet::PrefixSid, Option<u32>)> {
        let sid = self.alloc_vni_dt2m_sid(vni)?;
        // A VNI with a leaf AC advertises the argument length, so peers
        // place our leaf argument (RFC 9819 §3.3, plan D6.4).
        let structure = if self.etree_dt2m_arg_vnis.contains(&vni) {
            self.etree_arg_structure()
        } else {
            self.srv6_locator
                .as_ref()
                .and_then(|l| l.service_sid_structure())
        };
        Some(srv6_l2_evpn_service(
            sid,
            structure,
            bgp_packet::SRV6_BEHAVIOR_END_DT2M,
            self.srv6_transposition && ingress_replication,
        ))
    }

    /// Allocate (or return the existing) `End.DX2` / `End.DX2V` SID for
    /// VPWS service `name` — the EVPN VPWS egress SID (RFC 9252 §6.3),
    /// advertised on the service's Type-1 Ethernet A-D per-EVI route. A
    /// VLAN-scoped service (`vlan` set) gets `End.DX2V` with the EVI as
    /// its VLAN-table id. Registry-only at this point: the cradle datapath
    /// entry is programmed by the `XconnectAdd` tee once the AC binding is
    /// known (import side), so `route_sid_install` skips the cradle
    /// LocalSid write for `EndDX2`/`EndDX2V`.
    fn alloc_vpws_dx2_sid(&mut self, name: &str) -> Option<std::net::Ipv6Addr> {
        if let Some((addr, _function)) = self.local_rib.evpn_vpws.sids.get(name) {
            return Some(*addr);
        }
        let (vid, table) = self
            .local_rib
            .evpn_vpws
            .services
            .get(name)
            .map(|s| s.vid_table())
            .unwrap_or((0, 0));
        let prefix = self.srv6_locator.as_ref().and_then(|l| l.prefix)?;
        let function = self
            .srv6_sid_pool
            .allocate(super::vrf::SidUser::Vpws(name.to_string()))?;
        match crate::isis::srv6::function_addr(prefix, function) {
            Some(addr) => {
                self.local_rib
                    .evpn_vpws
                    .sids
                    .insert(name.to_string(), (addr, function));
                let sid = crate::rib::Sid {
                    addr,
                    behavior: if vid != 0 {
                        crate::rib::SidBehavior::EndDX2V
                    } else {
                        crate::rib::SidBehavior::EndDX2
                    },
                    context: crate::rib::SidContext::None,
                    owner: crate::rib::SidOwner::new("bgp", 0),
                    locator: self.srv6_locator_name.clone().unwrap_or_default(),
                    allocation_type: crate::rib::SidAllocationType::Dynamic,
                    ifindex: 0,
                    nh6: None,
                    structure: None,
                    table_id: table,
                    segs: Vec::new(),
                    flavors: 0,
                };
                let _ = self.ctx.rib.send(crate::rib::Message::SidAdd { sid });
                Some(addr)
            }
            None => {
                self.srv6_sid_pool.cancel(function);
                None
            }
        }
    }

    /// Release VPWS service `name`'s `End.DX2`/`End.DX2V` SID back to the
    /// pool.
    pub(super) fn free_vpws_dx2_sid(&mut self, name: &str) {
        if let Some((addr, function)) = self.local_rib.evpn_vpws.sids.remove(name) {
            self.srv6_sid_pool.release(function);
            let _ = self.ctx.rib.send(crate::rib::Message::SidDel { addr });
        }
    }

    /// Build the SRv6 L2 Service Prefix-SID attribute advertised on VPWS
    /// service `name`'s Type-1 route — this PE's `End.DX2` (or, for a
    /// VLAN-scoped service, `End.DX2V`) SID — with the label field its
    /// transposition needs. `None` when no locator has resolved.
    pub(super) fn vpws_dx2_prefix_sid(
        &mut self,
        name: &str,
    ) -> Option<(bgp_packet::PrefixSid, Option<u32>)> {
        let sid = self.alloc_vpws_dx2_sid(name)?;
        let vlan_scoped = self
            .local_rib
            .evpn_vpws
            .services
            .get(name)
            .is_some_and(|s| s.vid_table().0 != 0);
        let structure = self
            .srv6_locator
            .as_ref()
            .and_then(|l| l.service_sid_structure());
        Some(srv6_l2_evpn_service(
            sid,
            structure,
            if vlan_scoped {
                bgp_packet::SRV6_BEHAVIOR_END_DX2V
            } else {
                bgp_packet::SRV6_BEHAVIOR_END_DX2
            },
            self.srv6_transposition,
        ))
    }

    /// Rebuild a [`super::vrf::Srv6VrfSid`] from a handle's preserved
    /// `(addr, function)` so a relabel / kernel-ctx respawn re-installs
    /// the *same* SID rather than churning the address.
    fn preserved_srv6(
        &self,
        cfg: &super::vrf_config::BgpVrfConfig,
        sid: Option<(std::net::Ipv6Addr, u16)>,
    ) -> Option<super::vrf::Srv6VrfSid> {
        let loc = self.srv6_locator_name.clone().unwrap_or_default();
        sid.map(|(addr, function)| super::vrf::Srv6VrfSid {
            addr,
            function,
            locator: loc.clone(),
            fixed: cfg.srv6_function == Some(function),
        })
    }

    /// First half of applying `segment-routing srv6 function` at the end
    /// of a commit: reserve the configured functions, and take the SID
    /// from everything that cannot keep it. That is a VRF whose function
    /// is another one now, and whoever was allocated a function that a VRF
    /// is configured with. The function is held then, and the VRF gets it
    /// from [`Self::srv6_sid_hold_tick`]. The VRFs in `replaced` get their
    /// SIDs from [`Self::replace_vrf_tasks`].
    ///
    /// [`Self::vrf_sids_assign`] gives what is returned here new SIDs.
    fn vrf_sids_release(&mut self, replaced: &[String]) -> MovedSids {
        self.srv6_sid_pool
            .set_reserved(self.vrfs.values().filter_map(|c| c.srv6_function).collect());
        let mut moved = MovedSids::default();

        let names: Vec<String> = self
            .vrf_registry
            .keys()
            .filter(|name| self.is_srv6_vrf(name) && !replaced.contains(name))
            .cloned()
            .collect();
        for name in names {
            let Some(kernel) = self.vrf_there(&name) else {
                continue;
            };
            let Some((addr, function)) = self.vrf_registry.get(&name).and_then(|h| h.srv6_sid)
            else {
                continue;
            };
            let Some(cfg) = self.vrfs.get(&name) else {
                continue;
            };
            let was_fixed = self
                .vrf_commit_baseline
                .get(&name)
                .is_some_and(|c| c.srv6_function == Some(function));
            let user = super::vrf::SidUser::Vrf(name.clone());
            let keeps = match cfg.srv6_function {
                Some(fixed) if fixed == function => true,
                // It stays on the SID it has until it can have its own.
                Some(fixed) => {
                    !self.srv6_sid_pool.is_free_for(fixed, &user)
                        && !self.srv6_sid_pool.is_reserved(function)
                }
                None => !was_fixed && !self.srv6_sid_pool.is_reserved(function),
            };
            if keeps {
                // The function it was allocated is the one it is
                // configured with now, or no longer: only the registry
                // says so anew.
                if was_fixed != (cfg.srv6_function == Some(function))
                    && let Some(sid) = self.preserved_srv6(cfg, Some((addr, function)))
                {
                    self.rib_subscriber
                        .send_sid_add(sid.rib_sid(kernel.table_id));
                }
                continue;
            }
            self.release_vrf_sid(&name);
            moved.vrfs.push(name);
        }

        let pool = &self.srv6_sid_pool;
        let vnis = |sids: &BTreeMap<u32, (std::net::Ipv6Addr, u16)>| -> Vec<u32> {
            sids.iter()
                .filter(|(_, (_, function))| pool.is_reserved(*function))
                .map(|(vni, _)| *vni)
                .collect()
        };
        let dt2m = vnis(&self.evpn_dt2m_sids);
        let dt2u = vnis(&self.evpn_dt2u_sids);
        moved.vpws = self
            .local_rib
            .evpn_vpws
            .sids
            .iter()
            .filter(|(_, (_, function))| pool.is_reserved(*function))
            .map(|(name, _)| name.clone())
            .collect();
        moved.ipv6_unicast = self
            .srv6_ipv6_sid
            .is_some_and(|(_, function)| pool.is_reserved(function));
        moved.l2 = !dt2m.is_empty() || !dt2u.is_empty();
        for vni in dt2m {
            self.free_vni_dt2m_sid(vni);
        }
        for vni in dt2u {
            self.free_vni_dt2u_sid(vni);
        }
        for name in &moved.vpws {
            self.free_vpws_dx2_sid(name);
        }
        if moved.ipv6_unicast {
            self.withdraw_srv6_ipv6_sid(true);
        }
        moved
    }

    /// Take its SID from the running VRF `name`.
    fn release_vrf_sid(&mut self, name: &str) {
        if let Some((addr, function)) = self
            .vrf_registry
            .get_mut(name)
            .and_then(|handle| handle.srv6_sid.take())
        {
            self.rib_subscriber.send_sid_del(addr);
            self.srv6_sid_pool.release(function);
        }
    }

    /// Functions that were released can be given to others when their hold
    /// is over. Move the VRFs that wait for one they are configured with.
    /// Not in the middle of a commit, whose end looks at all of them.
    fn srv6_sid_hold_tick(&mut self, now: std::time::Instant) {
        if self.commit_open || !self.srv6_sid_pool.has_hold_over(now) {
            return;
        }
        self.srv6_sid_pool.end_holds(now);
        let waiting: Vec<String> = self
            .vrf_registry
            .iter()
            .filter(|(name, handle)| {
                let has = handle.srv6_sid.map(|(_, function)| function);
                let wants = self.vrfs.get(*name).and_then(|c| c.srv6_function);
                has.is_some()
                    && has != wants
                    && wants.is_some_and(|function| {
                        let user = super::vrf::SidUser::Vrf(name.to_string());
                        self.srv6_sid_pool.is_free_for(function, &user)
                    })
                    && self.is_srv6_vrf(name)
                    && self.vrf_there(name).is_some()
            })
            .map(|(name, _)| name.clone())
            .collect();
        if waiting.is_empty() {
            return;
        }
        for name in &waiting {
            self.release_vrf_sid(name);
        }
        self.vrf_sids_assign(MovedSids {
            vrfs: waiting,
            ..Default::default()
        });
    }

    /// Second half: new SIDs for what [`Self::vrf_sids_release`] took them
    /// from, and the routes that carry them advertised again. The VRF
    /// tasks keep running, so no CE session is reset.
    fn vrf_sids_assign(&mut self, moved: MovedSids) {
        for name in &moved.vrfs {
            let (Some(cfg), Some(kernel)) = (self.vrfs.get(name).cloned(), self.vrf_there(name))
            else {
                continue;
            };
            // Left without one, it is started again below.
            let Some(sid) = self.alloc_vrf_sid(name, &cfg) else {
                continue;
            };
            self.rib_subscriber
                .send_sid_add(sid.rib_sid(kernel.table_id));
            if let Some(handle) = self.vrf_registry.get_mut(name) {
                handle.srv6_sid = Some((sid.addr, sid.function));
            }
            bgp_srv6_trace!(self.tracing, vrf = %name, sid = %sid.addr, "bgp: SRv6 service SID of VRF moved");
            self.retag_vrf_exports_v4(name);
            self.retag_vrf_exports_v6(name);
            self.reoriginate_vrf_type5(name);
        }

        // A VRF that has no SID exports its routes another way: one that
        // got none in place of its old one is started again.
        let restart: Vec<String> = moved
            .vrfs
            .iter()
            .filter(|name| {
                self.vrf_registry
                    .get(*name)
                    .is_some_and(|handle| handle.srv6_sid.is_none())
                    && self.vrf_there(name).is_some()
            })
            .cloned()
            .collect();
        if !restart.is_empty() {
            self.replace_vrf_tasks(restart.clone(), restart);
        }

        if moved.ipv6_unicast {
            self.install_srv6_ipv6_sid();
            self.reoriginate_srv6_ipv6();
        }
        if moved.l2 {
            self.evpn_reoriginate_l2();
        }
        for name in &moved.vpws {
            self.vpws_reconcile(name);
        }
        if !moved.vrfs.is_empty() {
            self.reconcile_mup_segment();
        }
    }

    /// Re-seed the SID pool and re-allocate every running srv6 VRF's
    /// End.DT46 SID against the current locator. Driven by
    /// [`Self::process_sr_rx`] on a locator prefix change.
    fn reconcile_srv6_vrfs(&mut self) {
        // The locator prefix moved, so every previously-issued function
        // maps to a now-invalid address. Throw the pool away and
        // re-allocate from the base under the new prefix.
        self.srv6_sid_pool.reset();
        // Per-VNI End.DT2M / End.DT2U SIDs were carved from the same pool;
        // drop them so the next (re)origination re-allocates under the new
        // prefix.
        self.evpn_dt2m_sids.clear();
        self.evpn_dt2u_sids.clear();
        // Same for the per-service VPWS End.DX2 SIDs.
        self.local_rib.evpn_vpws.sids.clear();
        let srv6_vrfs: Vec<String> = self
            .vrf_registry
            .keys()
            .filter(|name| self.is_srv6_vrf(name))
            .cloned()
            .collect();
        for name in srv6_vrfs {
            self.resid_vrf(&name);
        }
        // The SIDs just changed under stable RD+router-id keys — re-advertise
        // any `segment direct` DSD route with the new End.DT46 SID.
        self.reconcile_mup_segment();
    }

    /// `segment-routing srv6 ipv6-unicast` toggle. Enables or disables
    /// End.DT6 SID origination for the global IPv6 unicast table and
    /// reconciles the instance SID against the current locator. The pool
    /// is *not* reset here (unlike a locator change), so a withdrawn
    /// function is returned to the pool for reuse.
    pub fn set_srv6_ipv6_unicast(&mut self, enabled: bool) {
        if self.srv6_ipv6_unicast == enabled {
            return;
        }
        self.srv6_ipv6_unicast = enabled;
        self.withdraw_srv6_ipv6_sid(true);
        self.install_srv6_ipv6_sid();
        self.reoriginate_srv6_ipv6();
    }

    /// `segment-routing srv6 transposition` toggle: re-advertise every
    /// SRv6 VRF's exported routes (and their EVPN Type-5 copies), and every
    /// EVPN Type-1, Type-2 and Type-3 this PE originates, with the
    /// Prefix-SID and label the new setting gives them. The SIDs do not
    /// change, so no VRF is respawned and no CE session bounces.
    pub fn set_srv6_transposition(&mut self, enabled: bool) {
        if self.srv6_transposition == enabled {
            return;
        }
        self.srv6_transposition = enabled;
        let srv6_vrfs: Vec<String> = self
            .vrf_registry
            .keys()
            .filter(|name| self.is_srv6_vrf(name))
            .cloned()
            .collect();
        for name in srv6_vrfs {
            self.retag_vrf_exports_v4(&name);
            self.retag_vrf_exports_v6(&name);
            self.reoriginate_vrf_type5(&name);
        }
        // The EVPN L2 routes carry their SIDs the same way (RFC 9252 §6).
        self.evpn_reoriginate_l2();
        let vpws: Vec<String> = self.local_rib.evpn_vpws.services.keys().cloned().collect();
        for name in vpws {
            self.evpn_originate_vpws(&name);
        }
    }

    /// Withdraw the instance global-IPv6 End.DT6 SID, if installed, and
    /// clear the precomputed export. `release` returns the function to
    /// the SID pool — pass `false` on the locator-change path where the
    /// caller already `reset()` the pool (the old function no longer
    /// exists in it; releasing would corrupt the free list, same caveat
    /// as [`Self::resid_vrf`]).
    fn withdraw_srv6_ipv6_sid(&mut self, release: bool) {
        if let Some((addr, function)) = self.srv6_ipv6_sid.take() {
            self.rib_subscriber.send_sid_del(addr);
            if release {
                self.srv6_sid_pool.release(function);
            }
        }
        self.srv6_ipv6_export = None;
    }

    /// Allocate + install the instance global-IPv6 End.DT6 SID when
    /// `srv6_ipv6_unicast` is on and the locator has resolved, and build
    /// the [`Srv6Ipv6Export`] the egress path stamps onto locally-
    /// originated routes. No-op when disabled, unresolved, already
    /// installed, or the function space is exhausted (origination then
    /// stays SID-less until the next locator update). Unlike a per-VRF
    /// End.DT46, the End.DT6 decaps into the main table (`table_id` 0),
    /// which always exists — so there is no kernel-presence gate.
    fn install_srv6_ipv6_sid(&mut self) {
        if !self.srv6_ipv6_unicast || self.srv6_ipv6_sid.is_some() {
            return;
        }
        // Snapshot locator-derived values before the mutable pool /
        // subscriber calls so the immutable borrow doesn't conflict.
        let (prefix, nexthop, structure, loc_name) = {
            let Some(locator) = self.srv6_locator.as_ref() else {
                return;
            };
            let (Some(prefix), Some(nexthop)) = (locator.prefix, locator.node_sid_addr()) else {
                return;
            };
            (
                prefix,
                nexthop,
                locator.service_sid_structure(),
                self.srv6_locator_name.clone().unwrap_or_default(),
            )
        };
        let Some(function) = self
            .srv6_sid_pool
            .allocate(super::vrf::SidUser::Ipv6Unicast)
        else {
            return;
        };
        let Some(addr) = crate::isis::srv6::function_addr(prefix, function) else {
            self.srv6_sid_pool.cancel(function);
            return;
        };
        self.rib_subscriber.send_sid_add(crate::rib::Sid {
            addr,
            behavior: crate::rib::SidBehavior::EndDT6,
            context: crate::rib::SidContext::None,
            owner: crate::rib::SidOwner::new("bgp", 0),
            locator: loc_name,
            allocation_type: crate::rib::SidAllocationType::Dynamic,
            ifindex: 0,
            nh6: None,
            structure: None,
            table_id: 0,
            flavors: 0,
            segs: Vec::new(),
        });
        self.srv6_ipv6_sid = Some((addr, function));
        self.srv6_ipv6_export = Some(Srv6Ipv6Export {
            prefix_sid: srv6_l3_service_prefix_sid(
                addr,
                structure,
                bgp_packet::SRV6_BEHAVIOR_END_DT6,
            ),
            nexthop,
        });
        bgp_srv6_trace!(
            self.tracing,
            sid = %addr,
            "bgp: global IPv6 unicast End.DT6 SID installed"
        );
    }

    /// Re-originate every locally-originated IPv6 unicast route (both
    /// `network` and redistribute) so its Loc-RIB attr picks up — or
    /// drops — the global End.DT6 Prefix-SID after a locator or
    /// `ipv6-unicast` change.
    /// The connected/static route delivery and the locator resolution
    /// race, so re-stamping after the fact keeps the SID consistent
    /// regardless of arrival order.
    fn reoriginate_srv6_ipv6(&mut self) {
        let networks: Vec<ipnet::Ipv6Net> = self.networks_v6.iter().copied().collect();
        for prefix in networks {
            self.route_add_v6(prefix);
        }
        let uni = bgp_packet::AfiSafi::new(bgp_packet::Afi::Ip6, bgp_packet::Safi::Unicast);
        let sources: Vec<crate::bgp::config::BgpRedistSource> = self
            .redistribute
            .keys()
            .filter(|(afi_safi, _)| *afi_safi == uni)
            .map(|(_, source)| *source)
            .collect();
        for source in sources {
            self.redist_resync(uni, source);
        }
    }

    /// Respawn `name`'s per-VRF task with a freshly-allocated End.DT46
    /// SID (or none, if the locator is now unresolved). Withdraws the
    /// old SID first. Mirrors [`Self::relabel_vrf`] but swaps the
    /// service SID rather than the MPLS label. Assumes the SID pool was
    /// already reset by the caller, so it does not free the old
    /// function (it no longer exists in the pool).
    fn resid_vrf(&mut self, name: &str) {
        let Some(cfg) = self.vrfs.get(name).cloned() else {
            return;
        };
        // An instance without its VRF holds no SID, and is given none.
        // One whose VRF is being deleted still has the SID of the pool
        // that was reset: that goes now, with nothing in its place, and
        // the function is not released a second time when the VRF is
        // gone.
        if self.vrf_there(name).is_none() {
            if let Some(handle) = self.vrf_registry.get_mut(name)
                && let Some((addr, _function)) = handle.srv6_sid.take()
            {
                self.rib_subscriber.send_sid_del(addr);
            }
            return;
        }
        let preserved_label = if let Some(handle) = self.vrf_registry.remove(name) {
            super::vrf::despawn_bgp_vrf(name, &handle, &self.rib_subscriber, &self.policy_tx);
            self.unregister_vrf_show(name);
            self.peer_index.retain(|_, owner| owner != name);
            // Withdraw the stale SID by its (old-prefix) address.
            if let Some((addr, _function)) = handle.srv6_sid {
                self.rib_subscriber.send_sid_del(addr);
            }
            handle.label
        } else {
            return;
        };
        let kernel = self.vrf_there(name);
        let srv6 = self.alloc_vrf_sid(name, &cfg);
        let new_handle = self.spawn_vrf_task(name, &cfg, preserved_label, kernel, srv6);
        self.seed_mup_segment_catalog(&new_handle);
        self.register_vrf_show(name, &new_handle);
        self.vrf_registry.insert(name.to_string(), new_handle);
        self.reconcile_local_imports();
        self.reimport_vrf(name);
        // Re-seed the respawned VRF with the colour-steering snapshot.
        self.broadcast_colour_steering();
        bgp_srv6_trace!(self.tracing, vrf = %name, "bgp: reconciled SRv6 service SID for VRF");
    }

    /// Update the BGP router-id and propagate it to every peer's
    /// `router_id` snapshot. `Peer::new` captures `bgp.router_id` at
    /// peer-create time; without this propagation, peers configured
    /// before the router-id was known would emit OPEN messages with
    /// `0.0.0.0` in the BGP Identifier field forever.
    ///
    /// Both inputs — operator config (`router bgp global router-id`)
    /// and the RIB-derived auto-pick (`RibRx::RouterIdUpdate`) — land
    /// here through `refresh_router_id`, which resolves their
    /// precedence (configured wins). Don't call this with a raw input
    /// value from either source; update the source field and refresh.
    ///
    /// A neighbor knows us by the identifier in our OPEN, and our inbound
    /// loop checks (ORIGINATOR_ID, CLUSTER_LIST) move to the new one at
    /// once, so every session that has sent an OPEN is reset to send
    /// another, as FRR, IOS and Junos do (review finding #21); the VRF
    /// tasks on the global router-id are respawned for the same reason.
    pub fn set_router_id(&mut self, router_id: Ipv4Addr) {
        if self.router_id == router_id {
            return;
        }
        // EVPN RD = `<router-id>:<VNI>` (RFC 8365 §5.1.2). When
        // router-id changes, every locally-originated route is now
        // sitting under a stale RD that no peer (and no future
        // re-originate) will withdraw. Drain the local FDB cache and
        // withdraw under the OLD router-id BEFORE flipping the field,
        // then re-originate under the NEW value below. Skips the
        // withdraw when the old router-id is unspecified (initial
        // 0.0.0.0 → operator value transition — nothing was ever
        // originated under the all-zero RD because
        // `evpn_originate_macip` gates on a valid router-id) or when
        // `advertise_all_vni` is off (we never originated, so nothing
        // to withdraw).
        let old_router_id = self.router_id;
        let advertising = self.advertise_all_vni;
        if advertising && !old_router_id.is_unspecified() {
            if !self.local_fdb.is_empty() {
                let entries: Vec<FdbEntry> = self.local_fdb.values().cloned().collect();
                for entry in entries {
                    self.evpn_withdraw_macip(&entry);
                }
            }
            // Same RD-rebind story for Type-3 (IMET): each VXLAN's
            // outbound IMET is keyed by the local router-id-derived
            // RD; a router-id change requires withdrawing under the
            // old RD and re-originating under the new.
            if !self.local_vxlans.is_empty() {
                let vxlans: Vec<(u32, std::net::IpAddr)> =
                    self.local_vxlans.iter().map(|(k, v)| (*k, *v)).collect();
                for (vni, vtep_local) in vxlans {
                    self.evpn_withdraw_imet(vni, vtep_local);
                }
            }
        }

        // The ES routes are keyed by an RD with the router-id in it, and the
        // Type-4 also by the VTEP: the old router-id, unless `vtep-source` is
        // set. Withdraw the old ones of every configured ES — independent of
        // advertise-all-vni (ES origination gates only on the router-id).
        if !old_router_id.is_unspecified() {
            let old_source = self.evpn_local_source();
            for (esi, _) in self.evpn_segments() {
                self.evpn_withdraw_es_routes(esi, old_source);
            }
            // VPWS Type-1s are keyed by the <router-id>:<evi> RD — same
            // rebind story; withdraw under the old id before it changes.
            let vpws_names: Vec<String> =
                self.local_rib.evpn_vpws.services.keys().cloned().collect();
            for name in vpws_names {
                self.evpn_withdraw_vpws(&name);
            }
        }

        self.router_id = router_id;
        let mut resets = Vec::new();
        for (_, peer) in self.peers.iter_mut_all() {
            peer.router_id = router_id;
            // Every session that sent an OPEN carrying the old identifier.
            if matches!(
                peer.state,
                super::peer::State::OpenSent
                    | super::peer::State::OpenConfirm
                    | super::peer::State::Established
            ) {
                if peer.state == super::peer::State::Established {
                    peer.down_reason = Some(super::peer::PeerDownReason::RouterIdChange);
                }
                resets.push(peer.ident);
            }
        }
        // Reset them here, as a queued `Event::Stop` would: the bounded
        // event queue may be full, and a lost reset leaves the neighbor on
        // the old identifier (review follow-up on #21).
        for ident in resets {
            self.process_msg(Message::Event(ident, super::peer::Event::Stop));
        }
        if !self.commit_open {
            self.respawn_vrfs_on_router_id();
        }

        // Re-originate under the new router-id so the cache contents
        // come back into the local-RIB / wire under the right RD.
        // Same gate as the false→true advertise-all-vni replay; the
        // `evpn_originate_macip` body re-checks both conditions, so
        // an unspecified `router_id` here is a safe no-op.
        if advertising && !router_id.is_unspecified() {
            if !self.local_fdb.is_empty() {
                let entries: Vec<FdbEntry> = self.local_fdb.values().cloned().collect();
                for entry in entries {
                    self.evpn_originate_macip(&entry);
                }
            }
            if !self.local_vxlans.is_empty() {
                let vxlans: Vec<(u32, std::net::IpAddr)> =
                    self.local_vxlans.iter().map(|(k, v)| (*k, *v)).collect();
                for (vni, vtep_local) in vxlans {
                    self.evpn_originate_imet(vni, vtep_local);
                }
            }
        }

        // Re-originate the ES routes (Type-4, per-ES and per-EVI A-D) under
        // the new router-id (the inverse of the withdraw above; gated only
        // on a valid router-id), carrying each ES's redundancy mode.
        if !router_id.is_unspecified() {
            self.evpn_originate_es_routes_all();
            // The election's "me" moved with the router-id (absent a
            // `vtep-source`): re-derive the DF roles teed to cradle.
            self.evpn_es_df_sync();
            // Re-originate VPWS Type-1s under the new router-id RD (the
            // originate body re-checks that the config is complete).
            let vpws_names: Vec<String> =
                self.local_rib.evpn_vpws.services.keys().cloned().collect();
            for name in vpws_names {
                self.evpn_originate_vpws(&name);
            }
        }

        // MUP DSD NLRIs embed the router-id (RD + router-id); a router-id
        // change rebinds the key, so withdraw the old-keyed DSD and
        // re-originate under the new — `reconcile_mup_segment` does both.
        self.reconcile_mup_segment();
        // The E-Tree leaf-label route's RD is `<router-id>:0` too; the
        // originate body withdraws the old-RD route itself.
        self.evpn_originate_etree_leaf_ad();
    }

    /// Recompute the effective BGP Identifier from its two sources —
    /// configured `global router-id` wins, RIB-derived second — and
    /// propagate it. Falls back to 0.0.0.0 only when neither exists
    /// (pre-config cold start, or identifier deleted before any
    /// interface address was learned).
    pub fn refresh_router_id(&mut self) {
        let effective = self
            .router_id_config
            .or(self.rib_router_id)
            .unwrap_or(Ipv4Addr::UNSPECIFIED);
        self.set_router_id(effective);
    }

    /// `RibRx::RouterIdUpdate` handler: remember the RIB-derived
    /// value and refresh. A configured `global router-id` keeps
    /// winning (the update is stored, not applied), so a later
    /// identifier delete can still fall back to it — the IS-IS
    /// `rib_router_id` pattern, replacing the old last-writer-wins
    /// behavior where this push stomped the configured value.
    pub fn rib_router_id_update(&mut self, router_id: Ipv4Addr) {
        self.rib_router_id = (!router_id.is_unspecified()).then_some(router_id);
        self.refresh_router_id();
    }

    pub fn pcallback_add(&mut self, path: &str, cb: PCallback) {
        self.pcallbacks.insert(path.to_string(), cb);
    }

    /// Drive one chunk of a peer's resumable IPv4 sync cursor (Tier
    /// 1a), re-arming the next tick until the dump completes. Fired by
    /// the `sync_tick_rx` arm of the event loop. A tick for a peer that
    /// has dropped Established or already finished its cursor is a
    /// no-op (the cursor is cleared on leaving Established).
    fn drive_sync_v4(&mut self, ident: usize) {
        // Active + Tier 1b backpressure in one mutable borrow: a tick
        // for a dropped/finished peer is a no-op; a peer whose egress is
        // backed up (a slow socket letting UPDATEs pile up) parks the
        // cursor and re-polls shortly — the writer drains during the
        // delay, bounding in-flight memory instead of letting a large
        // dump outrun the peer. The gauge is published by
        // `peer_start_writer`; park/resume is logged once per transition.
        let backed_up = {
            let Some(peer) = self.peers.get_mut_by_idx(ident) else {
                return;
            };
            if !(peer.state.is_established() && peer.sync_v4.is_some()) {
                return;
            }
            let depth = peer.egress_depth.load(std::sync::atomic::Ordering::Relaxed);
            let over = depth >= sync_egress_high_water();
            // Read the gate and the peer address before taking the
            // `&mut` on the cursor — `bgp_adj_out_trace!` needs `&peer`,
            // which `sync_v4.as_mut()` would conflict with.
            let trace = peer.trace_adj_out();
            // The same gate, opened by a monitor (see `bgp_adj_out_trace!`).
            let monitor = !trace && peer.monitor_adj_out();
            let address = peer.address;
            if let Some(cursor) = peer.sync_v4.as_mut() {
                let transition = if over && !cursor.parked {
                    cursor.parked = true;
                    Some("bgp: v4 sync parked (egress backpressure)")
                } else if !over && cursor.parked {
                    cursor.parked = false;
                    Some("bgp: v4 sync resumed")
                } else {
                    None
                };
                if let Some(msg) = transition {
                    if trace {
                        tracing::info!(
                            proto = "bgp",
                            category = "adj-out",
                            peer = %address,
                            ident,
                            depth,
                            "{msg}"
                        );
                    } else if monitor {
                        tracing::info!(
                            target: crate::rib::monitor::MONITOR_TARGET,
                            proto = "bgp",
                            category = "adj-out",
                            peer = %address,
                            ident,
                            depth,
                            "{msg}"
                        );
                    }
                }
            }
            over
        };
        if backed_up {
            let tx = self.sync_tick_tx.clone();
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(SYNC_PARK_MS)).await;
                let _ = tx.send(ident);
            });
            return;
        }
        let chunk = super::route::sync_chunk_size().unwrap_or(1000);

        let import_dispatcher = super::vrf::VrfImportDispatcher {
            rib_known_vrfs: &self.rib_known_vrfs,
            vrf_registry: &self.vrf_registry,
        };
        let mut bgp_ref = BgpTop {
            router_id: &self.router_id,
            srv6_ipv6_export: self.srv6_ipv6_export.as_ref(),
            local_rib: &mut self.local_rib,
            shard: &mut self.shard,
            tx: &self.tx,
            rib_client: &self.ctx.rib,
            attr_store: &mut self.attr_store,
            update_groups: &mut self.update_groups,
            interface_addrs: &self.interface_addrs,
            vrf_export: None,
            color_policy: Some(&self.color_policy),
            flex_algo_routes: Some(&self.flex_algo_routes),
            flex_algo_srv6_routes: Some(&self.flex_algo_srv6_routes),
            vrf_import: Some(&import_dispatcher),
            nexthop_cache: Some(&mut self.nexthop_cache),
            vrf_transport_v4: None,
            vrf_transport_v6: None,
            as_sets_withdraw: self.as_sets_withdraw,
        };
        let Some(peer) = self.peers.get_mut_by_idx(ident) else {
            return;
        };
        let done = super::route::route_sync_v4_chunk(peer, &mut bgp_ref, chunk);
        if !done {
            // Re-arm; unbounded channel, so this never drops.
            let _ = self.sync_tick_tx.send(ident);
        }
    }

    pub fn process_msg(&mut self, msg: Message) {
        match msg {
            Message::Event(ident, event) => {
                // Inbound BGP message tracing (recv direction), gated by
                // the peer's effective (instance ∪ per-neighbor) config.
                if let Some(peer) = self.peers.get_by_idx(ident) {
                    match &event {
                        Event::BGPOpen(..) => {
                            bgp_packet_trace!(peer, PacketKind::Open, Direction::Recv, "recv OPEN")
                        }
                        Event::UpdateMsg(..) => {
                            bgp_packet_trace!(
                                peer,
                                PacketKind::Update,
                                Direction::Recv,
                                "recv UPDATE"
                            )
                        }
                        Event::KeepAliveMsg(..) => {
                            bgp_packet_trace!(
                                peer,
                                PacketKind::Keepalive,
                                Direction::Recv,
                                "recv KEEPALIVE"
                            )
                        }
                        Event::NotifMsg(..) => {
                            bgp_packet_trace!(
                                peer,
                                PacketKind::Notification,
                                Direction::Recv,
                                "recv NOTIFICATION"
                            )
                        }
                        Event::RouteRefreshMsg(..) => {
                            bgp_packet_trace!(
                                peer,
                                PacketKind::RouteRefresh,
                                Direction::Recv,
                                "recv ROUTE-REFRESH"
                            )
                        }
                        _ => {}
                    }
                }
                // Capture peer state before the FSM mutates it so we
                // can detect the "session just ended" transition for
                // dynamic-peer GC below.
                let prev_state = self.peers.get_by_idx(ident).map(|p| p.state);
                let prev_eor = self.peers.get_by_idx(ident).map(|p| p.eor_received.len());
                // BMP: should this event end the session, a Peer Down
                // carries the NOTIFICATION it brought.
                let bmp_notification = match &event {
                    Event::NotifMsg(_, packet) if self.bmp.is_active() => {
                        Some(super::bmp::event::notification_bytes(packet))
                    }
                    _ => None,
                };

                // The global v4vpn ingest path uses this dispatcher
                // to fan accepted VPNv4 routes out to every VRF
                // whose `import_rts_v4` matches. Borrows are
                // disjoint from the BgpTop mutable refs below
                // (`rib_known_vrfs` and `vrf_registry` are different
                // fields).
                let import_dispatcher = super::vrf::VrfImportDispatcher {
                    rib_known_vrfs: &self.rib_known_vrfs,
                    vrf_registry: &self.vrf_registry,
                };

                let mut bgp_ref = BgpTop {
                    router_id: &self.router_id,
                    srv6_ipv6_export: self.srv6_ipv6_export.as_ref(),
                    local_rib: &mut self.local_rib,
                    shard: &mut self.shard,
                    tx: &self.tx,
                    rib_client: &self.ctx.rib,
                    attr_store: &mut self.attr_store,
                    update_groups: &mut self.update_groups,
                    interface_addrs: &self.interface_addrs,
                    vrf_export: None,
                    color_policy: Some(&self.color_policy),
                    flex_algo_routes: Some(&self.flex_algo_routes),
                    flex_algo_srv6_routes: Some(&self.flex_algo_srv6_routes),
                    vrf_import: Some(&import_dispatcher),
                    nexthop_cache: Some(&mut self.nexthop_cache),
                    vrf_transport_v4: None,
                    vrf_transport_v6: None,
                    as_sets_withdraw: self.as_sets_withdraw,
                };

                fsm(
                    &mut bgp_ref,
                    &mut self.peers,
                    ident,
                    event,
                    self.shards.as_ref(),
                );

                // FSM-transition tracing: compare the captured pre-FSM
                // state with the state the FSM left the peer in.
                if let (Some(prev), Some(peer)) = (prev_state, self.peers.get_by_idx(ident))
                    && peer.state != prev
                {
                    bgp_fsm_trace!(
                        peer,
                        from = prev.to_str(),
                        to = peer.state.to_str(),
                        "FSM transition"
                    );
                }

                if self.bmp.is_active() {
                    self.bmp_session_transition(ident, prev_state, bmp_notification);
                }

                // RFC 8214 §5: a Type-4 that arrived (or was withdrawn) in
                // this batch changed an Ethernet Segment's DF-election
                // candidate set. Re-elect the affected VPWS services'
                // roles now that the `BgpTop` borrow has ended —
                // re-originating a Type-1 needs full `self` (SID pool,
                // peers). Cheap no-op when nothing was marked.
                self.vpws_df_drain();

                // Tier 1a: a peer that just got a fresh resumable v4
                // sync cursor (set by `route_sync` inside the FSM) is
                // enqueued here exactly once — the kick needs full
                // `self` for `sync_tick_tx`; the continuation re-arms
                // from `drive_sync_v4`.
                let kick = self
                    .peers
                    .get_mut_by_idx(ident)
                    .and_then(|p| p.sync_v4.as_mut())
                    .filter(|c| c.fresh)
                    .map(|c| c.fresh = false)
                    .is_some();
                if kick {
                    let _ = self.sync_tick_tx.send(ident);
                }

                // A2 step ④: at N>1 the v4-unicast session-up dump runs
                // shard-parallel (`DumpV4`) instead of the main-loop cursor.
                // `route_sync` skipped its v4 block above, so broadcast the
                // dump to the pool here — it needs full `self` for the
                // per-req_id barrier. No-op at N=1 (no pool), where the
                // cursor / legacy `route_sync_ipv4` already ran the dump,
                // for a peer `route_sync` gave the cursor at N>1
                // (`suppress-fib-pending`, review finding #30), and for a
                // peer that did not negotiate IPv4 unicast.
                let became_established = prev_state.is_some_and(|s| !s.is_established())
                    && self
                        .peers
                        .get_by_idx(ident)
                        .is_some_and(|p| p.state.is_established());
                if became_established {
                    self.broadcast_dump_v4(ident);
                }

                // Pin (or drop) the session↔interface mapping for
                // fast-external-failover: snapshot on the transition
                // into Established — while the connection is up the
                // local socket address resolves the link
                // unambiguously — and clear when the session ends, so
                // the link-down sweep never acts on a stale mapping.
                // The local address itself is kept past the session
                // (`Peer::session_local_addr`): it is what a neighbor
                // that is not established resolves from, until another
                // connection establishes.
                {
                    let subnets = &self.connected_subnets;
                    if let Some(peer) = self.peers.get_mut_by_idx(ident) {
                        if became_established {
                            peer.keep_session_local_addr();
                            peer.session_ifindex = peer.resolve_session_ifindex(subnets);
                        } else if !peer.state.is_established() {
                            peer.session_ifindex = None;
                        }
                    }
                }
                // The single-hop BFD key reads the same address, so this
                // is the moment it can change: put the BFD session where
                // the BGP session is now, not at whatever address event
                // comes next. Until then a neighbor configured by
                // link-local address had a BFD session with no interface
                // to send on. A session on the interface its key already
                // names, and one that rides none, are not touched. One
                // whose interface changes is moved there by BFD in place
                // (`ClientReq::Rekey`): the neighbor sees nothing, and the
                // BGP session that has just come up is not reset.
                if became_established {
                    super::config::bfd_apply_ident(self, ident);
                }

                self.gc_dynamic_peer_if_session_ended(ident, prev_state);
                super::max_prefix::reap_released(self, ident);

                // A session came up, ended or brought an End-of-RIB: a
                // network may be waiting for it.
                let peer = self.peers.get_by_idx(ident);
                if (peer.map(|p| p.state) != prev_state
                    || peer.map(|p| p.eor_received.len()) != prev_eor)
                    && self.networks.any_waits()
                    && !self.commit_open
                {
                    self.networks_reconcile();
                }
            }
            Message::Accept(socket, sockaddr) => {
                // If the source IP is claimed by a per-VRF task,
                // hand the connection off there. The receiving task
                // picks up the stream from `BgpVrfMsg::Accept` and
                // continues the FSM. Unclaimed addresses fall
                // through to the existing global-instance accept
                // path — that's how default-VRF peers and the
                // dynamic-neighbor fallback still work.
                //
                // NOTE: this per-VRF forward is the PRE-RESPAWN
                // FALLBACK, not the primary path. Each per-VRF task
                // now opens its own VRF-bound (`SO_BINDTODEVICE`)
                // listener (`BgpVrf::open_listeners`), and the kernel
                // routes a SYN arriving on a VRF-enslaved interface to
                // that device-bound socket in preference to this
                // (device-unbound) global listener. So in steady state
                // a VRF CE's inbound never reaches here. It only does
                // during the window between a placeholder-ctx spawn
                // (kernel VRF not yet known → no ifname → no listener)
                // and the kernel-ctx respawn that opens the listener —
                // `net.ipv4.tcp_l3mdev_accept = 1` lets this global
                // socket catch the l3mdev SYN in the meantime. The
                // detour is therefore intentionally retained, not dead
                // code: deleting it would silently regress passive
                // accept for a VRF whose BGP config commits before RIB
                // learns its kernel device, if the PE side is passive.
                let src_ip = sockaddr.ip();
                if let Some(vrf_name) = self.peer_index.get(&src_ip).cloned()
                    && let Some(handle) = self.vrf_registry.get(&vrf_name)
                {
                    let msg = super::vrf::msg::BgpVrfMsg::Accept(socket, sockaddr);
                    if handle.inbox.send(msg).is_err() {
                        tracing::warn!(
                            peer = %src_ip,
                            vrf = %vrf_name,
                            "bgp: VRF task gone while routing inbound accept; dropping connection",
                        );
                    }
                } else {
                    accept(self, socket, sockaddr);
                }
            }
            Message::FlushUpdateGroupIpv4(group_id) => {
                super::update_group::flush_ipv4(
                    &mut self.update_groups,
                    &mut self.peers,
                    &self.tx,
                    &group_id,
                    &self.interface_addrs,
                );
            }
            Message::FlushUpdateGroupIpv6(group_id) => {
                super::update_group::flush_ipv6(
                    &mut self.update_groups,
                    &mut self.peers,
                    &self.tx,
                    &group_id,
                );
            }
            Message::FlushDoneIpv4(group_id, deltas) => {
                let resync = super::update_group::flush_done_ipv4(
                    &mut self.update_groups,
                    &mut self.peers,
                    &self.tx,
                    &group_id,
                    deltas,
                    &self.interface_addrs,
                    self.router_id,
                    self.as_sets_withdraw,
                );
                // Peers moved out of this group once its job completed
                // (`regroup_if_stale`): re-sync them under their new egress
                // transform, replacing whatever they were skipped for while
                // frozen.
                for ident in resync {
                    super::peer::apply_soft_out_peer(self, ident);
                }
            }
            Message::FlushDoneIpv6(group_id, deltas) => {
                let resync = super::update_group::flush_done_ipv6(
                    &mut self.update_groups,
                    &mut self.peers,
                    &self.tx,
                    &group_id,
                    deltas,
                    self.router_id,
                    self.as_sets_withdraw,
                );
                // Peers moved out of this group once its job completed
                // (`regroup_if_stale`): re-sync them under their new egress
                // transform, replacing whatever they were skipped for while
                // frozen.
                for ident in resync {
                    super::peer::apply_soft_out_peer(self, ident);
                }
            }
            Message::BgpLs { add, withdraw } => {
                // Locally-produced BGP-LS (IS-IS producer, RFC 9552):
                // store into / remove from the `bgp_ls` Loc-RIB as
                // Originated, then advertise the delta to every peer
                // that negotiated the family.
                //
                // The producer already diffs against what it advertised
                // last, so a message only carries genuine changes —
                // there is no Adj-RIB-Out here to re-filter them
                // against, in the same direct-emit shape SR Policy
                // origination uses.
                for nlri in &withdraw {
                    super::route::route_bgpls_withdraw_originated(nlri, &mut self.local_rib);
                    super::route::bgpls_origin_withdraw(self, nlri);
                }
                for (nlri, ls_attr) in add {
                    super::route::route_bgpls_originate(
                        nlri.clone(),
                        ls_attr,
                        &mut self.local_rib,
                        &mut self.attr_store,
                    );
                    // Re-read the interned attribute the Loc-RIB now
                    // holds, so the wire carries exactly what
                    // `show bgp link-state` renders.
                    if let Some(rib) = self.local_rib.bgp_ls.selected.get(&nlri) {
                        let attr = (*rib.attr).clone();
                        let weight = rib.weight;
                        super::route::bgpls_origin_reach(self, &nlri, &attr, weight);
                    }
                }
            }
            Message::MupC(ev) => {
                // A session/association change from the in-process MUP
                // controller. Drive MUP route origination, then record it
                // in the read-only view `show bgp mup-c`
                // renders.
                use crate::mup_c::inst::MupCEvent;
                match &ev {
                    // VRF-first origination: dispatch the session to the
                    // matching VRF task(s), which build the RD-free ST NLRI and
                    // export it back. A Modification (SessionUp for an existing
                    // seid) is handled per-VRF: the `MupOriginate` handler
                    // re-exports in place when the rebuilt NLRI key is
                    // unchanged (a handover only moves off-key tunnel fields)
                    // and withdraws only the prior exports whose key changed.
                    MupCEvent::SessionUp(session) => {
                        super::vrf::dispatch_mup_session(&self.vrfs, &self.vrf_registry, session)
                    }
                    MupCEvent::SessionDown { seid } => {
                        super::vrf::withdraw_mup_session(&self.vrf_registry, *seid)
                    }
                    MupCEvent::AssocDown { peer } => {
                        // The peer's sessions are about to drop from the
                        // view; withdraw their routes first.
                        let seids: Vec<u64> = self
                            .mup_c_view
                            .sessions
                            .iter()
                            .filter(|(_, s)| s.peer == *peer)
                            .map(|(seid, _)| *seid)
                            .collect();
                        for seid in seids {
                            super::vrf::withdraw_mup_session(&self.vrf_registry, seid);
                        }
                    }
                    MupCEvent::Listener { .. } | MupCEvent::AssocUp { .. } => {}
                }
                self.mup_c_view.apply(ev);
            }
            Message::BmpSent(note) => {
                self.bmp.sent_noted(note, &self.peers);
            }
            Message::Bmp(notice) => {
                let identity = self.bmp_identity();
                self.bmp_relay(&notice);
                if let Some(due) = self.bmp.notice(notice, &self.tracing, identity) {
                    self.bmp_stats_due(due);
                }
            }
            Message::Relisten => {
                // Intercepted in `event_loop` before this dispatcher
                // (the rebind is async, this method is not). Nothing to
                // do if one slips through another path.
            }
            Message::EsHoldExpired { name, until } => {
                self.es_hold_expired(&name, until);
            }
            Message::NetworksWake { due } => self.networks_wake(due),
            Message::EvpnDadRecover { key, until } => {
                self.evpn_dad_recover(key, until);
            }
            Message::EsCarveDue { esi, at } => {
                self.es_carve_due(esi, at);
            }
        }
    }

    /// GC a `PeerOrigin::Dynamic` peer whose session just ended.
    ///
    /// Triggered after every FSM call in [`Self::process_msg`]. The
    /// condition is `prev_state ∈ {OpenSent, OpenConfirm, Established}`
    /// AND `current_state ∈ {Idle, Active}` — i.e. the peer had a real
    /// TCP session in flight that is now gone. Removing the peer
    /// frees its `listen-limit` slot; the next inbound SYN from the
    /// same source re-materializes via the accept path.
    ///
    /// Static peers are untouched — they stay in `PeerMap` so a config
    /// change or reconnect attempt can revive them.
    pub(super) fn gc_dynamic_peer_if_session_ended(
        &mut self,
        ident: usize,
        prev_state: Option<super::peer::State>,
    ) {
        use super::peer::State;
        use super::peer_key::PeerOrigin;

        let Some(prev) = prev_state else { return };
        let session_was_alive = matches!(
            prev,
            State::OpenSent | State::OpenConfirm | State::Established
        );
        if !session_was_alive {
            return;
        }
        let Some(peer) = self.peers.get_by_idx(ident) else {
            return;
        };
        if !matches!(peer.origin, PeerOrigin::Dynamic { .. }) {
            return;
        }
        // Past `maximum-prefix` the peer is held like a static one. Reaping
        // it would let every reconnect install routes up to the limit again.
        if peer.max_prefix.overflow.is_some() {
            return;
        }
        if !matches!(peer.state, State::Idle | State::Active) {
            return;
        }
        let addr = peer.address;
        // Idempotent safety net: the FSM detach already ran when the
        // session left Established (OpenSent/OpenConfirm sessions were
        // never attached), but a GC'd ident must never linger in a
        // group's member set.
        super::update_group::detach(&mut self.update_groups, &mut self.peers, ident);
        // An instance-wide `bfd enabled` subscribed this peer, and the
        // group inheritance registered its policy watches; the next
        // session from this source materializes a new peer that
        // subscribes and registers its own.
        super::config::bfd_release_ident(self, ident);
        super::config::policy_release_ident(self, ident);
        self.peers.remove(&addr);
        self.dynamic_peer_count = self.dynamic_peer_count.saturating_sub(1);
        // Losing this peer may drop the last next-hop-self holder for a
        // VPNv4 / Labeled-Unicast family, so re-derive the transit flags
        // and release any now-unneeded local labels and swap ILMs.
        self.reconcile_transit_labels(false);
    }

    /// Candidates for the `bgp:neighbor` dynamic completion (`show ip
    /// bgp neighbors <X>`, `clear bgp <afi> neighbor <X>`): every
    /// address-keyed peer plus the configured `interface-neighbor`
    /// names — interface-keyed (unnumbered) peers have no typeable
    /// address, the interface name IS their CLI identity.
    pub fn peer_comps(&self) -> Vec<String> {
        self.peers
            .keys()
            .map(|addr| addr.to_string())
            .chain(self.interface_neighbors.keys().cloned())
            .collect()
    }

    /// Candidates for the `bgp:update-group` dynamic completion (`show
    /// bgp update-group <id>`): the stable IOS-XR-style identifier
    /// ("ipv4-unicast.0", "ipv6-unicast.0", …) of every live
    /// update-group across all AFI/SAFIs — the same IDs the summary
    /// table lists in `show bgp update-group`.
    pub fn update_group_comps(&self) -> Vec<String> {
        super::update_group::id_comps(&self.update_groups)
    }

    /// Reconcile [`Self::vrfs`] (desired set, populated by per-VRF
    /// config callbacks) against [`Self::vrf_registry`] (running
    /// set): spawn the additions, despawn the removals. Called from
    /// `CommitEnd` once per commit.
    /// Register a VRF task's show channel with the config manager so
    /// `show bgp vrf <name> …` is redirected into it. Best-effort —
    /// if the manager mailbox is momentarily full the redirect simply
    /// isn't installed and the command falls back to the global view.
    fn register_vrf_show(&self, name: &str, handle: &super::vrf::BgpVrfHandle) {
        let _ = self
            .manager_tx
            .try_send(crate::config::Message::SubscribeShowVrf {
                key: format!("bgp:vrf:{name}"),
                tx: handle.show_tx.clone(),
            });
    }

    /// Drop the manager's redirect entry for this VRF (despawn / respawn).
    fn unregister_vrf_show(&self, name: &str) {
        let _ = self
            .manager_tx
            .try_send(crate::config::Message::UnsubscribeShowVrf {
                key: format!("bgp:vrf:{name}"),
            });
    }

    fn apply_vrf_commit_diff(&mut self) {
        let (mut to_spawn, mut to_despawn) =
            super::vrf::compute_vrf_diff(&self.vrfs, &self.vrf_registry);
        let to_respawn = super::vrf::compute_vrf_respawn(
            &self.vrf_commit_baseline,
            &self.vrf_neighbor_group_commit_baseline,
            &self.vrfs,
            &self.neighbor_groups,
            &self.vrf_registry,
            self.router_id,
            self.asn,
        );
        // Incremental per-neighbor apply for VRFs that stay running at the
        // task level (not spawned, despawned, or respawned this
        // transaction). A neighbor add/remove/edit no longer forces a
        // respawn (`runtime_structure_eq` dropped the neighbor term); apply
        // it to the live task instead — the per-VRF equivalent of the
        // global neighbor path, resolved GLOBAL-side against
        // `neighbor_groups` and shipped as `AddPeer`/`RemovePeer`/
        // `ReconfigurePeer`. Done BEFORE the despawn/respawn mutations
        // below so a respawned VRF (which re-materializes every neighbor at
        // spawn) is correctly skipped.
        self.apply_vrf_neighbor_diffs(&to_respawn);
        self.apply_vrf_policies(&to_respawn);
        self.apply_vrf_domains(&to_respawn);

        // Reuse the full teardown/spawn path: it unregisters the old show
        // client, purges exports before label reuse, clears peer_index, then
        // registers fresh peers/show routing from final config.
        to_despawn.extend(to_respawn.iter().cloned());
        to_spawn.extend(to_respawn);
        let moved = self.vrf_sids_release(&to_despawn);
        self.replace_vrf_tasks(to_despawn, to_spawn);
        self.vrf_sids_assign(moved);
    }

    /// Tear down the VRF tasks `to_despawn` names, then spawn the ones
    /// `to_spawn` names from the current config — a name in both is a
    /// respawn. The commit diff and a router-id change outside a commit
    /// ([`Self::respawn_vrfs_on_router_id`]) both come through here.
    fn replace_vrf_tasks(&mut self, to_despawn: Vec<String>, to_spawn: Vec<String>) {
        for name in to_despawn {
            if let Some(handle) = self.vrf_registry.remove(&name) {
                super::vrf::despawn_bgp_vrf(&name, &handle, &self.rib_subscriber, &self.policy_tx);
                self.unregister_vrf_show(&name);
                // Withdraw everything this VRF exported into the
                // VPNv4/v6 Loc-RIBs from PE peers and sibling VRFs —
                // BEFORE the ILM delete and label free below, whose
                // reuse of the label is what turns a stale
                // advertisement into a cross-VRF decap.
                self.purge_vrf_exports(&name, &handle);
                // Withdraw the AF_MPLS DecapVrf ILM ahead of
                // returning the label. The netlink delete keys off
                // the label alone so the IlmEntry contents are
                // mostly informational — any non-zero match on
                // `rtype = Bgp` works.
                if let Some(vrf_ifindex) = handle.ilm_decap_ifindex {
                    let entry = crate::rib::inst::IlmEntry {
                        ilm_type: crate::rib::inst::IlmType::DecapVrf {
                            table_id: 0,
                            vrf_ifindex,
                        },
                        nexthop: crate::rib::Nexthop::default(),
                        ..crate::rib::inst::IlmEntry::new(crate::rib::RibType::Bgp)
                    };
                    self.rib_subscriber.send_ilm_del(handle.label, entry);
                }
                // Return the label so a future VRF can pick it back
                // up; a chunk it drains goes back to the RIB at the
                // event's label upkeep, behind the ILM deletion above.
                self.free_service_labels(vec![handle.label]);
                // Withdraw the SRv6 End.DT46 service SID and return its
                // function to the pool (srv6-mode VRFs only).
                if let Some((addr, function)) = handle.srv6_sid {
                    self.rib_subscriber.send_sid_del(addr);
                    self.srv6_sid_pool.release(function);
                }
                // Drop every `peer_index` entry that pointed at
                // this VRF — defensive cleanup against the VRF
                // task exiting before its `UnregisterPeer`
                // messages have been processed.
                self.peer_index.retain(|_, owner| owner != &name);
            }
        }

        for name in to_spawn {
            // `to_spawn` came from a key iteration on `self.vrfs`;
            // the entry is guaranteed to still be present.
            let Some(cfg) = self.vrfs.get(&name).cloned() else {
                continue;
            };
            let kernel = self.vrf_there(&name);
            // An instance without its VRF holds nothing: its task is
            // started with no label and no SID, and gets them when the
            // VRF is there (`maybe_respawn_vrf_with_kernel_ctx`).
            let (label, srv6) = if kernel.is_some() {
                // Allocate a fresh MPLS label for this VRF — used in
                // every `BgpGlobalMsg::Export` it emits and bound to an
                // AF_MPLS ILM for PE-side decap. The 20-bit label space
                // is large enough that the `.unwrap_or(0)` fallback
                // effectively never fires; 0 would mean "no label"
                // downstream, which the Export handler already treats
                // as "skip label install" — a safe degradation.
                let label = self.alloc_vrf_label();
                // Allocate the per-VRF End.DT46 service SID for srv6-mode
                // VRFs (None for MPLS-mode, or srv6 before the locator
                // resolves — reconciled on the next locator update).
                (label, self.alloc_vrf_sid(&name, &cfg))
            } else {
                (0, None)
            };
            let handle = self.spawn_vrf_task(&name, &cfg, label, kernel, srv6);
            self.seed_mup_segment_catalog(&handle);
            self.register_vrf_show(&name, &handle);
            self.vrf_registry.insert(name.clone(), handle);
            self.reimport_vrf(&name);
        }
        self.reconcile_local_imports();
        // Seed every (including newly-spawned) VRF with the current
        // colour-steering snapshot so SRv6 L3VPN routes steer from the
        // first install, not only after the next shadow change.
        self.broadcast_colour_steering();
        // Originate / withdraw config-driven MUP DSD segment routes now the
        // VRF set (and its SIDs / kernel context) may have changed.
        self.reconcile_mup_segment();
    }

    /// Review finding #21: respawn every running VRF task whose effective
    /// router-id — its own `router-id`, else the global one — is no longer
    /// the one it was spawned with. A router-id change inside a commit is
    /// left to `CommitEnd` (`compute_vrf_respawn`), which sees the rest of
    /// the transaction; one outside a commit (RIB-derived: `system
    /// router-id`, or the automatic pick) comes here, or the VRFs kept the
    /// old router-id until the next commit, whatever it changed, respawned
    /// them.
    fn respawn_vrfs_on_router_id(&mut self) {
        let stale: Vec<String> = self
            .vrf_registry
            .iter()
            .filter(|(name, handle)| {
                self.vrfs
                    .get(*name)
                    .is_some_and(|cfg| handle.router_id != cfg.router_id.unwrap_or(self.router_id))
            })
            .map(|(name, _)| name.clone())
            .collect();
        if !stale.is_empty() {
            self.replace_vrf_tasks(stale.clone(), stale);
        }
    }

    /// Apply per-neighbor config changes incrementally to every VRF that
    /// stays running unchanged at the task level this transaction. For
    /// each such VRF, diff the baseline neighbors against the desired ones
    /// (resolving each side against its own neighbor-group snapshot) and
    /// send the running task an `AddPeer` / `RemovePeer` /
    /// `ReconfigurePeer` per delta — the per-VRF twin of the global
    /// neighbor path, which mutates a live peer directly. `to_respawn`
    /// names the VRFs already handled by the full teardown/spawn path
    /// (they re-materialize every neighbor at spawn), so they are skipped.
    ///
    /// Resolution happens here, on the global side, because the VRF task
    /// holds no neighbor-group map; the resolved `(remote_as, PeerConfig,
    /// knobs, policy_refs)` travels in the message. `RegisterPeer` /
    /// `UnregisterPeer` are applied directly to `peer_index` (we are
    /// already the global task, so no round-trip through `global_tx` is
    /// needed) so the accept dispatcher routes inbound connects correctly.
    fn apply_vrf_neighbor_diffs(&mut self, to_respawn: &[String]) {
        use super::vrf::msg::BgpVrfMsg;

        // Collect the resolved diffs first so the `neighbor_groups` /
        // `vrf_commit_baseline` borrows are released before the dispatch
        // loop mutates `peer_index`.
        let mut plan: Vec<(String, super::vrf::VrfNeighborDiff)> = Vec::new();
        for (name, desired) in &self.vrfs {
            // Only VRFs already running (not newly spawned this commit) …
            if !self.vrf_registry.contains_key(name) {
                continue;
            }
            // … and not being fully respawned (that path re-materializes
            // every neighbor from final config).
            if to_respawn.iter().any(|n| n == name) {
                continue;
            }
            let Some(baseline) = self.vrf_commit_baseline.get(name) else {
                continue;
            };
            let diff = super::vrf::compute_vrf_neighbor_diff(
                &baseline.neighbors,
                &self.vrf_neighbor_group_commit_baseline,
                &desired.neighbors,
                &self.neighbor_groups,
            );
            if !diff.adds.is_empty() || !diff.removes.is_empty() || !diff.reconfigures.is_empty() {
                plan.push((name.clone(), diff));
            }
        }

        for (name, diff) in plan {
            for peer in diff.adds {
                if let Some(handle) = self.vrf_registry.get(&name) {
                    let _ = handle.inbox.send(BgpVrfMsg::AddPeer {
                        addr: peer.addr,
                        remote_as: peer.remote_as,
                        config: Box::new(peer.config),
                        knobs: Box::new(peer.knobs),
                        policy_refs: peer.policy_refs,
                    });
                }
                // Route inbound `:179` connects from this IP to the VRF.
                peer_index_register(&mut self.peer_index, name.clone(), peer.addr);
            }
            for peer in diff.reconfigures {
                if let Some(handle) = self.vrf_registry.get(&name) {
                    let _ = handle.inbox.send(BgpVrfMsg::ReconfigurePeer {
                        addr: peer.addr,
                        remote_as: peer.remote_as,
                        config: Box::new(peer.config),
                        knobs: Box::new(peer.knobs),
                        policy_refs: peer.policy_refs,
                    });
                }
                // The address→VRF mapping is unchanged by a reconfigure,
                // so `peer_index` needs no update.
            }
            for addr in diff.removes {
                if let Some(handle) = self.vrf_registry.get(&name) {
                    let _ = handle.inbox.send(BgpVrfMsg::RemovePeer { addr });
                }
                peer_index_unregister(&mut self.peer_index, &name, addr);
            }
        }
    }

    /// Tell each running VRF whose import or export policies this commit
    /// changed the ones it has now. A VRF of `to_respawn` starts with them.
    fn apply_vrf_policies(&self, to_respawn: &[String]) {
        for (name, handle) in &self.vrf_registry {
            let (Some(before), Some(after)) =
                (self.vrf_commit_baseline.get(name), self.vrfs.get(name))
            else {
                continue;
            };
            if before.policies != after.policies && !to_respawn.contains(name) {
                let _ = handle
                    .inbox
                    .send(super::vrf::msg::BgpVrfMsg::Policies(after.policies.clone()));
            }
        }
    }

    /// Tell each running VRF the domains it uses D-PATH with now, where this
    /// commit changed them. A VRF of `to_respawn` starts with them. A VRF
    /// that has a `domain-id` and still does not use D-PATH is logged.
    fn apply_vrf_domains(&self, to_respawn: &[String]) {
        for (name, after) in &self.vrfs {
            let before = self.vrf_commit_baseline.get(name);
            let unused = |cfg: &super::vrf_config::BgpVrfConfig| {
                cfg.domain_ids != Default::default() && cfg.domains().is_none()
            };
            if unused(after)
                && before.is_none_or(|b| !unused(b) || b.domain_ids != after.domain_ids)
            {
                tracing::warn!(
                    "BGP VRF {name}: D-PATH is not used: it needs `gateway-pe true`, no \
                     `inter-as-hybrid`, and a `domain-id evpn` and a `domain-id vpn` that differ"
                );
            }
            if before.is_some_and(|b| b.domains() != after.domains())
                && !to_respawn.contains(name)
                && let Some(handle) = self.vrf_registry.get(name)
            {
                let _ = handle
                    .inbox
                    .send(super::vrf::msg::BgpVrfMsg::Domains(after.domains()));
            }
        }
    }

    /// Withdraw every export a despawning VRF left in the VPNv4/v6
    /// Loc-RIBs (its `ORIGINATED_PEER` rows under its RD) and fan the
    /// withdrawals to PE peers and sibling VRFs.
    ///
    /// Without this, deleting a VRF left its exported rows advertised
    /// forever: the per-VRF task's `Shutdown` is a bare loop-break, and
    /// any `WithdrawExport` still in flight is dropped because the
    /// VRF's cfg — and with it the RD lookup — is gone by the time the
    /// message is handled. The despawn arm then frees the VRF's
    /// service label for immediate reuse, so a remote PE still
    /// forwarding on the stale advertisement would decap into whichever
    /// VRF picked the label up next — a cross-VRF traffic leak. Must
    /// run before the label goes back to the pool.
    ///
    /// `rd` comes from the handle's spawn-time
    /// snapshot, not `self.vrfs` (see above). Two VRFs configured with
    /// the same RD alias in these tables — the purge removes the
    /// shared rows exactly like a live `WithdrawExport` would.
    fn purge_vrf_exports(&mut self, name: &str, handle: &super::vrf::BgpVrfHandle) {
        let Some(rd) = handle.rd else {
            return;
        };
        let v4: Vec<ipnet::Ipv4Net> = self
            .shard
            .v4vpn
            .get(&rd)
            .map(|t| {
                t.0.iter()
                    .filter(|(_, ribs)| {
                        ribs.iter()
                            .any(|r| r.ident == super::route::ORIGINATED_PEER)
                    })
                    .map(|(p, _)| p)
                    .collect()
            })
            .unwrap_or_default();
        for prefix in v4 {
            self.withdraw_vrf_export_v4(name, rd, prefix);
        }
        let v6: Vec<ipnet::Ipv6Net> = self
            .shard
            .v6vpn
            .get(&rd)
            .map(|t| {
                t.0.iter()
                    .filter(|(_, ribs)| {
                        ribs.iter()
                            .any(|r| r.ident == super::route::ORIGINATED_PEER)
                    })
                    .map(|(p, _)| p)
                    .collect()
            })
            .unwrap_or_default();
        for prefix in v6 {
            self.withdraw_vrf_export_v6(name, rd, prefix);
        }
        for net in self.vrf_type5.remove(name).unwrap_or_default().into_keys() {
            self.evpn_withdraw_type5(rd, net);
        }
    }

    /// Remove one VRF-originated row from the VPNv4 Loc-RIB and
    /// propagate everywhere the matching `Export` went: re-run
    /// best-path, re-import (or withdraw-import) into sibling VRFs,
    /// advertise/withdraw to PE peers. Does nothing when there is no such
    /// row. Shared by the `WithdrawExport` message arm and the
    /// despawn-time [`Self::purge_vrf_exports`], whose caller supplies
    /// `rd` from its own snapshot (the cfg is gone by then).
    fn withdraw_vrf_export_v4(
        &mut self,
        vrf: &str,
        rd: bgp_packet::RouteDistinguisher,
        prefix: ipnet::Ipv4Net,
    ) {
        // VRF-originated routes always carry `ident == ORIGINATED_PEER`
        // and `local_id == 0` (the values used in the matching Export);
        // the remove path uses that tuple to identify the row.
        let removed = self
            .shard
            .remove(Some(rd), prefix, 0, super::route::ORIGINATED_PEER);
        if removed.is_empty() {
            return;
        }

        // Re-run best-path so any remaining candidate at (rd, prefix)
        // becomes the new selected winner. Pass that result to
        // `route_withdraw_local_path` — empty `selected` triggers the
        // Withdraw branch there (`peer.adj_out` cleanup, MP_UNREACH
        // emit).
        let selected = self.shard.select_best_path_vpn(&rd, prefix);

        // Local intra-router leak, symmetric with the Export handler:
        // the sibling VRFs get the path that is left, or lose the route.
        self.vrfs_follow_v4(rd, prefix, &selected, &removed, Some(vrf));

        let mut top = super::peer::BgpTop {
            router_id: &self.router_id,
            srv6_ipv6_export: self.srv6_ipv6_export.as_ref(),
            local_rib: &mut self.local_rib,
            shard: &mut self.shard,
            tx: &self.tx,
            rib_client: &self.ctx.rib,
            attr_store: &mut self.attr_store,
            update_groups: &mut self.update_groups,
            interface_addrs: &self.interface_addrs,
            color_policy: Some(&self.color_policy),
            flex_algo_routes: Some(&self.flex_algo_routes),
            flex_algo_srv6_routes: Some(&self.flex_algo_srv6_routes),
            vrf_export: None,
            vrf_import: None,
            nexthop_cache: None,
            vrf_transport_v4: None,
            vrf_transport_v6: None,
            as_sets_withdraw: self.as_sets_withdraw,
        };
        let removed_n = removed.len();
        super::route::route_withdraw_local_path(
            Some(rd),
            prefix,
            &selected,
            removed,
            &mut top,
            &mut self.peers,
        );

        bgp_vpn_trace!(
            self.tracing,
            vrf = %vrf,
            %prefix,
            rd = %rd,
            removed = removed_n,
            winners = selected.len(),
            "bgp: export withdrawn from LocalRib.v4vpn and PE peers",
        );
    }

    /// VPNv6 twin of [`Self::withdraw_vrf_export_v4`].
    fn withdraw_vrf_export_v6(
        &mut self,
        vrf: &str,
        rd: bgp_packet::RouteDistinguisher,
        prefix: ipnet::Ipv6Net,
    ) {
        let removed = self
            .shard
            .remove_v6vpn(rd, prefix, 0, super::route::ORIGINATED_PEER);
        let selected = self.shard.select_best_path_vpn_v6(&rd, prefix);

        // Local intra-router leak, symmetric with the ExportV6 handler:
        // the sibling VRFs get the path that is left, or lose the route.
        self.vrfs_follow_v6(rd, prefix, &selected, &removed, Some(vrf));

        let mut top = super::peer::BgpTop {
            router_id: &self.router_id,
            srv6_ipv6_export: self.srv6_ipv6_export.as_ref(),
            local_rib: &mut self.local_rib,
            shard: &mut self.shard,
            tx: &self.tx,
            rib_client: &self.ctx.rib,
            attr_store: &mut self.attr_store,
            update_groups: &mut self.update_groups,
            interface_addrs: &self.interface_addrs,
            color_policy: Some(&self.color_policy),
            flex_algo_routes: Some(&self.flex_algo_routes),
            flex_algo_srv6_routes: Some(&self.flex_algo_srv6_routes),
            vrf_export: None,
            vrf_import: None,
            nexthop_cache: None,
            vrf_transport_v4: None,
            vrf_transport_v6: None,
            as_sets_withdraw: self.as_sets_withdraw,
        };
        super::route::route_advertise_to_peers_vpnv6(
            rd,
            prefix,
            &selected,
            &mut top,
            &mut self.peers,
        );
        // The plain fan-out leaves the ADD-PATH neighbors out: withdraw the
        // removed path from them by its path-id.
        super::route::route_withdraw_vpnv6_addpath(rd, prefix, &removed, &mut top, &mut self.peers);

        bgp_vpn_trace!(
            self.tracing,
            vrf = %vrf,
            %prefix,
            rd = %rd,
            winners = selected.len(),
            "bgp: v6 export withdrawn from LocalRib.v6vpn and PE peers",
        );
    }

    /// Reconcile the MUP controller against `mup_c_config` at every
    /// `CommitEnd`. Spawn on enable, tear down on disable (dropping the
    /// handle aborts the task), and push a reconfigure when a `mup-c`
    /// leaf changed while it stays enabled. The controller is handed
    /// `self.tx` — the BGP Message channel — exactly the way a per-VRF
    /// instance receives the global channel from `spawn_bgp_vrf`.
    fn apply_mup_c_commit_diff(&mut self) {
        let want = self.mup_c_config.enable;
        let running = self.mup_c.is_some();
        let dirty = std::mem::take(&mut self.mup_c_dirty);
        match (want, running) {
            (true, false) => {
                let handle = crate::mup_c::inst::spawn(
                    self.mup_c_config.clone(),
                    self.tx.clone(),
                    self.ctx.clone(),
                );
                self.mup_c = Some(handle);
            }
            (false, true) => {
                // Drop the handle → abort the controller task. Reset the
                // view so `show` reflects the teardown. (Route withdrawal
                // for originated MUP routes lands with the route phase.)
                self.mup_c = None;
                self.mup_c_view = crate::mup_c::inst::MupCView::default();
            }
            (true, true) if dirty => {
                if let Some(handle) = &self.mup_c {
                    handle.reconfig(self.mup_c_config.clone());
                }
            }
            _ => {}
        }
    }

    /// Called when `RibRx::VrfAdd` for `name` arrives. If a
    /// placeholder per-VRF task is already running for this name,
    /// tear it down and respawn it with the real
    /// `ProtoContext::for_vrf` so the `SO_BINDTODEVICE` binding
    /// kicks in. If the VRF intent hasn't been committed yet, this
    /// is a no-op — the next `apply_vrf_commit_diff` will pick up
    /// the kernel info via [`Self::rib_known_vrfs`].
    fn maybe_respawn_vrf_with_kernel_ctx(&mut self, name: &str) {
        // Nothing to do if there's no BGP intent for this VRF yet.
        let Some(cfg) = self.vrfs.get(name).cloned() else {
            return;
        };
        // Likewise if nothing is currently running for the name —
        // the next `apply_vrf_commit_diff` will spawn it.
        if !self.vrf_registry.contains_key(name) {
            return;
        }
        let Some(kernel) = self.rib_known_vrfs.get(name).cloned() else {
            return;
        };
        // Tear the placeholder-ctx task down before spawning the
        // real one. `despawn_bgp_vrf` sends Shutdown; the handle
        // drop right after aborts the runtime if the loop hasn't
        // yet drained the signal. Preserve the existing label so
        // the respawn stays addressable from any PE that already
        // cached it; the original allocation stays held on the
        // new handle.
        let (preserved_label, preserved_sid) = if let Some(handle) = self.vrf_registry.remove(name)
        {
            super::vrf::despawn_bgp_vrf(name, &handle, &self.rib_subscriber, &self.policy_tx);
            self.unregister_vrf_show(name);
            // Clear stale `peer_index` entries — the spawned task
            // is about to push fresh RegisterPeer messages.
            self.peer_index.retain(|_, owner| owner != name);
            (handle.label, handle.srv6_sid)
        } else {
            (self.alloc_vrf_label(), None)
        };
        // Preserve the same End.DT46 SID across the respawn so a PE that
        // already learned it stays valid; this respawn is what actually
        // installs the decap, now that the kernel table id is known.
        //
        // The task this one replaces ran without the VRF, as a rule, and
        // held neither label nor SID: both are allocated here.
        let label = match preserved_label {
            0 => self.alloc_vrf_label(),
            label => label,
        };
        let srv6 = match self.preserved_srv6(&cfg, preserved_sid) {
            Some(srv6) => Some(srv6),
            None => self.alloc_vrf_sid(name, &cfg),
        };
        let table_id = kernel.table_id;
        let new_handle = self.spawn_vrf_task(name, &cfg, label, Some(kernel), srv6);
        self.seed_mup_segment_catalog(&new_handle);
        self.register_vrf_show(name, &new_handle);
        self.vrf_registry.insert(name.to_string(), new_handle);
        self.reconcile_local_imports();
        self.reimport_vrf(name);
        bgp_vrf_trace!(
            self.tracing,
            vrf = %name,
            table_id,
            "bgp: respawned per-VRF task with real ProtoContext::for_vrf",
        );
        // The respawn with real kernel context is what actually installs the
        // End.DT46 decap; a `segment direct` VRF can now originate its DSD.
        self.reconcile_mup_segment();
    }

    /// The commit window, kept in step with the copy `PeerMap` holds for the
    /// `maximum-prefix` check, which sees no `Bgp`.
    fn set_commit_open(&mut self, open: bool) {
        self.commit_open = open;
        self.peers.set_commit_open(open);
    }

    pub fn process_cm_msg(&mut self, msg: ConfigRequest) {
        match msg.op {
            ConfigOp::CommitStart => {
                self.set_commit_open(true);
                self.vrf_commit_baseline.clone_from(&self.vrfs);
                self.vrf_neighbor_group_commit_baseline
                    .clone_from(&self.neighbor_groups);
            }
            ConfigOp::Set | ConfigOp::Delete => {
                let (path, args) = path_from_command(&msg.paths);
                if let Some(f) = self.callbacks.get(&path) {
                    f(self, args, msg.op);
                } else {
                    // Tracing lives under `…/tracing/…` with per-message
                    // -type *containers* (not list keys), so the type is
                    // in the path rather than `args`. A single parser
                    // handles the whole subtree instead of registering a
                    // callback per node; non-tracing paths return None.
                    super::tracing::config_tracing_dispatch(self, &path, args, msg.op);
                }
            }
            ConfigOp::CommitEnd => {
                // Log the per-VRF intent at debug, then diff
                // `self.vrfs` (desired) against `self.vrf_registry`
                // (running), spawn the additions, despawn the
                // removals. Spawn-time structural edits to an existing VRF
                // use the same full teardown/spawn path.
                super::vrf_config::log_commit_diff(self);
                // Directly, as the router-id reset does: a queued check could
                // be refused by a full event queue.
                for ident in super::max_prefix::commit_end(&mut self.peers) {
                    self.process_msg(Message::Event(ident, super::peer::Event::MaxPrefixCheck));
                }
                super::max_prefix::reap_all_released(self);
                // Before the baselines go: it compares against them.
                super::max_prefix::warn_vrf_neighbors(self);
                self.apply_vrf_commit_diff();
                self.vrf_commit_baseline.clear();
                self.vrf_neighbor_group_commit_baseline.clear();
                self.set_commit_open(false);
                self.apply_mup_c_commit_diff();
                self.apply_bmp_commit_diff();
                self.snmp_commit();
                // Peer-derived: whether any VPNv4 / Labeled-Unicast peer is
                // sent routes with the next-hop rewritten to us (Option B /
                // Option C transit). Re-derive after every commit; a flip
                // brings that family's rows in step.
                self.reconcile_transit_labels(false);
                // Signature-bearing knobs toggled on Established peers in
                // this commit re-form their update-groups now, and every
                // peer that moved is re-synced under its new transform
                // (review findings #4 / #21).
                super::config::finish_commit_regroup(self);
                // Every statement that reached a neighbor in this commit
                // has had its `update-source <interface>` resolved by its
                // own callback; this is for a path that did not.
                super::config::update_source_resolve_all(self);
                self.redist_commit_end();
                self.networks_reconcile();
            }
            ConfigOp::Completion => {
                // `comps_dynamic` carries the dynamic handler name
                // (`bgp:<handler>`) as the first path segment, so dispatch
                // on it: `update-group` wants the group IDs, everything
                // else (`neighbor`, `neighbor-group`) wants peer names.
                let comps = match msg.paths.first().map(|p| p.name.as_str()) {
                    Some("update-group") => self.update_group_comps(),
                    _ => self.peer_comps(),
                };
                msg.resp.unwrap().send(comps).unwrap();
            }
            ConfigOp::Clear => {
                // FRR-style `clear bgp [<afi>] <peer-or-all> [soft [in|out]]`
                // surface (zebra-bgp-clear.yang). The optional segment after
                // `/clear/bgp/` is the AFI (absent = every AFI/SAFI); the
                // remainder selects the operation.
                let (path, mut args) = path_from_command(&msg.paths);
                if let Some((afi_safi, op)) = parse_clear_bgp_path(&path) {
                    let _ = peer::clear_bgp_action(self, &mut args, afi_safi, op);
                } else if let Some(filter) = path.strip_prefix("/clear/bgp/evpn/dup-addr/vni") {
                    self.clear_evpn_dup_addr(filter, &mut args);
                } else if let Some(action) = path.strip_prefix("/clear/bgp/debug/")
                    && let Some(spec) = args.string()
                {
                    // RFC 9251 Type-7/8 debug origination (zebra-bgp-clear.yang).
                    self.debug_igmp_sync_action(action, &spec);
                }
            }
        }
    }

    async fn process_show_msg(&self, msg: DisplayRequest) {
        let (path, mut args) = path_from_command(&msg.paths);
        // A2 ⑤: at N>1 a peer's v4-unicast Adj-RIB-In lives in the pool
        // shards, not main's Loc-RIB mirror — gather it for received-routes
        // (the sync render callback would read the empty main-side copy).
        if self.shards.is_some() && path == "/show/bgp/neighbor/received-routes" {
            let output = self.show_received_v4_gathered(&mut args, msg.json).await;
            let _ = msg.resp.send(output).await;
            return;
        }
        // Group-task: at gate-on a peer's v4 Adj-RIB-Out lives in its update
        // group's egress task — request it for advertised-routes.
        if super::group_egress::egress_group_task_enabled()
            && path == "/show/bgp/neighbor/advertised-routes"
        {
            let output = self
                .show_advertised_v4_from_group(&mut args, msg.json)
                .await;
            let _ = msg.resp.send(output).await;
            return;
        }
        // A2 ⑥: at gate-on a peer's v4 Adj-RIB-Out lives in its PET, not on
        // the peer — request it from the PET for advertised-routes.
        if super::peer_egress::peer_egress_task_enabled()
            && path == "/show/bgp/neighbor/advertised-routes"
        {
            let output = self.show_advertised_v4_from_pet(&mut args, msg.json).await;
            let _ = msg.resp.send(output).await;
            return;
        }
        // `show [ipv4] summary` at gate-on / N>1: the v4 PfxRcd/PfxSnt live
        // off-main — Adj-RIB-In in the pool shards (N>1), Adj-RIB-Out in the
        // PET (peer-task) or the per-update-group egress task (group-task) — so
        // the synchronous renderer reads the empty main copies and prints 0/0.
        // Gather the v4 counts first, then render. The other AFI sections stay
        // main-owned and read correctly. (`show bgp ipv4 summary` arrives as
        // `/show/bgp/ipv4` + a "summary" token, peeked non-destructively so a
        // non-summary command falls through untouched.)
        let v4_summary: Option<Option<bgp_packet::AfiSafi>> = match path.as_str() {
            "/show/bgp/summary" => Some(None),
            "/show/bgp/ipv4" if args.0.front().is_some_and(|t| t == "summary") => Some(Some(
                bgp_packet::AfiSafi::new(bgp_packet::Afi::Ip, bgp_packet::Safi::Unicast),
            )),
            _ => None,
        };
        if let Some(afi_safi_opt) = v4_summary
            && (self.shards.is_some()
                || super::peer_egress::peer_egress_task_enabled()
                || super::group_egress::egress_group_task_enabled())
        {
            let counts = super::prefix_counts::V4Request::start(self).summary().await;
            let output =
                super::show::render_summary_with_counts(self, afi_safi_opt, msg.json, &counts);
            let _ = msg.resp.send(output).await;
            return;
        }
        if let Some(f) = self.show_cb.get(&path) {
            let output = match f(self, args, msg.json) {
                Ok(result) => result,
                Err(e) => format!("Error formatting output: {}", e),
            };
            msg.resp.send(output).await.unwrap();
        }
    }

    /// A2 ⑥ — `show … advertised-routes` at gate-on: request the peer's v4
    /// Adj-RIB-Out from its egress task (it owns `adj_out`) over a oneshot,
    /// then render. Empty when the peer has no task (not established).
    async fn show_advertised_v4_from_pet(
        &self,
        args: &mut crate::config::Args,
        json: bool,
    ) -> String {
        let (delta_tx, enhe) = match super::show::neighbor_arg(self, args) {
            Err(error) => return error,
            Ok(peer) => (
                peer.pet.as_ref().map(|pet| pet.delta_tx.clone()),
                peer.enhe_next_hop,
            ),
        };
        let table: std::collections::BTreeMap<ipnet::Ipv4Net, Vec<super::route::BgpRib>> =
            match delta_tx {
                Some(tx) => {
                    let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
                    let _ =
                        tx.send(super::peer_egress::EgressDeltaV4::DumpAdjOut { reply: reply_tx });
                    reply_rx.await.unwrap_or_default().into_iter().collect()
                }
                None => std::collections::BTreeMap::new(),
            };
        super::show::show_adj_rib_routes(&table, self.router_id, json, false, |rib| {
            super::show::show_nexthop_sent_v4(rib, enhe)
        })
        .unwrap_or_else(|e| format!("Error formatting output: {}", e))
    }

    /// Group-task — `show … advertised-routes` at gate-on: the peer's v4
    /// Adj-RIB-Out is the adj-out of its update group's egress task. Request
    /// the group adj-out over a oneshot, then filter split-horizon — a route
    /// sourced from THIS peer (`rib.ident`) was never advertised to it — and
    /// render. Empty when the peer is in no group (not established).
    async fn show_advertised_v4_from_group(
        &self,
        args: &mut crate::config::Args,
        json: bool,
    ) -> String {
        let v4 = bgp_packet::AfiSafi::new(bgp_packet::Afi::Ip, bgp_packet::Safi::Unicast);
        let (peer_ident, gid, enhe) = match super::show::neighbor_arg(self, args) {
            Err(error) => return error,
            Ok(peer) => (
                peer.ident,
                peer.update_group_id.get(&v4).cloned(),
                peer.enhe_next_hop,
            ),
        };
        // Request the group adj-out; drop the task borrow before awaiting.
        let rx = gid
            .and_then(|gid| {
                self.update_groups
                    .get(&v4)
                    .and_then(|af| af.group_by_id(&gid))
            })
            .and_then(|group| group.task.as_ref())
            .map(|task| task.request_adj_out());
        let table: std::collections::BTreeMap<ipnet::Ipv4Net, Vec<super::route::BgpRib>> = match rx
        {
            Some(rx) => rx
                .await
                .unwrap_or_default()
                .into_iter()
                .filter_map(|(prefix, ribs)| {
                    // Split-horizon: exclude paths sourced from this peer.
                    let kept: Vec<_> = ribs.into_iter().filter(|r| r.ident != peer_ident).collect();
                    (!kept.is_empty()).then_some((prefix, kept))
                })
                .collect(),
            None => std::collections::BTreeMap::new(),
        };
        super::show::show_adj_rib_routes(&table, self.router_id, json, false, |rib| {
            super::show::show_nexthop_sent_v4(rib, enhe)
        })
        .unwrap_or_else(|e| format!("Error formatting output: {}", e))
    }

    /// A2 ⑤ — `show … received-routes` at N>1: gather the peer's
    /// IPv4-unicast Adj-RIB-In from every pool shard and render it. The
    /// N=1 sync callback reads `bgp.shard.adj_in` directly, so this is only
    /// the N>1 path.
    async fn show_received_v4_gathered(
        &self,
        args: &mut crate::config::Args,
        json: bool,
    ) -> String {
        let ident = match super::show::neighbor_arg(self, args) {
            Err(error) => return error,
            Ok(peer) => peer.ident,
        };
        let table = self.gather_adj_in_v4(ident).await;
        super::show::show_adj_rib_routes(
            &table,
            self.router_id,
            json,
            super::show::BgpShowView::rpki_shown(self),
            super::show::show_nexthop_learned,
        )
        .unwrap_or_else(|e| format!("Error formatting output: {}", e))
    }

    /// Scatter a `DumpAdjInV4` to every pool shard and merge the per-shard
    /// slices of peer `ident`'s v4-unicast Adj-RIB-In. Each prefix lives on
    /// exactly one shard (prefix hash), so the merge is a disjoint union.
    /// Empty at N=1 (no pool).
    async fn gather_adj_in_v4(
        &self,
        ident: usize,
    ) -> std::collections::BTreeMap<ipnet::Ipv4Net, Vec<super::route::BgpRib>> {
        let mut merged = std::collections::BTreeMap::new();
        let Some(pool) = self.shards.as_ref() else {
            return merged;
        };
        let mut rxs = Vec::with_capacity(pool.n());
        for idx in 0..pool.n() {
            let (tx, rx) = tokio::sync::oneshot::channel();
            pool.dispatch(
                idx,
                super::shard::ShardMsg::DumpAdjInV4 { ident, reply: tx },
            );
            rxs.push(rx);
        }
        for rx in rxs {
            if let Ok(slice) = rx.await {
                for (prefix, ribs) in slice {
                    merged.entry(prefix).or_insert_with(Vec::new).extend(ribs);
                }
            }
        }
        merged
    }

    pub async fn listen(&mut self) -> anyhow::Result<()> {
        // `router bgp port 0` — do not open a server socket at all;
        // sessions can only be dialed actively from this side.
        if self.port == 0 {
            return Ok(());
        }

        let tx = self.tx.clone();
        let tx_clone = tx.clone();

        // Try to bind to both IPv4 and IPv6
        let mut ipv4_bound = false;
        let mut ipv6_bound = false;

        // Check if we can bind to IPv4
        let addr_v4: SocketAddr = format!("0.0.0.0:{}", self.port).parse().unwrap();
        match self.ctx.tcp_listen(addr_v4).await {
            Ok(listener) => {
                ipv4_bound = true;
                use std::os::fd::AsRawFd;
                self.listen_fd_v4 = Some(listener.as_raw_fd());
                let tx_ipv4 = tx.clone();
                self.listen_task = Some(Task::spawn(async move {
                    loop {
                        match listener.accept().await {
                            Ok((socket, sockaddr)) => {
                                // println!("IPv4 connection accepted from: {}", sockaddr);
                                if let Err(e) =
                                    tx_ipv4.send(Message::Accept(socket, sockaddr)).await
                                {
                                    eprintln!("Failed to send Accept message: {}", e);
                                    break;
                                }
                            }
                            Err(e) => {
                                eprintln!("IPv4 accept error: {}", e);
                                // Backoff on accept errors to prevent tight loop on FD exhaustion
                                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                            }
                        }
                    }
                }));
            }
            Err(e) => {
                eprintln!("Failed to bind to IPv4 {}: {}", addr_v4, e);
            }
        }

        // Check if we can bind to IPv6 with IPv6-only socket
        let addr_v6: SocketAddr = format!("[::]:{}", self.port).parse().unwrap();
        match self.ctx.tcp_listen_v6_only(addr_v6).await {
            Ok(listener) => {
                ipv6_bound = true;
                use std::os::fd::AsRawFd;
                self.listen_fd_v6 = Some(listener.as_raw_fd());
                let tx_ipv6 = tx_clone;
                self.listen_task6 = Some(Task::spawn(async move {
                    loop {
                        match listener.accept().await {
                            Ok((socket, sockaddr)) => {
                                if let Err(e) =
                                    tx_ipv6.send(Message::Accept(socket, sockaddr)).await
                                {
                                    eprintln!("Failed to send Accept message: {}", e);
                                    break;
                                }
                            }
                            Err(e) => {
                                eprintln!("IPv6 accept error: {}", e);
                                // Backoff on accept errors to prevent tight loop on FD exhaustion
                                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                            }
                        }
                    }
                }));
            }
            Err(e) => {
                eprintln!("Failed to bind to IPv6 {}: {}", addr_v6, e);
            }
        }

        if !ipv4_bound && !ipv6_bound {
            return Err(anyhow::anyhow!(
                "Failed to bind to any address (both IPv4 and IPv6)"
            ));
        }

        // Reconcile listener-side authentication for every peer that
        // already has a key configured. Necessary because per-leaf
        // callbacks that fired before `listen()` completed observed
        // `listen_fd_v4/v6 = None` and skipped the install — without
        // this sweep a passive peer with MD5/AO never sees a SYN-ACK
        // because the kernel drops the incoming SYN.
        super::config::apply_md5_refresh_all(self);
        // The keys recorded as installed were on a previous listener. The
        // refresh puts those of the listen-ranges there too.
        self.dynamic_neighbors.forget_installed_ao();
        super::config::apply_ao_refresh_all(self);
        // Same gap for dynamic-neighbors: a listen-range whose group
        // carries a password needs its prefix key on the fresh fd, or
        // every authenticated SYN from that range is dropped by the
        // kernel before `accept()` can materialize the peer. The
        // shadow state is cleared first because the keys it records
        // lived on the *previous* fd — after a relisten the new socket
        // has none, and a diff against stale state would install
        // nothing.
        self.dynamic_neighbors.forget_installed_md5();
        super::dynamic_neighbors::reconcile_listener_md5(self);
        // Reconcile the listener TCP MSS too: a `tcp-mss` callback that
        // ran before the bind observed `listen_fd_v4/v6 = None` and could
        // not clamp the listener, so a passively-accepted peer would
        // otherwise negotiate the default MSS.
        super::config::apply_tcp_mss_refresh_all(self);
        // And the listener IP_TRANSPARENT union (`ip-transparent`
        // knobs that were configured before the bind), so a
        // TPROXY-steered passive session to a non-local address can be
        // accepted and answered.
        super::config::apply_ip_transparent_refresh_all(self);

        Ok(())
    }

    /// Close the BGP listen sockets and, unless the configured
    /// [`Self::port`] is 0, reopen them on it. Dropping the accept
    /// tasks aborts them, which drops the `TcpListener`s and closes
    /// the fds; the cached raw fds (MD5 / TCP-AO / MSS install
    /// targets) are cleared with them and re-captured — and the
    /// per-peer options re-applied — by `listen()` on the new
    /// sockets. Established sessions are left alone: only the
    /// listener cycles. A `Message::Accept` already queued from an
    /// old listener is still processed — that connection was
    /// accepted while its port was live.
    pub async fn relisten(&mut self) {
        self.listen_task = None;
        self.listen_task6 = None;
        self.listen_fd_v4 = None;
        self.listen_fd_v6 = None;
        self.listen_err = None;
        // Debug, not info: listener churn is operator-driven (a `listen
        // port` edit) and has no tracing category of its own. A failure
        // to reopen still surfaces through `self.listen_err`.
        if self.port == 0 {
            tracing::debug!("bgp: listen port set to 0 — BGP listener disabled");
            return;
        }
        tracing::debug!(port = self.port, "bgp: reopening BGP listener");
        if let Err(err) = self.listen().await {
            self.listen_err = Some(err);
        }
    }

    /// Recompute every peer's cached `shared_network` against the current
    /// [`Self::connected_subnets`] and re-kick any single-hop eBGP peer
    /// that was held by the connected check and is now on a connected
    /// subnet. Called whenever an interface address appears or disappears
    /// (and once per neighbor at config time). A peer that gains
    /// connectivity while parked in Idle/Active is sent Event::Start so it
    /// dials immediately instead of waiting out the connect-retry backstop;
    /// established sessions are never bounced on a connectivity change.
    pub fn refresh_connected(&mut self) {
        use super::peer::State;
        // Disjoint field borrows: the subnet table is read while the peer
        // map is mutated.
        let subnets = &self.connected_subnets;
        let mut kicks: Vec<usize> = Vec::new();
        for (_key, peer) in self.peers.iter_mut_all() {
            let was = peer.shared_network;
            peer.shared_network = subnets.is_empty() || subnets.covers(peer.address);
            if !was
                && peer.shared_network
                && peer.active
                && peer.connected_check_applies()
                && matches!(peer.state, State::Idle | State::Active)
            {
                kicks.push(peer.ident);
            }
        }
        for ident in kicks {
            let _ = self.tx.try_send(Message::Event(ident, Event::Start));
        }
    }

    /// `RibRx::LinkDown`/`LinkDel` handler — fast external failover
    /// (IOS-XR `bgp fast-external-fallover`, FRR
    /// `bgp fast-external-failover`; on by default). Hard-resets every
    /// non-Idle single-hop eBGP peer whose session rides the downed
    /// interface, so failure detection is the link event rather than
    /// hold-timer expiry. `Event::Stop` → `fsm_stop` sends no
    /// NOTIFICATION — matching FRR's interface-down path, and the link
    /// is down so nothing would be delivered anyway. The idle-hold
    /// timer re-dials afterwards as usual.
    fn link_down_failover(&mut self, ifindex: u32) {
        use super::peer::State;
        if !self.fast_external_failover {
            return;
        }
        let victims: Vec<_> = self
            .peers
            .iter_all() // NOT iter(): that skips interface-keyed peers
            .map(|(_, p)| p)
            .filter(|p| p.state != State::Idle)
            .filter(|p| p.fast_failover_applies())
            .filter(|p| {
                // Prefer the ifindex pinned at session establish — it
                // survives AddrDel reordering and disambiguates
                // parallel links; live resolution covers peers that
                // are not established (from the last established
                // session's local address, else the peer address).
                p.session_ifindex
                    .or_else(|| p.resolve_session_ifindex(&self.connected_subnets))
                    == Some(ifindex)
            })
            .map(|p| (p.ident, p.address))
            .collect();
        for (ident, addr) in victims {
            tracing::warn!(
                peer = %addr,
                ifindex,
                "bgp: fast-external-failover: interface down — resetting eBGP peer",
            );
            if let Some(peer) = self.peers.get_mut_by_idx(ident) {
                peer.down_reason = Some(super::peer::PeerDownReason::InterfaceDown);
            }
            self.stop_peer(ident);
        }
    }

    /// `RibRx::LinkUp` — re-kick peers parked on this interface
    /// (by an earlier failover reset, a failed dial while the link was
    /// down, or the connected-check gate) so reconvergence doesn't wait
    /// out the connect-retry backstop. Not gated on
    /// `fast_external_failover`: `fsm_start` re-runs its own gates, so
    /// an early Start is harmless for peers we didn't reset.
    fn link_up_kick(&mut self, ifindex: u32) {
        use super::peer::State;
        let kicks: Vec<_> = self
            .peers
            .iter_all()
            .map(|(_, p)| p)
            .filter(|p| p.active && matches!(p.state, State::Idle | State::Active))
            .filter(|p| p.resolve_session_ifindex(&self.connected_subnets) == Some(ifindex))
            .map(|p| p.ident)
            .collect();
        for ident in kicks {
            let _ = self.tx.try_send(Message::Event(ident, Event::Start));
        }
    }

    /// Import into `vrf`, whose task has just started, the VPN and EVPN
    /// routes already held: a route is otherwise imported when it arrives,
    /// and those did before the task was there. A commit that changes what
    /// the task is started with replaces it, with the routes it imported.
    fn reimport_vrf(&self, vrf: &str) {
        let none = RibKnownVrf::default();
        self.reimport_vrf_v4(vrf, &none, None);
        self.reimport_vrf_v6(vrf, &none, None);
    }

    /// Import into `vrf` once more the routes it imports from `table`, for
    /// an import policy that changed.
    fn reimport_vrf_table(&self, vrf: &str, table: super::vrf::VrfPolicyTable) {
        use super::vrf::{ImportSource, VrfPolicyTable};
        let none = RibKnownVrf::default();
        match table {
            VrfPolicyTable::Ipv4 => self.reimport_vrf_v4(vrf, &none, Some(ImportSource::Vpn)),
            VrfPolicyTable::Ipv6 => self.reimport_vrf_v6(vrf, &none, Some(ImportSource::Vpn)),
            VrfPolicyTable::Evpn => {
                self.reimport_vrf_v4(vrf, &none, Some(ImportSource::Evpn));
                self.reimport_vrf_v6(vrf, &none, Some(ImportSource::Evpn));
            }
        }
    }

    /// Review finding #24: VRF `vrf`'s IPv4 import RTs changed from those
    /// of `old`, for its VPN routes, its EVPN ones or both.
    /// Import RTs are otherwise read only when a route arrives, so re-run
    /// the import over the routes already held — the selected VPNv4 routes
    /// and the selected received EVPN Type-5 IPv4 routes, each by the
    /// RTs for its table. The VRF holds one imported path per `(RD,
    /// prefix)`, whichever table it came from, so reconcile per key: import
    /// each path the new RTs match and the old did not; when none does but a
    /// path stopped matching, re-import one that still matches, since the
    /// one that stopped may be the one held; withdraw the key only when
    /// nothing matches any more — a withdraw for one table's route must not
    /// erase the other table's that still matches. Where the selected route
    /// is `vrf`'s own, or our own Type-5, the VRF has the best one received
    /// beside it ([`super::vrf::vpn_import_path`]), and it is that one that
    /// is looked at. With `only`, the routes of that table alone.
    fn reimport_vrf_v4(
        &self,
        vrf: &str,
        old: &RibKnownVrf,
        only: Option<super::vrf::ImportSource>,
    ) {
        let (Some(known), Some(handle)) =
            (self.rib_known_vrfs.get(vrf), self.vrf_registry.get(vrf))
        else {
            return;
        };
        let afi = bgp_packet::Afi::Ip;
        let own_rd = self.vrfs.get(vrf).and_then(|c| c.rd);
        let mut by_key: BTreeMap<
            (
                bgp_packet::RouteDistinguisher,
                super::vrf::ImportSource,
                ipnet::Ipv4Net,
            ),
            Vec<std::borrow::Cow<'_, super::route::BgpRib>>,
        > = BTreeMap::new();
        for (rd, table) in &self.shard.v4vpn {
            for (prefix, winner) in table.1.iter() {
                let own = winner.is_originated() && Some(*rd) == own_rd;
                let candidates = table.candidates(prefix);
                let Some(path) = super::vrf::vpn_import_path(winner, own, candidates) else {
                    continue;
                };
                by_key
                    .entry((*rd, super::vrf::ImportSource::Vpn, prefix))
                    .or_default()
                    .push(path);
            }
        }
        for (rd, table) in &self.local_rib.evpn {
            for (route, winner) in &table.selected {
                if let bgp_packet::EvpnPrefix::IpPrefix {
                    prefix: ipnet::IpNet::V4(p),
                    ..
                } = route
                    && let Some(path) = super::vrf::vpn_import_path(
                        winner,
                        winner.is_originated(),
                        table.candidates(route),
                    )
                {
                    by_key
                        .entry((*rd, super::vrf::ImportSource::Evpn, *p))
                        .or_default()
                        .push(path);
                }
            }
        }
        by_key.retain(|(_, source, _), _| only.is_none_or(|only| *source == only));
        for ((rd, source, prefix), winners) in by_key {
            let (mut newly, mut still) = (Vec::new(), Vec::new());
            let mut publication_only = false;
            let (mut before, mut lost) = (false, false);
            for winner in winners {
                let (was, now) = import_rt_matches(
                    old.import_rts(afi, source),
                    known.import_rts(afi, source),
                    &winner.attr,
                );
                // VPN has one winner per RD and prefix. A still-matching
                // sibling may gain or lose its received alternative, or
                // the alternative may be the only path matching this VRF.
                if winner.is_originated()
                    && let Some(received) = self
                        .shard
                        .v4vpn
                        .get(&rd)
                        .and_then(|t| super::vrf::follow::best_received(t.candidates(prefix)))
                {
                    let (was_remote, now_remote) = import_rt_matches(
                        old.import_rts(afi, source),
                        known.import_rts(afi, source),
                        &received.attr,
                    );
                    before |= was_remote;
                    lost |= was_remote != now_remote;
                    publication_only = !now && now_remote;
                    if publication_only && (was || !was_remote) {
                        let _ = handle
                            .inbox
                            .send(self.sibling_withdrawal(vrf, rd, prefix.into()));
                    }
                }
                before |= was;
                lost |= was && !now;
                match (was, now) {
                    (false, true) => newly.push(winner),
                    (true, true) => still.push(winner),
                    _ => {}
                }
            }
            if newly.is_empty() && still.is_empty() {
                if before && !publication_only {
                    let _ = handle
                        .inbox
                        .send(super::vrf::msg::BgpVrfMsg::WithdrawImport { rd, source, prefix });
                }
                continue;
            }
            // The VRF holds one row per (RD, source) — whichever of the
            // key's paths it was sent last (Type-5s differing only in their
            // Ethernet Tag share one): send each path the new RTs newly
            // match; when none does but a path stopped matching — it may be
            // the one held — send one that still does.
            let sends = if !newly.is_empty() {
                newly
            } else if lost {
                still.into_iter().take(1).collect()
            } else {
                Vec::new()
            };
            for winner in sends {
                let (label, transport) = self.import_label_transport(&winner);
                let _ = handle.inbox.send(super::vrf::msg::BgpVrfMsg::ImportV4 {
                    rd,
                    source,
                    origin: if winner.is_originated() {
                        self.sibling_origin(vrf, rd, prefix.into())
                    } else {
                        super::vrf::msg::ImportOrigin::Received
                    },
                    prefix,
                    attr: (*winner.attr).clone(),
                    label,
                    transport,
                    via_ibgp: winner.learned_from_ibgp(),
                });
            }
        }
    }

    /// VPNv6 / EVPN Type-5 IPv6 twin of [`Self::reimport_vrf_v4`].
    fn reimport_vrf_v6(
        &self,
        vrf: &str,
        old: &RibKnownVrf,
        only: Option<super::vrf::ImportSource>,
    ) {
        let (Some(known), Some(handle)) =
            (self.rib_known_vrfs.get(vrf), self.vrf_registry.get(vrf))
        else {
            return;
        };
        let afi = bgp_packet::Afi::Ip6;
        let own_rd = self.vrfs.get(vrf).and_then(|c| c.rd);
        let mut by_key: BTreeMap<
            (
                bgp_packet::RouteDistinguisher,
                super::vrf::ImportSource,
                ipnet::Ipv6Net,
            ),
            Vec<std::borrow::Cow<'_, super::route::BgpRib>>,
        > = BTreeMap::new();
        for (rd, table) in &self.shard.v6vpn {
            for (prefix, winner) in table.1.iter() {
                let own = winner.is_originated() && Some(*rd) == own_rd;
                let candidates = table.candidates(prefix);
                let Some(path) = super::vrf::vpn_import_path(winner, own, candidates) else {
                    continue;
                };
                by_key
                    .entry((*rd, super::vrf::ImportSource::Vpn, prefix))
                    .or_default()
                    .push(path);
            }
        }
        for (rd, table) in &self.local_rib.evpn {
            for (route, winner) in &table.selected {
                if let bgp_packet::EvpnPrefix::IpPrefix {
                    prefix: ipnet::IpNet::V6(p),
                    ..
                } = route
                    && let Some(path) = super::vrf::vpn_import_path(
                        winner,
                        winner.is_originated(),
                        table.candidates(route),
                    )
                {
                    by_key
                        .entry((*rd, super::vrf::ImportSource::Evpn, *p))
                        .or_default()
                        .push(path);
                }
            }
        }
        by_key.retain(|(_, source, _), _| only.is_none_or(|only| *source == only));
        for ((rd, source, prefix), winners) in by_key {
            let (mut newly, mut still) = (Vec::new(), Vec::new());
            let mut publication_only = false;
            let (mut before, mut lost) = (false, false);
            for winner in winners {
                let (was, now) = import_rt_matches(
                    old.import_rts(afi, source),
                    known.import_rts(afi, source),
                    &winner.attr,
                );
                // VPN has one winner per RD and prefix. A still-matching
                // sibling may gain or lose its received alternative, or
                // the alternative may be the only path matching this VRF.
                if winner.is_originated()
                    && let Some(received) = self
                        .shard
                        .v6vpn
                        .get(&rd)
                        .and_then(|t| super::vrf::follow::best_received(t.candidates(prefix)))
                {
                    let (was_remote, now_remote) = import_rt_matches(
                        old.import_rts(afi, source),
                        known.import_rts(afi, source),
                        &received.attr,
                    );
                    before |= was_remote;
                    lost |= was_remote != now_remote;
                    publication_only = !now && now_remote;
                    if publication_only && (was || !was_remote) {
                        let _ = handle
                            .inbox
                            .send(self.sibling_withdrawal(vrf, rd, prefix.into()));
                    }
                }
                before |= was;
                lost |= was && !now;
                match (was, now) {
                    (false, true) => newly.push(winner),
                    (true, true) => still.push(winner),
                    _ => {}
                }
            }
            if newly.is_empty() && still.is_empty() {
                if before && !publication_only {
                    let _ = handle
                        .inbox
                        .send(super::vrf::msg::BgpVrfMsg::WithdrawImportV6 { rd, source, prefix });
                }
                continue;
            }
            // The VRF holds one row per (RD, source) — whichever of the
            // key's paths it was sent last (Type-5s differing only in their
            // Ethernet Tag share one): send each path the new RTs newly
            // match; when none does but a path stopped matching — it may be
            // the one held — send one that still does.
            let sends = if !newly.is_empty() {
                newly
            } else if lost {
                still.into_iter().take(1).collect()
            } else {
                Vec::new()
            };
            for winner in sends {
                let (label, transport) = self.import_label_transport(&winner);
                let _ = handle.inbox.send(super::vrf::msg::BgpVrfMsg::ImportV6 {
                    rd,
                    source,
                    origin: if winner.is_originated() {
                        self.sibling_origin(vrf, rd, prefix.into())
                    } else {
                        super::vrf::msg::ImportOrigin::Received
                    },
                    prefix,
                    attr: (*winner.attr).clone(),
                    label,
                    transport,
                    via_ibgp: winner.learned_from_ibgp(),
                });
            }
        }
    }

    /// Review finding #29: an address on `ifindex` came or went. Each
    /// Established unnumbered peer there whose RFC 8950 extended next-hop
    /// that changed catches up ([`Self::enhe_catch_up_v4`]).
    fn enhe_next_hop_event(&mut self, ifindex: u32) {
        for ident in self.peers.idents() {
            let Some(peer) = self.peers.get_mut_by_idx(ident) else {
                continue;
            };
            if peer.state == super::peer::State::Established
                && peer.scope_id == Some(ifindex)
                && peer.refresh_enhe_next_hop(&self.interface_addrs)
            {
                self.enhe_catch_up_v4(ident);
            }
        }
    }

    /// Bring peer `ident`'s IPv4-unicast egress in step with its extended
    /// next-hop after it changed: the egress that owns the peer's routes —
    /// its update group's engine or its per-peer egress task, which take the
    /// new `SyncCtx` and then a `Resend`, else main — sends the peer's whole
    /// Adj-RIB-Out again with the new next-hop when there is one: the routes
    /// held back while no link-local was known, or sent with the old
    /// next-hop (review finding #29). Main waits for a flush job still out
    /// on the peer's group, built with the old next-hop.
    fn enhe_catch_up_v4(&mut self, ident: usize) {
        let v4 = bgp_packet::AfiSafi::new(bgp_packet::Afi::Ip, bgp_packet::Safi::Unicast);
        // BMP: a station that is shown what the peer is sent is told the
        // same again.
        if let Some(peer) = self.peers.get_mut_by_idx(ident) {
            self.bmp.sent_again_v4(peer, &self.update_groups);
        }
        let Some(peer) = self.peers.get_mut_by_idx(ident) else {
            return;
        };
        let ctx = peer.sync_ctx(self.router_id, self.as_sets_withdraw);
        let add_path = peer.opt.is_add_path_send(v4.afi, v4.safi);
        let group_task = peer
            .update_group_id
            .get(&v4)
            .and_then(|gid| self.update_groups.get(&v4)?.group_by_id(gid))
            .and_then(|group| group.task.as_ref());
        if let Some(task) = group_task {
            task.send(super::group_egress::GroupEgressDeltaV4::AddMember {
                ident,
                ctx: Box::new(ctx),
                add_path,
            });
            task.send(super::group_egress::GroupEgressDeltaV4::Resend { ident });
        } else if let Some(pet) = peer.pet.as_ref() {
            let _ = pet
                .delta_tx
                .send(super::peer_egress::EgressDeltaV4::Refresh {
                    ctx: Box::new(ctx),
                    add_path,
                });
            let _ = pet.delta_tx.send(super::peer_egress::EgressDeltaV4::Resend);
        } else if let Some(group) = peer
            .update_group_id
            .get(&v4)
            .and_then(|gid| self.update_groups.get_mut(&v4)?.group_by_id_mut(gid))
            && group.flush_inflight_ipv4
        {
            // Sent now, the re-send would be overtaken by the job's bytes
            // with the old next-hop: `flush_done_ipv4` sends it after them.
            group.enhe_resend_pending.insert(ident);
        } else {
            super::update_group::resend_ipv4_enhe(peer, self.router_id, self.as_sets_withdraw);
        }
    }

    /// Our RTC membership (RFC 4684), IPv4 and IPv6: the union of the local
    /// VRFs' import RTs per family, empty meaning the default.
    fn local_rtc_membership(
        &self,
    ) -> (
        std::collections::BTreeSet<bgp_packet::RouteDistinguisher>,
        std::collections::BTreeSet<bgp_packet::RouteDistinguisher>,
    ) {
        let mut v4 = std::collections::BTreeSet::new();
        let mut v6 = std::collections::BTreeSet::new();
        for vrf in self.rib_known_vrfs.values() {
            v4.extend(vrf.rtc_rts(bgp_packet::Afi::Ip));
            v6.extend(vrf.rtc_rts(bgp_packet::Afi::Ip6));
        }
        (v4, v6)
    }

    /// Review finding #19: a local VRF change may have changed our RTC
    /// membership from `before`. The membership was advertised only at
    /// session-up, so tell every Established RTC neighbor what changed.
    fn rtc_membership_changed(
        &mut self,
        before: (
            std::collections::BTreeSet<bgp_packet::RouteDistinguisher>,
            std::collections::BTreeSet<bgp_packet::RouteDistinguisher>,
        ),
    ) {
        let after = self.local_rtc_membership();
        if after == before {
            return;
        }
        for ident in self.peers.idents() {
            let Some(peer) = self.peers.get_mut_by_idx(ident) else {
                continue;
            };
            if peer.state != super::peer::State::Established {
                continue;
            }
            if before.0 != after.0 && peer.is_afi_safi(bgp_packet::Afi::Ip, bgp_packet::Safi::Rtc) {
                super::route::send_rtc_membership_change(peer, false, &before.0, &after.0);
            }
            if before.1 != after.1 && peer.is_afi_safi(bgp_packet::Afi::Ip6, bgp_packet::Safi::Rtc)
            {
                super::route::send_rtc_membership_change(peer, true, &before.1, &after.1);
            }
        }
    }

    /// Use the same received alternative for snapshots, import policy
    /// replay and export RT edits as for live VPN changes.
    fn sibling_origin(
        &self,
        name: &str,
        rd: bgp_packet::RouteDistinguisher,
        prefix: ipnet::IpNet,
    ) -> super::vrf::msg::ImportOrigin {
        let candidates = match prefix {
            ipnet::IpNet::V4(p) => self.shard.v4vpn.get(&rd).map(|t| t.candidates(p)),
            ipnet::IpNet::V6(p) => self.shard.v6vpn.get(&rd).map(|t| t.candidates(p)),
        };
        super::vrf::msg::ImportOrigin::sibling(
            Some(&self.nexthop_cache),
            &self.rib_known_vrfs[name],
            prefix,
            super::vrf::follow::best_received(candidates.unwrap_or_default()),
        )
    }

    /// Loss of the sibling RT need not mean loss of the received RT.
    fn sibling_withdrawal(
        &self,
        name: &str,
        rd: bgp_packet::RouteDistinguisher,
        prefix: ipnet::IpNet,
    ) -> super::vrf::msg::BgpVrfMsg {
        use super::vrf::msg::{BgpVrfMsg, ImportOrigin, ImportSource};
        if let ImportOrigin::Sibling(Some(received)) = self.sibling_origin(name, rd, prefix) {
            return BgpVrfMsg::PublicationOnly {
                rd,
                prefix,
                received,
            };
        }
        let source = ImportSource::Vpn;
        match prefix {
            ipnet::IpNet::V4(prefix) => BgpVrfMsg::WithdrawImport { rd, source, prefix },
            ipnet::IpNet::V6(prefix) => BgpVrfMsg::WithdrawImportV6 { rd, source, prefix },
        }
    }

    /// The service label and the resolved transport a VRF imports `path`
    /// with ([`super::vrf::vpn_import_transport`]).
    fn import_label_transport(
        &self,
        path: &super::route::BgpRib,
    ) -> (u32, Vec<crate::rib::nht::ResolvedNexthop>) {
        let (label, transport) = super::vrf::vpn_import_transport(Some(&self.nexthop_cache), path);
        (label, transport.into_owned())
    }

    /// The VRFs follow a change of a VPN route
    /// ([`super::vrf::VrfImportDispatcher::follow`]).
    fn vrfs_follow(&self, change: super::vrf::VpnRouteChange) {
        super::vrf::VrfImportDispatcher {
            rib_known_vrfs: &self.rib_known_vrfs,
            vrf_registry: &self.vrf_registry,
        }
        .follow(Some(&self.nexthop_cache), &change);
    }

    /// The VRFs follow a change of the VPNv4 route `(rd, prefix)`, whose
    /// best path is `selected` now. `gone` are the paths replaced or
    /// removed, and `exporter` is the VRF that did it, if one did.
    fn vrfs_follow_v4(
        &self,
        rd: bgp_packet::RouteDistinguisher,
        prefix: ipnet::Ipv4Net,
        selected: &[super::route::BgpRib],
        gone: &[super::route::BgpRib],
        exporter: Option<&str>,
    ) {
        let table = self.shard.v4vpn.get(&rd);
        self.vrfs_follow(super::vrf::VpnRouteChange {
            rd,
            source: super::vrf::ImportSource::Vpn,
            prefix: prefix.into(),
            winner: selected.first(),
            candidates: table.map(|t| t.candidates(prefix)).unwrap_or_default(),
            gone,
            exporter,
        });
    }

    /// VPNv6 twin of [`Self::vrfs_follow_v4`].
    fn vrfs_follow_v6(
        &self,
        rd: bgp_packet::RouteDistinguisher,
        prefix: ipnet::Ipv6Net,
        selected: &[super::route::BgpRib],
        gone: &[super::route::BgpRib],
        exporter: Option<&str>,
    ) {
        let table = self.shard.v6vpn.get(&rd);
        self.vrfs_follow(super::vrf::VpnRouteChange {
            rd,
            source: super::vrf::ImportSource::Vpn,
            prefix: prefix.into(),
            winner: selected.first(),
            candidates: table.map(|t| t.candidates(prefix)).unwrap_or_default(),
            gone,
            exporter,
        });
    }

    /// The VRFs follow the next hop of a path to an EVPN Type-5 route, whose
    /// best path is `selected`.
    fn vrfs_follow_type5(
        &self,
        rd: bgp_packet::RouteDistinguisher,
        prefix: &bgp_packet::EvpnPrefix,
        selected: &[super::route::BgpRib],
    ) {
        let bgp_packet::EvpnPrefix::IpPrefix { prefix: net, .. } = prefix else {
            return;
        };
        let table = self.local_rib.evpn.get(&rd);
        self.vrfs_follow(super::vrf::VpnRouteChange {
            rd,
            source: super::vrf::ImportSource::Evpn,
            prefix: *net,
            winner: selected.first(),
            candidates: table.map(|t| t.candidates(prefix)).unwrap_or_default(),
            gone: &[],
            exporter: None,
        });
    }

    /// Review finding #24: VRF `vrf`'s own row `(rd, prefix)` was re-tagged
    /// from `old` to `new`. Re-run the local leak: a sibling VRF the old
    /// RTs selected and the new do not withdraws the row; every VRF the new
    /// RTs select imports it (a refresh for one that already had it). `vrf`
    /// itself is skipped, as on the Export path.
    fn releak_retagged_v4(
        &self,
        vrf: &str,
        rd: bgp_packet::RouteDistinguisher,
        prefix: ipnet::Ipv4Net,
        old: &bgp_packet::BgpAttr,
        new: &super::route::BgpRib,
        label: u32,
    ) {
        let before = import_targets(
            &self.rib_known_vrfs,
            super::vrf::ImportSource::Vpn,
            &old.ecom,
            Some(vrf),
        );
        let after = import_targets(
            &self.rib_known_vrfs,
            super::vrf::ImportSource::Vpn,
            &new.attr.ecom,
            Some(vrf),
        );
        for name in before.iter().filter(|n| !after.contains(n)) {
            if let Some(handle) = self.vrf_registry.get(name) {
                let _ = handle
                    .inbox
                    .send(self.sibling_withdrawal(name, rd, prefix.into()));
            }
        }
        for name in &after {
            if let Some(handle) = self.vrf_registry.get(name) {
                let _ = handle.inbox.send(super::vrf::msg::BgpVrfMsg::ImportV4 {
                    rd,
                    source: super::vrf::ImportSource::Vpn,
                    origin: self.sibling_origin(name, rd, prefix.into()),
                    prefix,
                    attr: (*new.attr).clone(),
                    label,
                    transport: Vec::new(),
                    via_ibgp: new.learned_from_ibgp(),
                });
            }
        }
    }

    /// VPNv6 twin of [`Self::releak_retagged_v4`].
    fn releak_retagged_v6(
        &self,
        vrf: &str,
        rd: bgp_packet::RouteDistinguisher,
        prefix: ipnet::Ipv6Net,
        old: &bgp_packet::BgpAttr,
        new: &super::route::BgpRib,
        label: u32,
    ) {
        let before = import_targets_v6(
            &self.rib_known_vrfs,
            super::vrf::ImportSource::Vpn,
            &old.ecom,
            Some(vrf),
        );
        let after = import_targets_v6(
            &self.rib_known_vrfs,
            super::vrf::ImportSource::Vpn,
            &new.attr.ecom,
            Some(vrf),
        );
        for name in before.iter().filter(|n| !after.contains(n)) {
            if let Some(handle) = self.vrf_registry.get(name) {
                let _ = handle
                    .inbox
                    .send(self.sibling_withdrawal(name, rd, prefix.into()));
            }
        }
        for name in &after {
            if let Some(handle) = self.vrf_registry.get(name) {
                let _ = handle.inbox.send(super::vrf::msg::BgpVrfMsg::ImportV6 {
                    rd,
                    source: super::vrf::ImportSource::Vpn,
                    origin: self.sibling_origin(name, rd, prefix.into()),
                    prefix,
                    attr: (*new.attr).clone(),
                    label,
                    transport: Vec::new(),
                    via_ibgp: new.learned_from_ibgp(),
                });
            }
        }
    }

    /// Have `vrf` export its routes for `table` once more, if it has an
    /// export policy for them. Such a route can have route targets the
    /// policy gave it, which are not told apart from the VRF's own here.
    /// Without a policy the caller tags the routes it holds.
    fn vrf_policy_exports_again(&self, vrf: &str, table: super::vrf::VrfPolicyTable) -> bool {
        use super::vrf::{VrfPolicyDir, VrfPolicyUse};
        let at = VrfPolicyUse::new(table, VrfPolicyDir::Export);
        let has_policy = self
            .vrfs
            .get(vrf)
            .is_some_and(|cfg| cfg.policies.contains_key(&at));
        let Some(handle) = self.vrf_registry.get(vrf).filter(|_| has_policy) else {
            return false;
        };
        let msg = super::vrf::msg::BgpVrfMsg::Reexport(table);
        handle.inbox.send(msg).is_ok()
    }

    /// Re-tag and re-advertise a VRF's locally-originated VPNv4 routes
    /// with the current export route-targets. Called when a VRF's RT
    /// policy is (re-)learned: the per-VRF route export can race ahead of
    /// the `VrfRouteTargets` message (the export reads `rib_known_vrfs` at
    /// emit time), so the `v4vpn` row can be left tagged with no export RT
    /// and the remote PE cannot import it. Re-tagging here closes the
    /// race — both an immediate re-advertise to established peers and any
    /// later `route_sync_vpnv4` dump then carry the RTs. Stale RT
    /// ecommunities are stripped first so a genuine RT reconfig replaces
    /// rather than accumulates. IPv4 only today (VPNv6 re-tag is a
    /// follow-up, consistent with the existing VPNv6-event-driven gaps).
    fn retag_vrf_exports_v4(&mut self, vrf: &str) {
        if self.vrf_policy_exports_again(vrf, super::vrf::VrfPolicyTable::Ipv4) {
            return;
        }
        let Some(rd) = self.vrfs.get(vrf).and_then(|c| c.rd) else {
            return;
        };
        let export_rts = self
            .rib_known_vrfs
            .get(vrf)
            .map(|k| k.export_rts_v4.clone())
            .unwrap_or_default();
        // Snapshot the originated rows (clone to release the `local_rib`
        // borrow before mutating it / `peers` below).
        let rows: Vec<(ipnet::Ipv4Net, super::route::BgpRib)> = self
            .shard
            .v4vpn
            .get(&rd)
            .map(|t| {
                t.0.iter()
                    .filter_map(|(p, ribs)| {
                        ribs.iter()
                            .find(|r| r.ident == super::route::ORIGINATED_PEER)
                            .map(|r| (p, r.clone()))
                    })
                    .collect()
            })
            .unwrap_or_default();
        for (prefix, mut rib) in rows {
            let old_attr = rib.attr.clone();
            let mut attr = (*rib.attr).clone();
            // Strip existing Route-Target ecoms (RFC 4360 sub-type 0x02)
            // so a genuine RT change replaces; the race case has none.
            if let Some(ref mut ecom) = attr.ecom {
                ecom.0.retain(|v| v.low_type != 0x02);
                if ecom.0.is_empty() {
                    attr.ecom = None;
                }
            }
            // An SRv6 VRF's row takes its Prefix-SID and label again, so a
            // `segment-routing srv6 transposition` change reaches it.
            if let Some(e) = self.srv6_export_nexthop(vrf, &mut attr) {
                rib.label = Some(e.label_obj());
            }
            let tagged = tag_attr_with_export_rts(attr, &export_rts);
            rib.attr = self.shard.intern(tagged);
            let leak_label = local_leak_label(&rib.attr, rib.label);
            self.releak_retagged_v4(vrf, rd, prefix, &old_attr, &rib, leak_label);
            let mut addpath_rib = rib.clone();
            let (_, selected, local_id) = self.shard.update(Some(rd), prefix, rib);
            addpath_rib.local_id = local_id;
            let mut top = super::peer::BgpTop {
                router_id: &self.router_id,
                srv6_ipv6_export: self.srv6_ipv6_export.as_ref(),
                local_rib: &mut self.local_rib,
                shard: &mut self.shard,
                tx: &self.tx,
                rib_client: &self.ctx.rib,
                attr_store: &mut self.attr_store,
                update_groups: &mut self.update_groups,
                interface_addrs: &self.interface_addrs,
                color_policy: Some(&self.color_policy),
                flex_algo_routes: Some(&self.flex_algo_routes),
                flex_algo_srv6_routes: Some(&self.flex_algo_srv6_routes),
                vrf_export: None,
                vrf_import: None,
                nexthop_cache: None,
                vrf_transport_v4: None,
                vrf_transport_v6: None,
                as_sets_withdraw: self.as_sets_withdraw,
            };
            super::route::route_advertise_to_peers(
                Some(rd),
                prefix,
                &selected,
                super::route::ORIGINATED_PEER,
                &mut top,
                &mut self.peers,
            );
            // AddPath peers are not in the plain fan-out: send them the
            // re-tagged row too (review finding #24).
            super::route::route_advertise_to_addpath(
                Some(rd),
                prefix,
                &addpath_rib,
                super::route::ORIGINATED_PEER,
                &mut top,
                &mut self.peers,
            );
        }
    }

    /// VPNv6 counterpart of [`Self::retag_vrf_exports_v4`]. Closes the same
    /// export-RT race for the v6 address family: a per-VRF route can be
    /// originated into `v6vpn` before this VRF's `VrfRouteTargets` lands,
    /// leaving the row with no export RT — so a remote PE receives it with
    /// no extended-community and `import_targets_v6` finds no target,
    /// silently dropping it (the VPNv4 side had this fix; v6 did not, so
    /// VPNv6-over-SRv6 imports were intermittently lost). Re-tag + re-
    /// advertise this VRF's originated v6 rows with the current export RTs.
    fn retag_vrf_exports_v6(&mut self, vrf: &str) {
        if self.vrf_policy_exports_again(vrf, super::vrf::VrfPolicyTable::Ipv6) {
            return;
        }
        let Some(rd) = self.vrfs.get(vrf).and_then(|c| c.rd) else {
            return;
        };
        let export_rts = self
            .rib_known_vrfs
            .get(vrf)
            .map(|k| k.export_rts_v6.clone())
            .unwrap_or_default();
        let rows: Vec<(ipnet::Ipv6Net, super::route::BgpRib)> = self
            .shard
            .v6vpn
            .get(&rd)
            .map(|t| {
                t.0.iter()
                    .filter_map(|(p, ribs)| {
                        ribs.iter()
                            .find(|r| r.ident == super::route::ORIGINATED_PEER)
                            .map(|r| (p, r.clone()))
                    })
                    .collect()
            })
            .unwrap_or_default();
        for (prefix, mut rib) in rows {
            let old_attr = rib.attr.clone();
            let mut attr = (*rib.attr).clone();
            // Strip existing Route-Target ecoms (RFC 4360 sub-type 0x02)
            // so a genuine RT change replaces; the race case has none.
            if let Some(ref mut ecom) = attr.ecom {
                ecom.0.retain(|v| v.low_type != 0x02);
                if ecom.0.is_empty() {
                    attr.ecom = None;
                }
            }
            // An SRv6 VRF's row takes its Prefix-SID and label again, so a
            // `segment-routing srv6 transposition` change reaches it.
            if let Some(e) = self.srv6_export_nexthop(vrf, &mut attr) {
                rib.label = Some(e.label_obj());
            }
            let tagged = tag_attr_with_export_rts(attr, &export_rts);
            rib.attr = self.shard.intern(tagged);
            let leak_label = local_leak_label(&rib.attr, rib.label);
            self.releak_retagged_v6(vrf, rd, prefix, &old_attr, &rib, leak_label);
            let mut addpath_rib = rib.clone();
            let (_, selected, local_id) = self.shard.update_v6vpn(rd, prefix, rib);
            addpath_rib.local_id = local_id;
            let mut top = super::peer::BgpTop {
                router_id: &self.router_id,
                srv6_ipv6_export: self.srv6_ipv6_export.as_ref(),
                local_rib: &mut self.local_rib,
                shard: &mut self.shard,
                tx: &self.tx,
                rib_client: &self.ctx.rib,
                attr_store: &mut self.attr_store,
                update_groups: &mut self.update_groups,
                interface_addrs: &self.interface_addrs,
                color_policy: Some(&self.color_policy),
                flex_algo_routes: Some(&self.flex_algo_routes),
                flex_algo_srv6_routes: Some(&self.flex_algo_srv6_routes),
                vrf_export: None,
                vrf_import: None,
                nexthop_cache: None,
                vrf_transport_v4: None,
                vrf_transport_v6: None,
                as_sets_withdraw: self.as_sets_withdraw,
            };
            super::route::route_advertise_to_peers_vpnv6(
                rd,
                prefix,
                &selected,
                &mut top,
                &mut self.peers,
            );
            // AddPath peers are not in the plain fan-out (review finding #24).
            super::route::route_advertise_to_peers_vpnv6_addpath(
                rd,
                prefix,
                &addpath_rib,
                &mut top,
                &mut self.peers,
            );
        }
    }

    /// Push the current colour-steering snapshot (Color→Flex-Algo
    /// bindings + the per-algo SRv6 End-SID shadow) to every per-VRF
    /// task, so a per-VRF SRv6 L3VPN route whose Color binds to a
    /// Flex-Algo gets the algo-N End SID prepended at FIB install. The
    /// per-VRF tasks leak their `RibRx` half, so the shadow can't reach
    /// them by subscription — the global task mirrors it via
    /// `BgpVrfMsg::ColourSteering` instead.
    ///
    /// Called on shadow change (each IS-IS SPF that moves a per-algo
    /// End SID), colour-policy commit, and VRF spawn. No-op when no VRF
    /// is spawned. Sent per-change today; coalescing across a
    /// convergence burst is a follow-up (VRFs are few and shadow churn
    /// is transient).
    pub fn broadcast_colour_steering(&self) {
        if self.vrf_registry.is_empty() {
            return;
        }
        for handle in self.vrf_registry.values() {
            let _ = handle
                .inbox
                .send(super::vrf::msg::BgpVrfMsg::ColourSteering {
                    color_policy: self.color_policy.clone(),
                    srv6_shadow: self.flex_algo_srv6_routes.clone(),
                });
        }
    }

    /// Push the instance-wide `router bgp tracing { … }` config to every
    /// per-VRF task. A per-VRF `ConfigChannel` only receives
    /// `/router/bgp/vrf/<name>/…`, so the instance-scoped tracing path
    /// can't reach those tasks by config dispatch — same reason
    /// [`Self::broadcast_colour_steering`] exists. Called from
    /// `propagate_instance_tracing`, which already re-snapshots the
    /// global peers; spawn-time seeding goes through `spawn_bgp_vrf`.
    pub fn broadcast_tracing(&self) {
        for handle in self.vrf_registry.values() {
            let _ = handle
                .inbox
                .send(super::vrf::msg::BgpVrfMsg::Tracing(self.tracing.clone()));
        }
    }

    /// Rebuild the config-derived MUP segment catalog and, when it changed,
    /// push it to every per-VRF task (`tracing`-style broadcast, diff-gated
    /// against the last pushed copy). Hooked at the top of
    /// `reconcile_mup_segment`, which already runs at every site where
    /// segment config or kernel table ids move (commit diff, `VrfAdd` via
    /// the kernel-ctx respawn, `VrfDel`, MUP RT changes, router-id).
    pub(super) fn push_mup_segment_catalog(&mut self) {
        let catalog = mup_segment_catalog_from(&self.vrfs, &self.rib_known_vrfs);
        if catalog == self.mup_segment_catalog {
            return;
        }
        for handle in self.vrf_registry.values() {
            let _ = handle
                .inbox
                .send(super::vrf::msg::BgpVrfMsg::MupSegmentCatalog(
                    catalog.clone(),
                ));
        }
        self.mup_segment_catalog = catalog;
        // Mirror the interwork view into the NHT cache — it picks the table
        // a MUP ST1 endpoint (gNB) registers and resolves in — then migrate
        // any live endpoint registration the change re-homed, so track and
        // untrack always agree on the table.
        let interwork: Vec<(ipnet::IpNet, u32)> = self
            .mup_segment_catalog
            .interwork
            .iter()
            .filter_map(|e| e.prefix.map(|p| (p, e.table_id)))
            .collect();
        self.nexthop_cache.set_mup_interwork(interwork);
        self.remap_mup_endpoint_registrations();
    }

    /// Move every `MupEndpoint` registration whose table no longer matches
    /// the interwork view onto the right one: untrack (and unregister when
    /// last) under the old table, track (and register when first) under the
    /// new. A fresh registration's sync-first `NexthopUpdate` reply drives
    /// the downlink re-dispatch; when the new entry was already live no
    /// update fires, so the ST1 is re-dispatched here with the entry's
    /// current resolution.
    fn remap_mup_endpoint_registrations(&mut self) {
        for (old_vrf, new_vrf, nh, deps) in self.nexthop_cache.mup_endpoint_moves() {
            for dep in deps {
                if self.nexthop_cache.untrack(old_vrf, nh, &dep) {
                    let _ = self.ctx.rib.send(crate::rib::Message::NexthopUnregister {
                        proto: "bgp".to_string(),
                        nh,
                        vrf_id: old_vrf,
                    });
                }
                let (needs_register, _reachable) =
                    self.nexthop_cache.track(new_vrf, nh, dep.clone());
                if needs_register {
                    let _ = self.ctx.rib.send(crate::rib::Message::NexthopRegister {
                        proto: "bgp".to_string(),
                        nh,
                        vrf_id: new_vrf,
                    });
                } else if let super::nht::NhtDep::MupEndpoint(rd, prefix) = dep {
                    let reachable = !self.nexthop_cache.transport_for(new_vrf, nh).is_empty();
                    self.mup_redispatch_endpoint(new_vrf, nh, rd, prefix, reachable);
                }
            }
        }
    }

    /// Seed one freshly spawned per-VRF task with the current catalog. The
    /// broadcast above only fires on *change*, and a (re)spawned task must
    /// still learn the standing entries of the other segments (its own
    /// default is empty). The colour-steering re-seed after each spawn is
    /// the precedent.
    fn seed_mup_segment_catalog(&self, handle: &super::vrf::BgpVrfHandle) {
        let _ = handle
            .inbox
            .send(super::vrf::msg::BgpVrfMsg::MupSegmentCatalog(
                self.mup_segment_catalog.clone(),
            ));
    }

    pub fn process_rib_msg(&mut self, msg: RibRx) {
        // println!("RIB Message {:?}", msg);
        match msg {
            RibRx::LinkAdd(link) => {
                // Maintain the name↔ifindex mirror used by
                // interface-neighbor materialization. Keeps the most
                // recent name for an ifindex; renames are rare but
                // covered by simple insert-replaces-on-collision.
                let prev_index = self
                    .link_index_by_name
                    .insert(link.name.clone(), link.index);
                let index_changed = prev_index != Some(link.index);
                self.link_name_by_index
                    .insert(link.index, link.name.clone());
                // The port's bridge membership, for EVIs declared by
                // bridge name: a change re-derives the port's per-EVI A-D
                // routes and the DF roles / ESI-label slots teed for it.
                let old_master = match link.master {
                    Some(m) => self.link_master.insert(link.index, m),
                    None => self.link_master.remove(&link.index),
                };
                if old_master != link.master {
                    self.evpn_resync_ad_evi_for_port(link.index);
                    self.evpn_es_df_sync();
                }
                // Another bridge has the ifindex, or BGP learns of one after
                // its ports (it was in a VRF): they may be in other EVIs now.
                if !link.bridge {
                    self.bridge_last_name.remove(&link.index);
                } else if self
                    .bridge_last_name
                    .insert(link.index, link.name.clone())
                    .as_ref()
                    != Some(&link.name)
                {
                    self.evpn_resync_ad_evi();
                    self.evpn_es_df_sync();
                    self.etree_label_reconcile();
                }
                // Whether the link is a VXLAN device decides whether it
                // counts as an AC of its VNI, so which VNIs have leaf ACs
                // only (the E-Tree IMET colour).
                let vxlan_changed = if link.vni.is_some() {
                    self.vxlan_links.insert(link.index)
                } else {
                    self.vxlan_links.remove(&link.index)
                };
                if vxlan_changed {
                    self.etree_imet_reconcile();
                }
                // Whether a neighbor can be on the link at all decides
                // whether a session sourced from one of its addresses
                // rides it (`ConnectedSubnets::ifindex_for`), and the
                // single-hop BFD key follows. The link's addresses may
                // have been recorded before the link itself.
                if self
                    .connected_subnets
                    .set_loopback(link.index, link.is_loopback_like())
                {
                    super::config::bfd_reconcile_all(self);
                }
                // The name came back under a new ifindex (the link was
                // deleted and re-created): remove the interface-neighbor
                // peer left on the old ifindex before materializing on the
                // new one, or both stay.
                if let Some(old) = prev_index.filter(|&old| old != link.index) {
                    super::interface_neighbor::remove_old_ifindex_peer(self, &link.name, old);
                }
                // The ifindex came back under another name (a rename, or
                // a deleted link's ifindex reused): the peer left on it
                // belongs to the old name, and the new one would adopt it.
                super::interface_neighbor::remove_other_name_peer(self, link.index, &link.name);
                // An `interface-neighbor` typed before RIB announced
                // this link (config replay at startup races the link
                // dump) materializes its dormant peer now, so the
                // neighbor is listed by `show bgp summary` without
                // waiting for the remote's first RA.
                if self.interface_neighbors.contains_key(&link.name) {
                    super::interface_neighbor::materialize_dormant(self, &link.name);
                }
                // An Ethernet Segment naming this link as its access port
                // could not resolve it until now (the same startup race),
                // so MACs learned there originated single-homed Type-2s —
                // the config-edit resync sites all ran before the name
                // resolved. Re-originate them under the segment ESI.
                let esis_on_link: Vec<[u8; 10]> = self
                    .ethernet_segments
                    .values()
                    .filter(|es| es.interface.as_deref() == Some(&link.name))
                    .filter_map(|es| es.esi)
                    .collect();
                // An E-Tree leaf AC whose link was not known yet when MACs
                // were learned on it (the same race): `macip_etree_leaf`
                // found no name for their port, so they went out as roots.
                // Re-originate them with the leaf flag. Only when the name
                // gains or changes its ifindex: no other link update
                // changes a MAC's colour.
                if index_changed && self.etree_leaf_ifs.contains(&link.name) {
                    self.evpn_resync_macip_esi();
                }
                // A leaf AC's link (index, bridge) decides which EVIs have
                // leaves: the leaf label, its route and the leaf slots.
                if self.etree_leaf_ifs.contains(&link.name) {
                    self.etree_label_reconcile();
                }
                if !esis_on_link.is_empty() {
                    if index_changed {
                        self.evpn_resync_ad_evi();
                    }
                    self.evpn_resync_macip_esi();
                    // The cradle tee names the port; a `SetEthernetSegment`
                    // sent before cradle attached it was refused, so force
                    // the port list out again now that the link exists.
                    for esi in &esis_on_link {
                        if let Some(sent) = self.es_df_sent.get_mut(esi) {
                            sent.port = None;
                        }
                    }
                    self.evpn_es_df_sync();
                }
                // The link's flags say whether the access side is usable:
                // a segment port or VPWS attachment circuit that arrived
                // down — or came back under a new ifindex — is handled
                // exactly like a LinkDown / LinkUp on it.
                self.evpn_link_state(&link.name, link.is_up());
                // The name may be one an `update-source <interface>` was
                // waiting for (config replay at startup races the link
                // dump), or have moved to another ifindex.
                super::config::update_source_resolve_all(self);
            }
            // Fast external failover: a link going operationally down
            // (or disappearing) immediately resets the single-hop eBGP
            // sessions riding it, instead of leaving them to hold-timer
            // expiry. LinkUp re-kicks parked peers for fast
            // reconvergence.
            RibRx::LinkDown(ifindex) => {
                self.link_down_failover(ifindex);
                self.evpn_link_ifindex_state(ifindex, false);
            }
            RibRx::LinkDel(ifindex) => {
                self.link_down_failover(ifindex);
                self.evpn_link_ifindex_state(ifindex, false);
                let etree_leaf = self
                    .link_name_by_index
                    .remove(&ifindex)
                    .is_some_and(|name| self.etree_leaf_ifs.contains(&name));
                self.link_master.remove(&ifindex);
                self.vxlan_links.remove(&ifindex);
                // A deleted link's addresses are not reliably withdrawn
                // one by one (a veth moved into another netns emits only
                // RTM_DELLINK), so sweep its contributions out of the
                // address registries — otherwise `covers()` keeps
                // passing the connected check against a subnet that no
                // longer exists and the next-hop sources go stale. Not
                // done for LinkDown: v4 addresses persist across admin
                // down/up, and the kernel's v6 flush arrives as
                // explicit AddrDel events.
                self.interface_addrs.purge_ifindex(ifindex);
                self.connected_subnets.purge_ifindex(ifindex);
                self.refresh_connected();
                // The name is no live link's now (`live_link_index`), and
                // the addresses went with it: an `update-source` by that
                // name gives nothing until the interface is back.
                super::config::update_source_resolve_all(self);
                super::config::bfd_reconcile_all(self);
                // A leaf AC gone takes its EVIs out of the leaf set; any
                // AC gone may leave a VNI with leaves only (its IMET
                // colour).
                if etree_leaf {
                    self.etree_label_reconcile();
                } else {
                    self.etree_imet_reconcile();
                }
            }
            RibRx::LinkUp(ifindex) => {
                self.link_up_kick(ifindex);
                self.evpn_link_ifindex_state(ifindex, true);
            }
            RibRx::AddrAdd(addr) => {
                self.interface_addrs.record(&addr);
                self.connected_subnets.record(&addr);
                self.refresh_connected();
                // An address an `update-source <interface>` can take, or
                // one that just got through duplicate address detection.
                super::config::update_source_resolve_all(self);
                // The connected ifindex keys single-hop BFD sessions (the
                // XDP data plane attaches by it): re-reconcile so a
                // session subscribed before this address was learned picks up
                // its concrete ifindex. Per-neighbor no-op when unchanged.
                super::config::bfd_reconcile_all(self);
                self.enhe_next_hop_event(addr.ifindex);
            }
            RibRx::AddrDel(addr) => {
                self.interface_addrs.forget(&addr);
                self.connected_subnets.forget(&addr);
                self.refresh_connected();
                super::config::update_source_resolve_all(self);
                super::config::bfd_reconcile_all(self);
                self.enhe_next_hop_event(addr.ifindex);
            }
            RibRx::RouterIdUpdate(router_id) => {
                // RIB-derived router-id (`system router-id` config
                // or the automatic pick from interface addresses).
                // Without this arm BGP emitted OPEN with 0.0.0.0 in
                // the BGP Identifier whenever the operator hadn't
                // typed `set router bgp global router-id <ip>`.
                self.rib_router_id_update(router_id);
            }
            RibRx::HostnameUpdate(hostname) => {
                self.rib_hostname_update(hostname);
            }
            RibRx::FdbAdd(entry) => {
                // Cache durably so we can replay on `advertise_all_vni`
                // false→true transitions — see `local_fdb` doc.
                self.local_fdb
                    .insert((entry.vni, entry.mac, entry.ip), entry.clone());
                self.evpn_originate_macip(&entry);
            }
            RibRx::FdbDel(entry) => {
                self.local_fdb.remove(&(entry.vni, entry.mac, entry.ip));
                // No longer local: detection forgets the address once
                // nothing is left of it.
                self.local_rib.evpn_dad.local_gone(
                    entry.vni,
                    entry.mac,
                    entry.ip,
                    std::time::Instant::now(),
                );
                self.evpn_withdraw_macip(&entry);
            }
            RibRx::VxlanAdd { vni, vtep_local } => {
                self.local_vxlans.insert(vni, vtep_local);
                self.evpn_vteps_sync();
                self.evpn_originate_imet(vni, vtep_local);
                // Re-originate any MAC learned before this VXLAN device was
                // observed: cradle's WatchFdb replays already-learned CE MACs
                // the instant zebra subscribes, which can beat the device's
                // RTM_NEWLINK, so their Type-2 was originated with a stale
                // (router-id) nexthop. `evpn_originate_macip` now resolves the
                // VTEP from `local_vxlans`, so re-running it fixes the nexthop.
                // Idempotent (same prefix replaces).
                let stale: Vec<FdbEntry> = self.local_fdb.vni(vni).cloned().collect();
                for entry in stale {
                    self.evpn_originate_macip(&entry);
                }
                // A VRF may use this VNI as its EVPN symmetric-IRB L3VNI.
                // Its Type-5 routes were originated with a router-id (not
                // VTEP) next-hop if they raced ahead of this device; re-
                // originate them now that the VTEP resolves.
                // `reoriginate_vrf_type5` re-emits the Type-5 with the current
                // `vxlan_type5` (VTEP + RMAC).
                let vxlan_vrfs: Vec<String> = self
                    .vrfs
                    .iter()
                    .filter(|(_, c)| c.type5_vxlan() && c.l3vni == Some(vni))
                    .map(|(n, _)| n.clone())
                    .collect();
                for vrf in vxlan_vrfs {
                    self.reoriginate_vrf_type5(&vrf);
                }
                // A VPWS service advertising this VNI resolved its Type-1
                // nexthop before the device was observed — same race as the
                // Type-2/Type-5 cases above. Full reconcile rather than a
                // bare re-originate: the device also makes the VNI an
                // L2VNI, so the service may now be parked in vni-conflict,
                // which must withdraw the stale Type-1.
                if self.evpn_encap.is_vxlan() {
                    let stale: Vec<String> = self
                        .local_rib
                        .evpn_vpws
                        .services
                        .iter()
                        .filter(|(_, svc)| svc.vni_or_evi() == Some(vni))
                        .map(|(name, _)| name.clone())
                        .collect();
                    for name in stale {
                        self.vpws_reconcile(&name);
                    }
                }
            }
            RibRx::VxlanDel { vni } => {
                if let Some(vtep_local) = self.local_vxlans.remove(&vni) {
                    self.evpn_withdraw_imet(vni, vtep_local);
                }
                // Local imports and gateway exports require a live VTEP.
                let vxlan_vrfs = self
                    .vrfs
                    .iter()
                    .filter(|(_, c)| c.type5_vxlan() && c.l3vni == Some(vni))
                    .map(|(n, c)| (n.clone(), c.gateway_pe))
                    .collect::<Vec<_>>();
                for (vrf, gateway) in vxlan_vrfs {
                    let Some(routes) = self.vrf_type5.get(&vrf) else {
                        continue;
                    };
                    let affected = routes
                        .iter()
                        .filter_map(|(&net, r)| (gateway || r.local_import).then_some(net))
                        .collect::<Vec<_>>();
                    for net in affected {
                        self.originate_vrf_type5(&vrf, net);
                    }
                }
                self.evpn_vteps_sync();
                // The removed L2VNI may have been the owner a parked VPWS
                // service was waiting on.
                self.vpws_retry_conflicts();
            }
            RibRx::CradleUp => {
                // The tee is (re)born: everything ES-related sent before
                // this point never reached it. Forget what was sent and
                // re-sync from the segments' state.
                self.es_df_sent.clear();
                self.es_nhg_sent.clear();
                self.evpn_es_df_sync();
                self.evpn_es_nhg_sync();
                // ... and the E-Tree leaf label and leaf slots (RFC 8317
                // §4.2.1). A leaf label drawn at config load precedes the
                // tee, and a lost one leaves every peer's leaf-labelled
                // copy dropped here as malformed.
                self.etree_leaf_label_teed = None;
                self.etree_slots_sent.clear();
                self.etree_leaf_arg_teed = None;
                self.etree_srv6_slots_sent.clear();
                self.etree_srv6_root_only_sent.clear();
                self.local_rib.etree_remotes_sent.clear();
                self.etree_label_reconcile();
            }
            RibRx::L2PortEvis { ifindex, vnis } => {
                // A snapshot, so an unchanged set is a no-op — the RIB
                // re-publishes a whole bridge whenever any part of it
                // moves, and re-originating every A-D on every such event
                // would churn the Adj-RIB-Out for nothing.
                let previous = if vnis.is_empty() {
                    self.l2_port_evis.remove(&ifindex)
                } else {
                    self.l2_port_evis.insert(ifindex, vnis.clone())
                };
                if previous.unwrap_or_default() != vnis {
                    self.evpn_resync_ad_evi_for_port(ifindex);
                    // The EVI set is the bridge-domain set the DF-role tee
                    // carves over (one role per (ESI, bd)).
                    self.evpn_es_df_sync();
                    // ... and a leaf AC's EVIs are the leaf-label route's
                    // RTs and the leaf slots' bridge domains.
                    if self
                        .link_name_by_index
                        .get(&ifindex)
                        .is_some_and(|name| self.etree_leaf_ifs.contains(name))
                    {
                        self.etree_label_reconcile();
                    } else {
                        // Any AC's EVIs decide which VNIs have leaf ACs
                        // only (the E-Tree IMET colour).
                        self.etree_imet_reconcile();
                    }
                }
            }
            RibRx::SnoopJoin {
                vni,
                vtep_local,
                group,
                source,
            } => {
                // Cache durably so we can replay on `igmp_mld_proxy`
                // false→true transitions — see `local_smet` doc.
                self.local_smet.insert((vni, group, source), vtep_local);
                self.evpn_originate_smet(vni, vtep_local, group, source);
                // RFC 9572 §3.2: with segmentation, also advertise a selective
                // S-PMSI tunnel (Type-10) for the flow (no-op unless enabled).
                self.evpn_originate_spmsi(vni, vtep_local, group, source);
            }
            RibRx::SnoopLeave {
                vni,
                vtep_local,
                group,
                source,
            } => {
                self.local_smet.remove(&(vni, group, source));
                self.evpn_withdraw_smet(vni, vtep_local, group, source);
                self.evpn_withdraw_spmsi(vni, vtep_local, group, source);
            }
            RibRx::VrfAdd {
                name,
                table_id,
                ifindex,
            } => {
                // Preserve any RT cache already populated from a
                // prior `VrfRouteTargets` (e.g. when the operator
                // sets RTs in the same commit as the VRF itself
                // and they happen to arrive before `VrfAdd`).
                let entry = RibKnownVrf {
                    table_id,
                    ifindex,
                    inter_as_hybrid: self.vrfs.get(&name).is_some_and(|c| c.inter_as_hybrid),
                    going: false,
                    ..self.rib_known_vrfs.remove(&name).unwrap_or_default()
                };
                self.rib_known_vrfs.insert(name.clone(), entry);
                // If the operator already committed `router bgp vrf
                // <name> ...` and the placeholder context is in
                // place, swap it for a real `for_vrf` now. The
                // placeholder spawn happened before the kernel had
                // assigned `table_id`; without this respawn the
                // `SO_BINDTODEVICE` binding would never fire for
                // that VRF.
                self.maybe_respawn_vrf_with_kernel_ctx(&name);
            }
            RibRx::VrfGoing { name, hold } => {
                // The VRF is still whole, and the RIB waits for `hold`
                // before it takes it apart: the VRF's instance closes
                // its sessions now, so that its neighbors see them
                // closed (`BgpVrf::vrf_going`). With no instance for
                // the VRF the hold is let go here.
                //
                // The task that is told is the one that runs now. One
                // started from here on, before `VrfDel` (an `rd`
                // changed in the commit that deletes the VRF), is
                // started without the VRF: the row says so.
                if let Some(known) = self.rib_known_vrfs.get_mut(&name) {
                    known.going = true;
                }
                if let Some(handle) = self.vrf_registry.get(&name) {
                    let _ = handle
                        .inbox
                        .send(super::vrf::msg::BgpVrfMsg::VrfGoing { hold });
                }
                // Queue the time-sensitive session close before doing
                // any work proportional to the number of leaked routes.
                self.reconcile_local_imports();
            }
            RibRx::VrfDel { name } => {
                let membership = self.local_rtc_membership();
                self.rib_known_vrfs.remove(&name);
                self.rtc_membership_changed(membership);
                // What the instance held in the VRF goes with it: the
                // routes it exported, its label and the label's
                // decapsulation, its SID, its subscription to the VRF's
                // table. Its sessions were closed at `VrfGoing`. The
                // task that ran in the VRF is torn down as a commit
                // that deletes the instance tears it down, and one
                // that holds nothing is started in its place: the BGP
                // configuration stays, `show bgp vrf` answers, and the
                // neighbors rest until `VrfAdd` starts the instance in
                // the VRF again.
                //
                // The kernel VRF (and its End.DT46 decap) is gone, so
                // any DSD segment route that depended on it is
                // withdrawn as well (`reconcile_mup_segment`, which
                // the replacement of a task ends with).
                if self.vrf_registry.contains_key(&name) {
                    self.replace_vrf_tasks(vec![name.clone()], vec![name]);
                } else {
                    self.reconcile_mup_segment();
                }
            }
            RibRx::VrfRouteTargets {
                name,
                ipv4_import_rts,
                ipv4_export_rts,
                ipv6_import_rts,
                ipv6_export_rts,
                mup_import_rts,
                mup_export_rts,
                evpn_import_rts,
                evpn_export_rts,
            } => {
                // Mutate-in-place if a `VrfAdd` already populated
                // the row; otherwise stage the RT cache so a later
                // `VrfAdd` picks it up (defensive against
                // out-of-order delivery — the replay contract puts
                // VrfAdd first, but the active commit path sends
                // them as separate messages and a slow
                // `tokio::select!` could draw the RT message ahead
                // of the VrfAdd).
                let inter_as_hybrid = self
                    .vrfs
                    .get(&name)
                    .map(|c| c.inter_as_hybrid)
                    .unwrap_or(false);
                let membership = self.local_rtc_membership();
                let entry = self.rib_known_vrfs.entry(name.clone()).or_default();
                let old = entry.clone();
                let export_mup_changed = entry.mup_export_rts != mup_export_rts;
                entry.import_rts_v4 = ipv4_import_rts;
                entry.export_rts_v4 = ipv4_export_rts;
                entry.import_rts_v6 = ipv6_import_rts;
                entry.export_rts_v6 = ipv6_export_rts;
                entry.mup_import_rts = mup_import_rts;
                entry.mup_export_rts = mup_export_rts;
                entry.evpn_import_rts = evpn_import_rts;
                entry.evpn_export_rts = evpn_export_rts;
                entry.inter_as_hybrid = inter_as_hybrid;
                use super::vrf::ImportSource::{Evpn, Vpn};
                use bgp_packet::Afi;
                let new = entry.clone();
                let imports = |afi| {
                    [Vpn, Evpn]
                        .iter()
                        .any(|s| old.import_rts(afi, *s) != new.import_rts(afi, *s))
                };
                let exports = |afi, s| old.export_rts(afi, s) != new.export_rts(afi, s);
                // Close the export / RT-learning race: a per-VRF route can
                // be exported into `v4vpn`/`v6vpn` before this RT policy
                // lands (the export reads `rib_known_vrfs` at emit time),
                // leaving the row with no export RT — unimportable by the
                // remote PE. Re-tag + re-advertise the VRF's originated rows
                // now, per address family.
                if exports(Afi::Ip, Vpn) {
                    self.retag_vrf_exports_v4(&name);
                }
                if exports(Afi::Ip6, Vpn) {
                    self.retag_vrf_exports_v6(&name);
                }
                // The Type-5 routes of the same exports carry RTs too.
                if exports(Afi::Ip, Evpn) || exports(Afi::Ip6, Evpn) {
                    self.reoriginate_vrf_type5(&name);
                }
                // Import RTs are read when a route arrives; a change must
                // also re-run the import over the routes already held
                // (review finding #24).
                if imports(Afi::Ip) {
                    self.reimport_vrf_v4(&name, &old, None);
                }
                if imports(Afi::Ip6) {
                    self.reimport_vrf_v6(&name, &old, None);
                }
                // Our RTC membership is the union of the import RTs.
                self.rtc_membership_changed(membership);
                // Re-stamp the VRF's originated MUP routes with the new
                // export RTs (same race the v4/v6 retag above closes, plus
                // a later `set ... mup route-target export` commit). The
                // DSD/ISD segment is rebuilt by `reconcile_mup_segment`
                // (its skip-check compares the full ecom); the controller's
                // ST1/ST2 routes are re-tagged in place by
                // `retag_mup_st_exports` — without it they keep the RTs
                // present at session-establish time.
                if export_mup_changed {
                    self.reconcile_mup_segment();
                    self.retag_mup_st_exports(&name);
                }
            }
            // Redistribute deliveries from RIB — initial walk
            // (chunks ending in `bulk: Eor`) plus steady-state deltas
            // (single-entry `bulk: More`). Stored in `redist_v{4,6}`
            // keyed by `(rtype, prefix)`; consumed at Loc-RIB
            // injection time in a follow-up.
            // `suppress-fib-pending`: the forwarding plane confirmed (or
            // refused) a prefix we installed. A refusal keeps the prefix
            // suppressed — advertising a route the ASIC rejected is the
            // blackhole this feature exists to prevent — and the sweep's
            // timeout is what stops that being permanent.
            RibRx::RouteOffload { prefix, success } => {
                if self.local_rib.suppress_fib_pending
                    && success
                    && self.local_rib.fib_pending.contains_key(&prefix)
                {
                    // Mark rather than remove: the release re-enters the
                    // advertise path, which consumes `Confirmed`. With a
                    // plain remove the gate would see a fresh prefix and
                    // hold it again — indefinitely.
                    self.local_rib
                        .fib_pending
                        .insert(prefix, super::route::FibPending::Confirmed);
                    self.fib_pending_release(prefix);
                }
            }
            RibRx::RouteAdd { rtype, routes, .. } => {
                self.route_redist_add(rtype, routes);
            }
            RibRx::RouteDel { rtype, routes, .. } => {
                self.route_redist_del(rtype, routes);
            }
            // IS-IS per-algo routes published via RIB. We
            // shadow only the first nexthop per (algo, prefix); a
            // future ECMP-aware resolver can extend this to walk the
            // full set.
            RibRx::FlexAlgoRouteAdd { route } => {
                if let Some(nh) = route.nexthops.into_iter().next() {
                    self.flex_algo_routes
                        .entry(route.algo)
                        .or_default()
                        .insert(route.prefix, nh);
                } else {
                    // Defensive: a FlexAlgoRoute with zero nexthops
                    // is meaningless; treat it as a delete.
                    if let Some(table) = self.flex_algo_routes.get_mut(&route.algo) {
                        table.remove(&route.prefix);
                    }
                }
            }
            RibRx::FlexAlgoRouteDel { algo, prefix } => {
                let became_empty = if let Some(table) = self.flex_algo_routes.get_mut(&algo) {
                    table.remove(&prefix);
                    table.iter().next().is_none()
                } else {
                    false
                };
                if became_empty {
                    self.flex_algo_routes.remove(&algo);
                }
            }
            RibRx::FlexAlgoSrv6RouteAdd { route } => {
                self.flex_algo_srv6_routes
                    .insert(route.algo, route.prefix, route.end_sid);
                // Mirror the updated shadow to per-VRF tasks for L3VPN
                // colour steering.
                self.broadcast_colour_steering();
            }
            RibRx::FlexAlgoSrv6RouteDel { algo, prefix } => {
                self.flex_algo_srv6_routes.remove(algo, prefix);
                self.broadcast_colour_steering();
            }
            RibRx::NexthopUpdate {
                vrf_id,
                nh,
                resolution,
            } => {
                self.nht_handle_update(vrf_id, nh, &resolution);
            }
            // Labels were freed, or a commit or block change made room,
            // after a Binding-SID claim was refused (a configured
            // Adjacency-SID had the label), or a service or transit label
            // found the dynamic range full: claim again, and label what
            // went without.
            RibRx::LocalLabelsFreed => {
                self.local_rib.sr_policy.labels_freed();
                let mut top = self.nht_install_top();
                super::route::sr_policy_sync_reselected(&mut top);
                if self.service_labels.take_starved() {
                    self.service_labels_reconcile();
                }
                if self.shard.labels.take_starved() {
                    self.reconcile_transit_labels(true);
                }
            }
            // A Binding-SID label an IGP's dynamic Adjacency-SID held is
            // the claiming policy's now: install its ILM.
            RibRx::LabelGranted { label } => {
                if let Some(key) = self.local_rib.sr_policy.bsid_granted(label) {
                    let activated = super::route::sr_policy_reconcile_mpls(
                        &self.ctx.rib,
                        &self.nexthop_cache,
                        &mut self.local_rib.sr_policy,
                        key.color,
                        key.endpoint,
                    );
                    if activated {
                        let mut top = self.nht_install_top();
                        super::route::sr_policy_steer_resync(&mut top, key.color);
                    }
                }
            }
            _ => {
                //
            }
        }
    }

    /// Whether at least one configured peer in `family` — VPNv4 or IPv4/6
    /// Labeled-Unicast — is sent routes with the next-hop rewritten to
    /// this router, so our per-prefix local label goes on the wire and we
    /// must hold a swap ILM behind it: the Inter-AS Option B (VPNv4) or
    /// Option C (BGP-LU) transit ASBR. Mirrors the per-peer rules the
    /// advertise paths apply (`vpnv4_service_label`, `route_update_labelv4`
    /// in `route.rs`): eBGP rewrites — VPNv4 unless `next-hop-unchanged`,
    /// LU always — and iBGP only with `next-hop-self`. Evaluated over
    /// *configured* peers rather than established ones so the labels exist
    /// before the first such session comes up (the same eagerness as the
    /// label-block request in `config_afi_safi`).
    ///
    /// A plain route reflector — iBGP clients, next-hop unchanged — is
    /// `false`: it relays every route with the originating router's
    /// next-hop and label, so a label of its own would never reach the
    /// wire and its swap ILM could never match traffic.
    pub(super) fn transit_needed(&self, family: bgp_packet::AfiSafi) -> bool {
        for ident in self.peers.idents() {
            let Some(peer) = self.peers.get_by_idx(ident) else {
                continue;
            };
            if !peer.config.mp.get(&family).copied().unwrap_or(false) {
                continue;
            }
            let ebgp_rewrites = match family.safi {
                bgp_packet::Safi::MplsVpn => {
                    peer.is_ebgp() && !peer.next_hop_unchanged(family.afi, family.safi)
                }
                _ => peer.is_ebgp(),
            };
            if ebgp_rewrites || peer.next_hop_self(family.afi, family.safi) {
                return true;
            }
        }
        false
    }

    /// Re-derive the shard's transit flags (VPNv4, VPNv6, LU v4, LU v6)
    /// from the peer config and, for each family that flipped — or, under `force`
    /// (a retry for rows a full label range left unlabelled), each family
    /// that is a transit — bring
    /// the rows already in its Loc-RIB in step: mint the per-prefix label
    /// and program its swap ILM when transit is needed, release both when
    /// it is not (`transit_table_reconcile`). Rows that changed are then
    /// re-advertised so the label and next-hop on the wire match the LFIB:
    /// a next-hop-self peer is handed our label only once we hold the ILM
    /// for it, and stops being handed it as soon as the ILM goes. VPNv4
    /// re-advertises by soft-out to its peers; VPNv6 and Labeled-Unicast
    /// per changed prefix, since `route_soft_out_peer` walks neither the
    /// VPNv6 nor the LU tables.
    pub(super) fn reconcile_transit_labels(&mut self, force: bool) {
        use bgp_packet::{Afi, AfiSafi, Safi};
        let vpnv4 = AfiSafi::new(Afi::Ip, Safi::MplsVpn);
        let need_vpn = self.transit_needed(vpnv4);
        let need_vpn6 = self.transit_needed(AfiSafi::new(Afi::Ip6, Safi::MplsVpn));
        let need_lu4 = self.transit_needed(AfiSafi::new(Afi::Ip, Safi::MplsLabel));
        let need_lu6 = self.transit_needed(AfiSafi::new(Afi::Ip6, Safi::MplsLabel));
        // A family's walk runs when its flag flipped, or when forced and
        // it is a transit (rows a full label range left unlabelled).
        let arm = |need: bool, flag: &mut bool| {
            let flipped = need != *flag;
            *flag = need;
            flipped || (force && need)
        };
        let run_vpn = arm(need_vpn, &mut self.shard.vpn_v4_transit);
        let run_vpn6 = arm(need_vpn6, &mut self.shard.vpn_v6_transit);
        let run_lu4 = arm(need_lu4, &mut self.shard.lu_v4_transit);
        let run_lu6 = arm(need_lu6, &mut self.shard.lu_v6_transit);

        if run_vpn {
            let rds: Vec<bgp_packet::RouteDistinguisher> =
                self.shard.v4vpn.keys().copied().collect();
            let mut changed = false;
            for rd in rds {
                let Some(table) = self.shard.v4vpn.get_mut(&rd) else {
                    continue;
                };
                let touched = super::route::transit_table_reconcile(
                    need_vpn,
                    table,
                    &mut self.shard.labels,
                    |labels, p| labels.label_vpn_v4(rd, p),
                    |labels, p| labels.free_vpn_v4(rd, p),
                    &self.ctx.rib,
                    &self.nexthop_cache,
                );
                changed |= !touched.is_empty();
            }
            if changed {
                tracing::debug!(
                    transit = need_vpn,
                    "bgp: VPNv4 transit labels reconciled; soft-out to VPNv4 peers"
                );
                let idents: Vec<usize> = self
                    .peers
                    .idents()
                    .into_iter()
                    .filter(|&ident| {
                        self.peers
                            .get_by_idx(ident)
                            .is_some_and(|p| p.config.mp.get(&vpnv4).copied().unwrap_or(false))
                    })
                    .collect();
                for ident in idents {
                    super::peer::apply_soft_out_peer(self, ident);
                }
            }
        }

        if run_vpn6 {
            // Review finding #8: the VPNv6 arm. No VPNv6 soft-out exists, so
            // the rows that changed are re-advertised per prefix, as LU does.
            let rds: Vec<bgp_packet::RouteDistinguisher> =
                self.shard.v6vpn.keys().copied().collect();
            for rd in rds {
                let Some(table) = self.shard.v6vpn.get_mut(&rd) else {
                    continue;
                };
                let changed = super::route::transit_table_reconcile(
                    need_vpn6,
                    table,
                    &mut self.shard.labels,
                    |labels, p| labels.label_vpn_v6(rd, p),
                    |labels, p| labels.free_vpn_v6(rd, p),
                    &self.ctx.rib,
                    &self.nexthop_cache,
                );
                if !changed.is_empty() {
                    tracing::debug!(
                        transit = need_vpn6,
                        %rd,
                        prefixes = changed.len(),
                        "bgp: VPNv6 transit labels reconciled; re-advertising"
                    );
                }
                for prefix in changed {
                    let selected: Vec<super::route::BgpRib> = self
                        .shard
                        .v6vpn
                        .get(&rd)
                        .and_then(|t| t.1.get(&prefix))
                        .cloned()
                        .into_iter()
                        .collect();
                    let (mut top, peers) = super::peer::advertise_top(self);
                    super::route::route_advertise_to_peers_vpnv6(
                        rd, prefix, &selected, &mut top, peers,
                    );
                    // The plain fan-out visits plain members only; AddPath
                    // members hold every candidate under its path-id, so
                    // refresh each of them too — otherwise they keep
                    // advertisements carrying labels this reconcile just
                    // freed (review follow-up on #8).
                    let cands: Vec<super::route::BgpRib> = self
                        .shard
                        .v6vpn
                        .get(&rd)
                        .and_then(|t| t.0.get(&prefix))
                        .cloned()
                        .unwrap_or_default();
                    for cand in &cands {
                        let (mut top, peers) = super::peer::advertise_top(self);
                        super::route::route_advertise_to_peers_vpnv6_addpath(
                            rd, prefix, cand, &mut top, peers,
                        );
                    }
                }
            }
        }

        if run_lu4 {
            let changed = super::route::transit_table_reconcile(
                need_lu4,
                &mut self.shard.v4lu,
                &mut self.shard.labels,
                |labels, p| labels.label_lu_v4(p),
                |labels, p| labels.free_lu_v4(p),
                &self.ctx.rib,
                &self.nexthop_cache,
            );
            if !changed.is_empty() {
                tracing::debug!(
                    transit = need_lu4,
                    prefixes = changed.len(),
                    "bgp: IPv4 Labeled-Unicast transit labels reconciled; re-advertising"
                );
            }
            for prefix in changed {
                let selected: Vec<super::route::BgpRib> = self
                    .shard
                    .v4lu
                    .1
                    .get(&prefix)
                    .cloned()
                    .into_iter()
                    .collect();
                let (mut top, peers) = super::peer::advertise_top(self);
                super::route::route_advertise_to_peers_labelv4(prefix, &selected, &mut top, peers);
            }
        }

        if run_lu6 {
            let changed = super::route::transit_table_reconcile(
                need_lu6,
                &mut self.shard.v6lu,
                &mut self.shard.labels,
                |labels, p| labels.label_lu_v6(p),
                |labels, p| labels.free_lu_v6(p),
                &self.ctx.rib,
                &self.nexthop_cache,
            );
            if !changed.is_empty() {
                tracing::debug!(
                    transit = need_lu6,
                    prefixes = changed.len(),
                    "bgp: IPv6 Labeled-Unicast transit labels reconciled; re-advertising"
                );
            }
            for prefix in changed {
                let selected: Vec<super::route::BgpRib> = self
                    .shard
                    .v6lu
                    .1
                    .get(&prefix)
                    .cloned()
                    .into_iter()
                    .collect();
                let (mut top, peers) = super::peer::advertise_top(self);
                super::route::route_advertise_to_peers_labelv6(prefix, &selected, &mut top, peers);
            }
        }
    }

    /// Room returned after a service label could not be had, the dynamic
    /// range full: give what went without its label. A VRF that spawned
    /// with label 0 gets one and respawns, so it stamps exports and
    /// installs its decap ILM (not the instance without its VRF, which
    /// has no label by rule: `Self::vrf_there`); EVIs, Ethernet Segments
    /// and VPWS services reconcile theirs. What still finds no label
    /// waits for the next room.
    pub(super) fn service_labels_reconcile(&mut self) {
        let unlabelled: Vec<String> = self
            .vrf_registry
            .iter()
            .filter(|(_, h)| h.label == 0)
            .map(|(name, _)| name.clone())
            .collect();
        for name in unlabelled {
            self.relabel_vrf(&name);
        }
        // EVPN-over-MPLS instances draw from the same chunks, and an EVI
        // configured while the range was full is sitting label-less too.
        self.evi_reconcile();
        // ... as do the Ethernet Segments' ESI labels (RFC 7432 §8.3), and
        // the E-Tree leaf label (RFC 8317 §4.2.1).
        self.es_label_reconcile();
        self.etree_label_reconcile();
        // So do VPWS E-Lines: a service configured meanwhile originated
        // its Type-1 with label 0, which no remote binds.
        self.vpws_label_drain();
    }

    /// Label upkeep after each event. A transit label freed while another
    /// went without, the range full, labels the rows that went without
    /// now: the RIB sends no word, the chunk staying held. Then drained
    /// chunks go back (`release_drained_label_chunks`). Both follow the
    /// event's ILM messages on the RIB client channel, so a freed label's
    /// `IlmDel` precedes its reuse, and reuse comes first, before a chunk
    /// it would have kept could go back.
    ///
    /// The service labels follow the same rule, on their own channel: a
    /// service label freed while one went without labels that object now,
    /// and drained service chunks go back on `rib_subscriber`, the
    /// channel their ILMs (VRF and EVI decap) travel.
    pub(super) fn label_chunk_upkeep(&mut self) {
        if self.service_labels.take_room() {
            self.service_labels_reconcile();
        }
        if self.shard.labels.take_room() {
            self.reconcile_transit_labels(true);
        }
        self.release_drained_label_chunks();
    }

    /// Return the shard's drained label chunks — every label in them freed
    /// — to the RIB. Sent on the RIB client channel, the one the ILM
    /// deletions for their labels went out on, so the RIB frees a chunk
    /// only behind them: a chunk handed to another holder never meets a
    /// stale swap ILM of ours.
    fn release_drained_label_chunks(&mut self) {
        for block in self.service_labels.take_drained() {
            let size = block.end - block.start;
            bgp_label_trace!(
                self.tracing,
                start = block.start,
                size,
                "bgp: service label chunk returned"
            );
            self.rib_subscriber
                .send_label_block_release("bgp", block.start, size);
        }
        for block in self.shard.labels.take_drained() {
            let size = block.end - block.start;
            bgp_label_trace!(
                self.tracing,
                start = block.start,
                size,
                "bgp: label chunk returned"
            );
            let _ = self.ctx.rib.send(crate::rib::Message::LabelBlockRelease {
                proto: "bgp".to_string(),
                start: block.start,
                size,
            });
        }
    }

    /// Bring every configured EVPN Instance's MPLS service label and decap
    /// ILM in line with the current encapsulation.
    ///
    /// Under `encapsulation mpls` each EVI takes one label from the same
    /// dynamic block the per-VRF labels come from — labels are unique in one
    /// platform label space, so a second allocator would buy nothing — and
    /// installs a [`IlmType::DecapBd`] ILM at it, so a remote PE's frame with
    /// that label pops into the EVI's bridge domain. Under any other
    /// encapsulation the labels are handed back: an EVI's routes carry a VNI
    /// or an SRv6 SID instead, and a stale ILM would decap traffic the label
    /// no longer belongs to.
    ///
    /// Idempotent, so it can be called from the config handlers, from a
    /// label-block grant, and from an encapsulation change alike.
    pub(super) fn evi_reconcile(&mut self) {
        let want_labels = self.evpn_encap.is_mpls();
        let evis: Vec<u32> = self.evpn_evis.keys().copied().collect();
        let mut freed = Vec::new();
        let mut changed = false;
        for evi in evis {
            let current = self.evpn_evis.get(&evi).and_then(|e| e.label);
            match (want_labels, current) {
                (true, None) => {
                    let Some(label) = self.service_labels.alloc() else {
                        // The range is full: `service_labels_reconcile`
                        // calls us back once room returns.
                        continue;
                    };
                    if let Some(cfg) = self.evpn_evis.get_mut(&evi) {
                        cfg.label = Some(label);
                    }
                    self.evi_ilm_install(evi, label);
                    changed = true;
                }
                (false, Some(label)) => {
                    if let Some(cfg) = self.evpn_evis.get_mut(&evi) {
                        cfg.label = None;
                    }
                    self.evi_ilm_uninstall(evi, label);
                    freed.push(label);
                    changed = true;
                }
                _ => {}
            }
        }
        self.free_service_labels(freed);
        // A label that just appeared (or went away) changes what every L2
        // route for that EVI puts on the wire, so re-originate. Routes
        // originated while the range was full carry label 0; this is what
        // replaces them.
        if changed {
            self.evpn_reoriginate_l2();
        }
    }

    /// Re-originate every locally-originated EVPN L2 route (the per-EVI A-Ds,
    /// Type-2 from the local FDB, Type-3 per service) so they pick up the
    /// current encapsulation and its service identifier. While
    /// `advertise-all-vni` is off there are only per-EVI A-Ds to refresh.
    pub(super) fn evpn_reoriginate_l2(&mut self) {
        self.evpn_reoriginate_ad_evi_all();
        if !self.advertise_all_vni {
            return;
        }
        let entries: Vec<FdbEntry> = self.local_fdb.values().cloned().collect();
        for entry in entries {
            self.evpn_originate_macip(&entry);
        }
        super::config::reoriginate_all_imet(self);
    }

    /// Bring every configured Ethernet Segment's ESI label (RFC 7432 §8.3)
    /// in line with the encapsulation: under `encapsulation mpls` each
    /// segment with an ESI draws one from the service labels — advertised in
    /// its per-ES A-D's ESI Label EC, teed to cradle for decap — and hands
    /// it back under any other encapsulation (VXLAN and SRv6 identify the
    /// ingress PE by the outer source instead). Idempotent; a segment
    /// whose label appears or goes re-originates its ES routes and re-syncs
    /// the tee. Called from the ESI/encapsulation config handlers and when
    /// room returns.
    pub(super) fn es_label_reconcile(&mut self) {
        let want = self.evpn_encap.is_mpls();
        let names: Vec<String> = self.ethernet_segments.keys().cloned().collect();
        let mut freed = Vec::new();
        let mut changed = Vec::new();
        for name in names {
            let Some(es) = self.ethernet_segments.get(&name) else {
                continue;
            };
            match (want && es.esi.is_some(), es.esi_label) {
                (true, None) => {
                    let Some(label) = self.service_labels.alloc() else {
                        continue;
                    };
                    if let Some(es) = self.ethernet_segments.get_mut(&name) {
                        es.esi_label = Some(label);
                    }
                    changed.push(name);
                }
                (false, Some(label)) => {
                    if let Some(es) = self.ethernet_segments.get_mut(&name) {
                        es.esi_label = None;
                    }
                    freed.push(label);
                    changed.push(name);
                }
                _ => {}
            }
        }
        self.free_service_labels(freed);
        if changed.is_empty() {
            return;
        }
        // The ESI Label EC on the per-ES A-D changed for these segments:
        // re-originate (the startup hold, if running, keeps gating inside),
        // and re-tee the label and the peers' ESI-label slots.
        let vtep = self.evpn_local_source();
        for name in changed {
            let Some(es) = self.ethernet_segments.get(&name) else {
                continue;
            };
            let Some(esi) = es.esi else {
                continue;
            };
            let single_active = es.redundancy_mode.single_active();
            self.evpn_originate_es_routes(esi, vtep, single_active);
        }
        self.evpn_es_df_sync();
    }

    /// EVPN E-Tree over MPLS (RFC 8317 §4.2.1): this PE's leaf label. One
    /// label per PE, drawn from the service labels while the encapsulation
    /// is MPLS and an EVI has a leaf AC, and handed back otherwise. Like the
    /// ESI label it installs no ILM: cradle resolves it in its own map.
    /// Then the label's tee, the leaf-label route and the leaf slots follow
    /// it, and so does the VXLAN side (the IMET colour and the leaf-only
    /// remotes), which reads the same inputs. Idempotent; called wherever
    /// those inputs change, and when room returns to the service labels.
    pub(super) fn etree_label_reconcile(&mut self) {
        let want = self.evpn_encap.is_mpls() && !self.etree_leaf_evis().is_empty();
        match (want, self.etree_leaf_label) {
            (true, None) => {
                if let Some(label) = self.service_labels.alloc() {
                    tracing::info!(
                        proto = "bgp",
                        category = "evpn",
                        label,
                        "E-Tree leaf label allocated"
                    );
                    self.etree_leaf_label = Some(label);
                }
            }
            (false, Some(label)) => {
                tracing::info!(
                    proto = "bgp",
                    category = "evpn",
                    label,
                    "E-Tree leaf label released"
                );
                self.etree_leaf_label = None;
                self.free_service_labels(vec![label]);
            }
            _ => {}
        }
        // A fresh tee holds no label, so "none" goes out only to clear one
        // that was sent.
        let label = self.etree_leaf_label.unwrap_or(0);
        let stale = match self.etree_leaf_label_teed {
            None => label != 0,
            Some(teed) => teed != label,
        };
        if stale {
            let _ = self
                .ctx
                .rib
                .send(crate::rib::Message::EtreeLeafLabel { label });
        }
        self.etree_leaf_label_teed = Some(label);
        // Over SRv6 the mark is the leaf argument (plan §8.6, D6): one
        // constant per PE, so nothing is drawn; it is teed for decap and
        // gives the leaf EVIs' End.DT2M an argument.
        self.etree_leaf_arg = (self.evpn_encap.is_srv6()
            && !self.etree_leaf_evis().is_empty()
            && self.etree_arg_structure().is_some())
        .then_some(super::route::ETREE_LEAF_ARG);
        let arg = self.etree_leaf_arg.unwrap_or(0);
        let stale = match self.etree_leaf_arg_teed {
            None => arg != 0,
            Some(teed) => teed != arg,
        };
        if stale {
            let _ = self.ctx.rib.send(crate::rib::Message::EtreeLeafArg { arg });
        }
        self.etree_leaf_arg_teed = Some(arg);
        self.etree_dt2m_arg_reconcile();
        self.evpn_originate_etree_leaf_ad();
        self.evpn_etree_slots_sync();
        self.evpn_etree_srv6_slots_sync();
        self.etree_imet_reconcile();
        self.evpn_etree_remotes_sync();
    }

    /// Hand back the ESI label of segment `name` (about to be deleted, or
    /// losing its ESI). No re-origination: the caller withdraws the routes.
    pub(super) fn es_label_release(&mut self, name: &str) {
        if let Some(label) = self
            .ethernet_segments
            .get_mut(name)
            .and_then(|es| es.esi_label.take())
        {
            self.free_service_labels(vec![label]);
        }
    }

    /// The EVIs access port `ifindex` attaches to: what the RIB derived from
    /// the bridge's VXLAN member (`RibRx::L2PortEvis`), plus every EVI whose
    /// configured bridge (`evi <id> bridge <name>`) is the port's master —
    /// the MPLS shape, where the bridge has no VXLAN device and the RIB
    /// alone cannot tell.
    /// The ifindex of the link named `name` while a link of that name
    /// exists. `link_index_by_name` keeps a deleted or renamed link's
    /// entry (the interface-neighbor teardown looks it up after the link is
    /// gone); `link_name_by_index` follows `LinkDel` and renames.
    pub fn live_link_index(&self, name: &str) -> Option<u32> {
        let ifindex = *self.link_index_by_name.get(name)?;
        (self.link_name_by_index.get(&ifindex).map(String::as_str) == Some(name)).then_some(ifindex)
    }

    pub fn port_evis(&self, ifindex: u32) -> std::collections::BTreeSet<u32> {
        let mut out = self.l2_port_evis.get(&ifindex).cloned().unwrap_or_default();
        // A bridge that joins a VRF (IRB) is gone from the links BGP is told
        // of, but its ports still name it as their master: go by its last
        // name, if BGP knew it before.
        let name_of = |master| {
            let name = self.link_name_by_index.get(master);
            name.or_else(|| self.bridge_last_name.get(master))
        };
        if let Some(bridge) = self.link_master.get(&ifindex).and_then(name_of) {
            out.extend(
                self.evpn_evis
                    .iter()
                    .filter(|(_, cfg)| cfg.bridge.as_ref() == Some(bridge))
                    .map(|(evi, _)| *evi),
            );
        }
        out
    }

    /// The ESI label this PE advertises for `esi` (RFC 7432 §8.3): its
    /// segment's label under MPLS, else 0 (VXLAN / SRv6 local bias).
    pub(super) fn es_esi_label(&self, esi: &[u8; 10]) -> u32 {
        self.ethernet_segments
            .values()
            .find(|es| es.esi == Some(*esi))
            .and_then(|es| es.esi_label)
            .unwrap_or(0)
    }

    /// Allocate (or return the memoized) MPLS service label for VPWS
    /// service `name` — advertised in the Type-1's label field under
    /// `encapsulation mpls`, drawn from the service labels like VRF and
    /// EVI labels. `None` with the dynamic range full:
    /// `service_labels_reconcile` reconciles the service once room
    /// returns.
    pub(super) fn alloc_vpws_label(&mut self, name: &str) -> Option<u32> {
        if let Some(label) = self
            .local_rib
            .evpn_vpws
            .services
            .get(name)
            .and_then(|s| s.local_label)
        {
            return Some(label);
        }
        let label = self.service_labels.alloc()?;
        if let Some(svc) = self.local_rib.evpn_vpws.services.get_mut(name) {
            svc.local_label = Some(label);
        }
        Some(label)
    }

    /// Release VPWS service `name`'s MPLS service label.
    pub(super) fn free_vpws_label(&mut self, name: &str) {
        if let Some(label) = self
            .local_rib
            .evpn_vpws
            .services
            .get_mut(name)
            .and_then(|s| s.local_label.take())
        {
            self.free_service_labels(vec![label]);
        }
    }

    /// Reconcile every VPWS service still label-less under `encapsulation
    /// mpls` — `service_labels_reconcile`'s VPWS half.
    fn vpws_label_drain(&mut self) {
        if !self.evpn_encap.is_mpls() {
            return;
        }
        let parked: Vec<String> = self
            .local_rib
            .evpn_vpws
            .services
            .iter()
            .filter(|(_, s)| s.local_label.is_none())
            .map(|(n, _)| n.clone())
            .collect();
        for name in parked {
            self.vpws_reconcile(&name);
        }
    }

    /// Drop one EVI's label and decap ILM — the config handler's delete path.
    pub(super) fn evi_release(&mut self, evi: u32, label: Option<u32>) {
        let Some(label) = label else {
            return;
        };
        self.evi_ilm_uninstall(evi, label);
        self.free_service_labels(vec![label]);
    }

    /// Give back service labels (VRF, EVI, ESI, VPWS). A chunk they drain
    /// goes back to the RIB at the event's label upkeep, behind the ILM
    /// deletions sent for them; label 0 (none) is ignored.
    fn free_service_labels(&mut self, labels: Vec<u32>) {
        for label in labels {
            self.service_labels.free(label);
        }
    }

    /// Install the EVI's bridge-decap ILM. Cradle-only by construction — the
    /// RIB's FIB handle skips netlink for `DecapBd`, since Linux has no
    /// action that pops a label into a bridge.
    fn evi_ilm_install(&self, evi: u32, label: u32) {
        let entry = crate::rib::inst::IlmEntry {
            ilm_type: crate::rib::inst::IlmType::DecapBd { bd: evi },
            nexthop: crate::rib::Nexthop::default(),
            ..crate::rib::inst::IlmEntry::new(crate::rib::RibType::Bgp)
        };
        self.rib_subscriber.send_ilm_add(label, entry);
    }

    fn evi_ilm_uninstall(&self, evi: u32, label: u32) {
        let entry = crate::rib::inst::IlmEntry {
            ilm_type: crate::rib::inst::IlmType::DecapBd { bd: evi },
            nexthop: crate::rib::Nexthop::default(),
            ..crate::rib::inst::IlmEntry::new(crate::rib::RibType::Bgp)
        };
        self.rib_subscriber.send_ilm_del(label, entry);
    }

    /// The kernel VRF `name`, if it is there for a BGP instance to run
    /// in: the RIB has announced it (`RibRx::VrfAdd`) and not its
    /// deletion (`RibRx::VrfGoing`).
    ///
    /// An instance without its VRF runs no session and holds nothing:
    /// no label, no SID, no route exported. Its task is started without
    /// them, and what it exports is not taken
    /// (`process_vrf_global_msg`).
    pub(super) fn vrf_there(&self, name: &str) -> Option<RibKnownVrf> {
        self.rib_known_vrfs
            .get(name)
            .filter(|known| !known.going)
            .cloned()
    }

    /// Start the task of VRF `name`, with what every VRF's task is
    /// given of this instance. A VRF's task is started in four places —
    /// at a commit, and again for its kernel device, its label or its
    /// SID — and they differ in `label`, `kernel` and `srv6` alone.
    ///
    /// `kernel` is the VRF's kernel device, where there is one. A task
    /// started without it is at rest: an instance without its VRF runs
    /// no session ([`super::vrf::BgpVrf::no_vrf`]). A VRF whose
    /// deletion is announced counts as gone here. The task that ran in
    /// it has closed its sessions, and one started now would be bound
    /// to a device on its way out.
    pub(super) fn spawn_vrf_task(
        &self,
        name: &str,
        cfg: &super::vrf_config::BgpVrfConfig,
        label: u32,
        kernel: Option<RibKnownVrf>,
        srv6: Option<super::vrf::Srv6VrfSid>,
    ) -> super::vrf::BgpVrfHandle {
        let kernel = kernel.filter(|known| !known.going);
        let handle = super::vrf::spawn_bgp_vrf(
            name.to_string(),
            cfg,
            &self.neighbor_groups,
            self.router_id,
            self.asn,
            label,
            kernel,
            &self.rib_subscriber,
            srv6,
            self.tracing.clone(),
            self.vrf_global_tx.clone(),
            self.policy_tx.clone(),
            self.bfd_client_tx.clone(),
            self.rpki_handle.clone(),
        );
        // BMP: the targets the VRF reports to, before the task runs its
        // first event. A target of the commit that started the task is
        // not running yet, and follows at the end of that commit
        // (`apply_bmp_commit_diff`).
        self.bmp_tell_vrf(&handle, cfg);
        self.snmp.on_spawn(&handle, name);
        handle
    }

    /// BMP: the targets VRF `cfg` reports to, of those that run, each as
    /// a task of the VRF would follow it.
    fn bmp_vrf_seeds(&self, cfg: &super::vrf_config::BgpVrfConfig) -> Vec<super::bmp::TargetSeed> {
        cfg.bmp_targets
            .iter()
            .filter_map(|name| Some(self.bmp.targets.get(name)?.seed(name)))
            .collect()
    }

    /// BMP: tell the task behind `handle` the targets its VRF reports
    /// to, as they are now. A task that can report to none
    /// (`BgpVrfHandle::bmp_scope`) is told nothing.
    fn bmp_tell_vrf(
        &self,
        handle: &super::vrf::BgpVrfHandle,
        cfg: &super::vrf_config::BgpVrfConfig,
    ) {
        if handle.bmp_scope.is_none() {
            return;
        }
        let seeds = self.bmp_vrf_seeds(cfg);
        let _ = handle.inbox.send(super::vrf::msg::BgpVrfMsg::Bmp(
            super::bmp::BmpVrfMsg::Targets(seeds),
        ));
    }

    /// BMP: tell every VRF's task the targets it reports to. Run at the
    /// end of a commit that changed the targets, or what a VRF reports
    /// to.
    pub(crate) fn bmp_tell_vrfs(&self) {
        for (name, handle) in &self.vrf_registry {
            if let Some(cfg) = self.vrfs.get(name) {
                self.bmp_tell_vrf(handle, cfg);
            }
        }
    }

    /// BMP: pass what a target's task said on to the VRFs that report
    /// to the target: a session that opened or closed, and a round of
    /// Statistics Reports that is due, of which each VRF makes the part
    /// about its own neighbors.
    fn bmp_relay(&self, notice: &super::bmp::BmpNotice) {
        use super::bmp::BmpNotice;
        let (BmpNotice::Up { target, .. }
        | BmpNotice::Down { target, .. }
        | BmpNotice::StatsDue { target, .. }) = notice;
        for (name, handle) in &self.vrf_registry {
            let reports = self
                .vrfs
                .get(name)
                .is_some_and(|cfg| cfg.bmp_targets.contains(target));
            if reports && handle.bmp_scope.is_some() {
                let _ = handle.inbox.send(super::vrf::msg::BgpVrfMsg::Bmp(
                    super::bmp::BmpVrfMsg::Notice(notice.clone()),
                ));
            }
        }
    }

    /// A per-VRF label from the service labels, or 0 with the dynamic
    /// range full: the VRF spawns label-less and
    /// `service_labels_reconcile` relabels it once room returns.
    fn alloc_vrf_label(&mut self) -> u32 {
        self.service_labels.alloc().unwrap_or(0)
    }

    /// Respawn `name`'s per-VRF task with a freshly-allocated label.
    /// Used to fix up a VRF that spawned with label 0 (the dynamic range
    /// was full). Mirrors [`Self::maybe_respawn_vrf_with_kernel_ctx`]
    /// but swaps the label rather than the `ProtoContext`.
    fn relabel_vrf(&mut self, name: &str) {
        let Some(cfg) = self.vrfs.get(name).cloned() else {
            return;
        };
        // An instance without its VRF is label-less by rule.
        let kernel = self.vrf_there(name);
        if kernel.is_none() {
            return;
        }
        let Some(label) = self.service_labels.alloc() else {
            return;
        };
        let preserved_sid = if let Some(handle) = self.vrf_registry.remove(name) {
            super::vrf::despawn_bgp_vrf(name, &handle, &self.rib_subscriber, &self.policy_tx);
            self.unregister_vrf_show(name);
            self.peer_index.retain(|_, owner| owner != name);
            handle.srv6_sid
        } else {
            None
        };
        // A relabel swaps only the MPLS label; the End.DT46 SID (for an
        // srv6-mode VRF) is preserved and re-installed unchanged.
        let srv6 = self.preserved_srv6(&cfg, preserved_sid);
        let new_handle = self.spawn_vrf_task(name, &cfg, label, kernel, srv6);
        self.seed_mup_segment_catalog(&new_handle);
        self.register_vrf_show(name, &new_handle);
        self.vrf_registry.insert(name.to_string(), new_handle);
        self.reconcile_local_imports();
        self.reimport_vrf(name);
        bgp_label_trace!(self.tracing, vrf = %name, label, "bgp: assigned dynamic label to VRF");
    }

    /// Apply a NHT resolution change: refresh the cached resolution
    /// (reachability + resolved transport) and re-evaluate every
    /// dependent prefix. `vrf_id` is the table the registration named
    /// (0 = global — every dep type except the MUP ST1 endpoint).
    fn nht_handle_update(
        &mut self,
        vrf_id: u32,
        nh: std::net::IpAddr,
        resolution: &crate::rib::nht::NexthopResolution,
    ) {
        use super::nht::CacheChange;
        match self.nexthop_cache.update(vrf_id, nh, resolution) {
            CacheChange::Unchanged => {}
            // Gate flipped, or the IGP cost moved → full re-eval:
            // best-path, advertise, install.
            CacheChange::Selection(deps) => self.nht_reeval_deps(vrf_id, nh, deps),
            // PE still reachable but its transport rerouted → only the
            // fully-resolved VPN FIB entry is stale; re-install it
            // without re-advertising (best-path is unchanged).
            CacheChange::Transport(deps) => {
                for dep in deps {
                    self.nht_reinstall_transport(vrf_id, nh, dep);
                }
            }
            // Still reachable at the same cost, but the covering route
            // moved and flipped the gate of the prefixes in `moved`:
            // re-evaluate only those. The other deps see at most a
            // transport change.
            CacheChange::Gate { moved, rest } => {
                self.nht_reeval_deps(vrf_id, nh, moved);
                for dep in rest {
                    self.nht_reinstall_transport(vrf_id, nh, dep);
                }
            }
        }
    }

    /// Re-evaluate the routes that went into the Loc-RIB pending on a
    /// next hop the cache had resolved already (the next hop an inbound
    /// policy set; [`NexthopCache::track_restated`]), and those that waited
    /// long enough after they kept losing their next hop, with its state:
    /// no RIB answer is coming for them. Runs after every event.
    ///
    /// [`NexthopCache::track_restated`]: super::nht::NexthopCache::track_restated
    pub(super) fn nht_restated_drain(&mut self) {
        for (nh, deps) in self.nexthop_cache.take_restated() {
            self.nht_reeval_deps(0, nh, deps);
        }
    }

    /// Re-install the dataplane for a dep after its next-hop's
    /// transport rerouted (reachability unchanged). VPN deps
    /// re-dispatch the per-VRF import with the freshly-resolved
    /// transport, so each importing VRF re-programs its
    /// `{transport,service}`-labelled FIB entry. Unicast deps re-run
    /// the FIB install: an entry whose next-hop resolution carries
    /// SRv6 segments embeds them (inherited encapsulation), so it must
    /// be re-programmed — a plain entry (bare BGP next-hop, RIB
    /// re-resolves recursively) makes the re-install an idempotent
    /// re-send. No re-advertise anywhere here: best-path is unchanged.
    fn nht_reinstall_transport(
        &mut self,
        vrf_id: u32,
        nh: std::net::IpAddr,
        dep: super::nht::NhtDep,
    ) {
        use super::nht::NhtDep;
        // Unicast arms first — they need a `BgpTop` carrying the NHT
        // cache.
        match dep {
            NhtDep::V4(p) | NhtDep::TableMap(ipnet::IpNet::V4(p)) => {
                let selected = self.shard.v4.select_best_path(p);
                let mut top = self.nht_install_top();
                super::route::fib_install_v4(&mut top, p, &selected);
                return;
            }
            NhtDep::V6(p) | NhtDep::TableMap(ipnet::IpNet::V6(p)) => {
                let selected = self.shard.v6.select_best_path(p);
                let mut top = self.nht_install_top();
                super::route::fib_install_v6(&mut top, p, &selected);
                return;
            }
            _ => {}
        }
        match dep {
            NhtDep::V4vpn(rd, p) => {
                let selected = self.shard.select_best_path_vpn(&rd, p);
                if super::vrf::vpn_import_uses(selected.first(), nh) {
                    self.vrfs_follow_v4(rd, p, &selected, &[], None);
                }
                // Inter-AS Option B transit: re-program the swap ILM for our
                // advertised local label toward the rerouted transport, or
                // tear it down when no winner is left.
                let labels = &mut self.shard.labels;
                super::route::reconcile_vpn_swap_ilm(
                    &self.ctx.rib,
                    Some(&self.nexthop_cache),
                    self.shard.v4vpn.get(&rd),
                    p,
                    || labels.free_vpn_v4(rd, p),
                );
            }
            NhtDep::V6vpn(rd, p) => {
                let selected = self.shard.select_best_path_vpn_v6(&rd, p);
                if super::vrf::vpn_import_uses(selected.first(), nh) {
                    self.vrfs_follow_v6(rd, p, &selected, &[], None);
                }
                // Inter-AS Option B transit (VPNv6, review finding #8): the
                // VPNv4 arm's swap-ILM re-program / tear-down.
                let labels = &mut self.shard.labels;
                super::route::reconcile_vpn_swap_ilm(
                    &self.ctx.rib,
                    Some(&self.nexthop_cache),
                    self.shard.v6vpn.get(&rd),
                    p,
                    || labels.free_vpn_v6(rd, p),
                );
            }
            NhtDep::Evpn(rd, prefix) => {
                // EVPN Type-5: the underlay of the imported IP prefix
                // rerouted. Imported as a VPNv4/v6 route is.
                let selected = self.local_rib.select_best_path_evpn(&rd, &prefix);
                if super::vrf::vpn_import_uses(selected.first(), nh) {
                    self.vrfs_follow_type5(rd, &prefix, &selected);
                }
            }
            // Labeled-Unicast: the next-hop's transport rerouted but it's
            // still reachable; re-install the FIB label-push entry with
            // the fresh transport. No re-advertise (best-path unchanged).
            NhtDep::V4lu(p) => {
                let selected = self.shard.select_best_path_v4lu(p);
                super::route::fib_install_labelv4(
                    &self.ctx.rib,
                    Some(&self.nexthop_cache),
                    p,
                    &selected,
                );
            }
            NhtDep::V6lu(p) => {
                let selected = self.shard.select_best_path_v6lu(p);
                super::route::fib_install_labelv6(
                    &self.ctx.rib,
                    Some(&self.nexthop_cache),
                    p,
                    &selected,
                );
            }
            // SR Policy: the endpoint's transport rerouted; re-install
            // the Binding-SID ILM toward the fresh next-hop.
            NhtDep::SrPolicy { color, endpoint } => {
                let activated = super::route::sr_policy_reconcile_mpls(
                    &self.ctx.rib,
                    &self.nexthop_cache,
                    &mut self.local_rib.sr_policy,
                    color,
                    endpoint,
                );
                // BSID activation edge: re-install colour-matched service
                // routes so they steer onto the now-installed BSID.
                if activated {
                    let mut top = self.nht_install_top();
                    super::route::sr_policy_steer_resync(&mut top, color);
                }
            }
            // MUP: a received segment route (DSD/ISD) next-hop rerouted →
            // re-dispatch it to importing VRFs with the fresh transport so
            // each dependent encap (ST2→DSD / ST1→ISD) re-installs toward the
            // new egress.
            NhtDep::Mup(rd, prefix) => {
                self.mup_redispatch_segment(vrf_id, nh, rd, prefix, true);
            }
            // MUP: a received/originated ST1's GTP endpoint (gNB) rerouted →
            // re-dispatch the ST1 with the fresh endpoint transport so the
            // `dataplane gtp` downlink encap re-installs toward the new egress.
            NhtDep::MupEndpoint(rd, prefix) => {
                self.mup_redispatch_endpoint(vrf_id, nh, rd, prefix, true);
            }
            // Handled by the early match above.
            NhtDep::V4(_) | NhtDep::V6(_) | NhtDep::TableMap(_) => {}
        }
    }

    /// Build the `BgpTop` for a transport-only unicast re-install: the
    /// same shape `nht_reeval_dep` uses, carrying the NHT cache so
    /// `fib_install_v4/v6` can re-derive inherited SRv6 transport. A
    /// method (whole-`self` borrow) is fine here — the re-install path
    /// touches nothing else on `self` while the top is alive.
    fn nht_install_top(&mut self) -> super::peer::BgpTop<'_> {
        super::peer::BgpTop {
            router_id: &self.router_id,
            srv6_ipv6_export: self.srv6_ipv6_export.as_ref(),
            local_rib: &mut self.local_rib,
            shard: &mut self.shard,
            tx: &self.tx,
            rib_client: &self.ctx.rib,
            attr_store: &mut self.attr_store,
            update_groups: &mut self.update_groups,
            interface_addrs: &self.interface_addrs,
            color_policy: Some(&self.color_policy),
            flex_algo_routes: Some(&self.flex_algo_routes),
            flex_algo_srv6_routes: Some(&self.flex_algo_srv6_routes),
            vrf_export: None,
            vrf_import: None,
            nexthop_cache: Some(&mut self.nexthop_cache),
            vrf_transport_v4: None,
            vrf_transport_v6: None,
            as_sets_withdraw: self.as_sets_withdraw,
        }
    }

    /// Re-dispatch a received MUP segment route (DSD or ISD) to importing
    /// VRFs with its current underlay transport (empty when `reachable` is
    /// false), so each dependent encap (ST2→DSD / ST1→ISD) re-installs or is
    /// withdrawn. The register-then-gate first resolution and every later
    /// reroute both land here. Standalone (`&mut self`, no live `BgpTop`), so
    /// it is safe to call from `nht_reinstall_transport`; the reachability
    /// path (`nht_reeval_dep`) inlines the same logic because a `BgpTop`
    /// already borrows `local_rib` there.
    fn mup_redispatch_segment(
        &mut self,
        vrf_id: u32,
        nh: std::net::IpAddr,
        rd: bgp_packet::RouteDistinguisher,
        prefix: bgp_packet::MupPrefix,
        reachable: bool,
    ) {
        let selected = self.local_rib.select_best_path_mup(&rd, &prefix);
        // `nh` can be the next hop of a path that is not the best any more.
        let Some(winner) = selected
            .first()
            .filter(|path| super::nht::nht_target(&path.attr) == Some(nh))
        else {
            return;
        };
        let transport = if reachable {
            self.nexthop_cache.transport_for(vrf_id, nh).to_vec()
        } else {
            Vec::new()
        };
        let dispatcher = super::vrf::VrfImportDispatcher {
            rib_known_vrfs: &self.rib_known_vrfs,
            vrf_registry: &self.vrf_registry,
        };
        super::vrf::dispatch_mup(
            &dispatcher,
            rd,
            &prefix,
            Some(winner),
            None,
            &transport,
            &[],
        );
    }

    /// Re-dispatch an ST1 route to importing VRFs with its GTP endpoint's
    /// current v4 underlay transport (empty when `reachable` is false), so the
    /// `dataplane gtp` downlink `GTP4.E` encap re-installs or is withdrawn. The
    /// endpoint's register-then-gate first resolution and every later reroute
    /// both land here. Parallel to [`Self::mup_redispatch_segment`], but the
    /// tracked next-hop is the ST1's `st1.endpoint` (not the BGP next-hop), so
    /// the fresh value rides `MupUpdate.endpoint_transport` (segment transport
    /// stays empty for an ST1).
    fn mup_redispatch_endpoint(
        &mut self,
        vrf_id: u32,
        nh: std::net::IpAddr,
        rd: bgp_packet::RouteDistinguisher,
        prefix: bgp_packet::MupPrefix,
        reachable: bool,
    ) {
        let selected = self.local_rib.select_best_path_mup(&rd, &prefix);
        // `nh` can be the endpoint of a path that is not the best any more.
        let Some(winner) = selected
            .first()
            .filter(|path| path.mup_st1.is_some_and(|st1| st1.endpoint == nh))
        else {
            return;
        };
        // A locally-originated ST1 reaches its origin VRF by RD (not RT), so
        // the endpoint-resolution re-dispatch must carry the same `origin_vrf`
        // as the initial `mup_apply_selected` — otherwise a route with no
        // export RT never gets its resolved endpoint and the `dataplane gtp`
        // downlink encap never installs.
        let origin_vrf = if winner.typ.is_originated() {
            self.vrfs
                .iter()
                .find(|(_, cfg)| cfg.rd == Some(rd))
                .map(|(name, _)| name.clone())
        } else {
            None
        };
        let endpoint_transport = if reachable {
            self.nexthop_cache.transport_for(vrf_id, nh).to_vec()
        } else {
            Vec::new()
        };
        let dispatcher = super::vrf::VrfImportDispatcher {
            rib_known_vrfs: &self.rib_known_vrfs,
            vrf_registry: &self.vrf_registry,
        };
        super::vrf::dispatch_mup(
            &dispatcher,
            rd,
            &prefix,
            Some(winner),
            origin_vrf.as_deref(),
            &[],
            &endpoint_transport,
        );
    }

    /// Re-evaluate one dependent prefix after its next-hop's
    /// reachability flipped: refresh the candidates' gate flag, re-run
    /// best-path, then re-advertise (and, for unicast, reconcile the
    /// FIB). For VPNv4/v6 deps this also (re-)dispatches the per-VRF
    /// import with the resolved transport — register-then-gate means an
    /// imported route only becomes best-path here, so this is where the
    /// VRF dataplane install is triggered.
    /// Full re-evaluation — best-path, advertise, install — of the
    /// prefixes that depend on `nh`, each with the state the cache gives
    /// its path ([`super::nht::NexthopCache::state_for`]).
    fn nht_reeval_deps(
        &mut self,
        vrf_id: u32,
        nh: std::net::IpAddr,
        deps: Vec<super::nht::NhtDep>,
    ) {
        // At N>1, batch the v4-unicast re-evals per shard — every one of
        // this next-hop's dependent prefixes hashing to a shard rides a
        // single message instead of one dispatch each (RouteBatch for the
        // release path; a first-seen next-hop can release a whole table's
        // worth of held routes at once). Non-v4 deps (v6 / LU / VPN /
        // EVPN / SR-Policy) stay on the inline sync-shard path.
        //
        // A unicast dep stays gated off while `nh` is reachable if its
        // prefix would take `nh`'s resolution away; that differs per
        // prefix, so each shard gets one batch per state.
        let mut inline: Vec<super::nht::NhtDep> = Vec::new();
        if let Some(pool) = self.shards.as_ref() {
            let mut per_shard: Vec<
                std::collections::BTreeMap<super::nht::NexthopState, Vec<bgp_packet::Ipv4Nlri>>,
            > = vec![std::collections::BTreeMap::new(); pool.n()];
            for dep in deps {
                match dep {
                    super::nht::NhtDep::V4(p) => {
                        let state = self.nexthop_cache.state_for(vrf_id, nh, &dep);
                        let idx = pool.shard_of(std::net::IpAddr::V4(p.addr()));
                        per_shard[idx]
                            .entry(state)
                            .or_default()
                            .push(bgp_packet::Ipv4Nlri { id: 0, prefix: p });
                    }
                    other => inline.push(other),
                }
            }
            for (idx, batches) in per_shard.into_iter().enumerate() {
                for (state, nlris) in batches {
                    pool.dispatch(
                        idx,
                        super::shard::ShardMsg::NexthopReachableBatchV4 { nlris, nh, state },
                    );
                }
            }
        } else {
            inline.extend(deps);
        }
        for dep in inline {
            let state = self.nexthop_cache.state_for(vrf_id, nh, &dep);
            self.nht_reeval_dep(vrf_id, nh, state, dep);
        }
    }

    /// Follow `no-fib-install` in the self-resolution gate and
    /// re-evaluate the paths it holds off or lets back in.
    pub(super) fn nht_set_install_suppressed(&mut self, on: bool) {
        for (vrf_id, nh, deps) in self.nexthop_cache.set_install_suppressed(on) {
            self.nht_reeval_deps(vrf_id, nh, deps);
        }
    }

    /// Re-run best-path selection — and advertise and install whatever
    /// changed — for every route of this instance, after a change to the
    /// rule selection compares paths by (the MED knobs,
    /// zebra-bgp-bestpath.yang). Only prefixes whose best path the new
    /// rule moves are propagated, so toggling a knob does not re-send the
    /// whole table.
    ///
    /// Two passes:
    ///
    /// - Next-hop-tracked families (unicast, labeled unicast, VPN): each
    ///   tracked prefix whose winner would change
    ///   ([`super::route::LocalRibTable::winner_would_change`]) goes
    ///   through the NHT re-eval path with its next-hop's current
    ///   reachability — the same best-path, advertise and install code a
    ///   reachability change drives. Refreshing a cached reachability to
    ///   the value it already has changes nothing else. A prefix runs
    ///   once, under one of its tracked next-hops: for VPN rows the one
    ///   the new winner uses, since the VRF import dispatch reads that
    ///   next-hop's transport. At N>1 the v4-unicast Loc-RIB lives in the
    ///   pool and the main copy's reachability may lag it, so every
    ///   tracked v4 prefix is batched to its shard unfiltered.
    /// - Families whose rows carry no tracked next-hop — EVPN (all route
    ///   types), MUP, Flowspec, BGP-LS — are walked directly
    ///   ([`super::route::bestpath_recompute_untracked`]). So are the
    ///   IPv4 and IPv6 unicast prefixes learned only from interface
    ///   neighbors: an RFC 8950 path, or an IPv6 link-local pinned to its
    ///   receiving interface, registers no next-hop, so the first pass has
    ///   no dep to find them by. At N>1 the pool's shards walk their own
    ///   IPv4 prefixes ([`super::shard::ShardMsg::ReselectUntrackedV4`]).
    ///
    /// SR-Policy has no best-path over paths that carry MED. Locally
    /// originated unicast routes carry no tracked next-hop; a prefix with
    /// only such paths has no MED choice to revisit.
    pub(super) fn bestpath_recompute_all(&mut self) {
        use super::nht::NhtDep;
        // VRF unicast tables belong to their tasks, outside the global
        // next-hop cache. Their selections use the same process-wide MED knobs.
        let med = super::route::MedPolicy::current();
        for handle in self.vrf_registry.values() {
            let _ = handle
                .inbox
                .send(super::vrf::msg::BgpVrfMsg::ReselectMed(med));
        }
        let previous = std::mem::replace(&mut self.bestpath_med, med);
        let mut keys_of: std::collections::BTreeMap<
            NhtDep,
            Vec<(u32, std::net::IpAddr, super::nht::NexthopState)>,
        > = std::collections::BTreeMap::new();
        for ((vrf_id, nh), entry) in &self.nexthop_cache.entries {
            let state = super::nht::NexthopState {
                reachable: entry.reachable,
                metric: entry.metric,
            };
            for dep in &entry.deps {
                keys_of
                    .entry(dep.clone())
                    .or_default()
                    .push((*vrf_id, *nh, state));
            }
        }
        // One re-eval per dep, grouped by the key it runs under so the
        // per-shard batching of v4-unicast deps still applies.
        let mut batches: std::collections::BTreeMap<
            (u32, std::net::IpAddr, super::nht::NexthopState),
            Vec<NhtDep>,
        > = std::collections::BTreeMap::new();
        // VPN routes whose selected path stays, and the peers that are sent
        // another path in its place now.
        let mut beside = Vec::new();
        for (dep, mut keys) in keys_of {
            let changes = match &dep {
                NhtDep::V4(p) => {
                    self.shards.is_some() || self.shard.v4.winner_would_change(*p, med)
                }
                NhtDep::V6(p) => self.shard.v6.winner_would_change(*p, med),
                NhtDep::V4lu(p) => self.shard.v4lu.winner_would_change(*p, med),
                NhtDep::V6lu(p) => self.shard.v6lu.winner_would_change(*p, med),
                // A local winner can stay put while the best received
                // path beside it changes for the owner and subscribers, and
                // for the peers that are not sent the winner.
                NhtDep::V4vpn(rd, p) => self.shard.v4vpn.get(rd).is_some_and(|t| {
                    if t.winner_would_change(*p, med) {
                        return true;
                    }
                    if let Some(winner) =
                        super::vrf::follow::changed_alternate(t, *p, previous, med)
                    {
                        self.vrfs_follow_v4(*rd, *p, std::slice::from_ref(winner), &[], None);
                        // The swap entry of our transit label follows that path
                        // too. The label stays in use: there is a received path.
                        super::route::reconcile_vpn_swap_ilm(
                            &self.ctx.rib,
                            Some(&self.nexthop_cache),
                            Some(t),
                            *p,
                            || None,
                        );
                    }
                    let changes = t.beside_changes(*p, previous, med);
                    beside.extend(
                        changes
                            .into_iter()
                            .map(|to| (*rd, ipnet::IpNet::V4(*p), to)),
                    );
                    false
                }),
                NhtDep::V6vpn(rd, p) => self.shard.v6vpn.get(rd).is_some_and(|t| {
                    if t.winner_would_change(*p, med) {
                        return true;
                    }
                    if let Some(winner) =
                        super::vrf::follow::changed_alternate(t, *p, previous, med)
                    {
                        self.vrfs_follow_v6(*rd, *p, std::slice::from_ref(winner), &[], None);
                        super::route::reconcile_vpn_swap_ilm(
                            &self.ctx.rib,
                            Some(&self.nexthop_cache),
                            Some(t),
                            *p,
                            || None,
                        );
                    }
                    let changes = t.beside_changes(*p, previous, med);
                    beside.extend(
                        changes
                            .into_iter()
                            .map(|to| (*rd, ipnet::IpNet::V6(*p), to)),
                    );
                    false
                }),
                // EVPN is re-run by the direct walk below (every route
                // type, Type-5 included); MUP and SR-Policy likewise or
                // not at all.
                NhtDep::Evpn(..)
                | NhtDep::Mup(..)
                | NhtDep::MupEndpoint(..)
                | NhtDep::SrPolicy { .. } => false,
                // Selection does not read the next hop of a `table-map`: a
                // prefix whose winner moves runs under its own dep.
                NhtDep::TableMap(..) => false,
            };
            if !changes {
                continue;
            }
            keys.sort();
            let winner_nh = match &dep {
                NhtDep::V4vpn(rd, p) => self
                    .shard
                    .select_best_path_vpn(rd, *p)
                    .first()
                    .and_then(|w| super::nht::nht_target(&w.attr)),
                NhtDep::V6vpn(rd, p) => self
                    .shard
                    .select_best_path_vpn_v6(rd, *p)
                    .first()
                    .and_then(|w| super::nht::nht_target(&w.attr)),
                _ => None,
            };
            let key = winner_nh
                .and_then(|target| keys.iter().find(|(_, nh, _)| *nh == target).copied())
                .unwrap_or(keys[0]);
            batches.entry(key).or_default().push(dep);
        }
        for ((vrf_id, nh, _), deps) in batches {
            self.nht_reeval_deps(vrf_id, nh, deps);
        }
        // The pool owns IPv4-unicast selection at N>1, so its shards walk
        // their own untracked prefixes; main walks the rest below.
        let v4_in_pool = self.shards.is_some();
        if let Some(pool) = self.shards.as_ref() {
            pool.broadcast(|| super::shard::ShardMsg::ReselectUntrackedV4);
        }

        let import_dispatcher = super::vrf::VrfImportDispatcher {
            rib_known_vrfs: &self.rib_known_vrfs,
            vrf_registry: &self.vrf_registry,
        };
        let mut top = BgpTop {
            router_id: &self.router_id,
            srv6_ipv6_export: self.srv6_ipv6_export.as_ref(),
            local_rib: &mut self.local_rib,
            shard: &mut self.shard,
            tx: &self.tx,
            rib_client: &self.ctx.rib,
            attr_store: &mut self.attr_store,
            update_groups: &mut self.update_groups,
            interface_addrs: &self.interface_addrs,
            vrf_export: None,
            color_policy: Some(&self.color_policy),
            flex_algo_routes: Some(&self.flex_algo_routes),
            flex_algo_srv6_routes: Some(&self.flex_algo_srv6_routes),
            vrf_import: Some(&import_dispatcher),
            nexthop_cache: Some(&mut self.nexthop_cache),
            vrf_transport_v4: None,
            vrf_transport_v6: None,
            as_sets_withdraw: self.as_sets_withdraw,
        };
        for (rd, prefix, to) in beside {
            super::route::route_advertise_vpn_beside(rd, prefix, to, &mut top, &mut self.peers);
        }
        super::route::bestpath_recompute_untracked(&mut top, &mut self.peers, previous, v4_in_pool);
    }

    pub(super) fn nht_reeval_dep(
        &mut self,
        vrf_id: u32,
        nh: std::net::IpAddr,
        state: super::nht::NexthopState,
        dep: super::nht::NhtDep,
    ) {
        use super::nht::NhtDep;
        // Refresh gate flags + re-select (mutates `local_rib`). At N>1 the
        // v4-unicast deps are batched per shard by the caller
        // (`nht_handle_update`), so here `dep` is always sync-shard-owned
        // (v6 / LU / VPN / EVPN / SR-Policy) at N>1, or any dep at N=1.
        // `flipped`: some candidate's reachability changed — the AddPath
        // re-run below is for those (a re-eval that flips nothing, as the
        // MED-knob recompute's, re-sends nothing to AddPath peers).
        let mut flipped = false;
        let selected = match &dep {
            NhtDep::V4(p) => {
                flipped = self.shard.v4.set_nexthop_state(*p, nh, state);
                self.shard.v4.select_best_path(*p)
            }
            NhtDep::V6(p) => {
                self.shard.v6.set_nexthop_state(*p, nh, state);
                // A row tracking an SRv6 SID keeps the ungated state
                // (`NexthopCache::state_for_attr`). SIDs are IPv6, so no
                // IPv4 dep is gated on one.
                let ungated = self.nexthop_cache.state(vrf_id, nh);
                self.shard.v6.set_sid_nexthop_state(*p, nh, ungated);
                self.shard.v6.select_best_path(*p)
            }
            NhtDep::V4lu(p) => {
                self.shard.v4lu.set_nexthop_state(*p, nh, state);
                self.shard.v4lu.select_best_path(*p)
            }
            NhtDep::V6lu(p) => {
                self.shard.v6lu.set_nexthop_state(*p, nh, state);
                self.shard.v6lu.select_best_path(*p)
            }
            NhtDep::V4vpn(rd, p) => {
                if let Some(table) = self.shard.bmp_vpn4.existing(&mut self.shard.v4vpn, rd) {
                    flipped = table.set_nexthop_state(*p, nh, state);
                }
                self.shard.select_best_path_vpn(rd, *p)
            }
            NhtDep::V6vpn(rd, p) => {
                if let Some(table) = self.shard.bmp_vpn6.existing(&mut self.shard.v6vpn, rd) {
                    flipped = table.set_nexthop_state(*p, nh, state);
                }
                self.shard.select_best_path_vpn_v6(rd, *p)
            }
            // An EVPN Type-5 route is not withdrawn for want of a next hop
            // (its VRF import is, below), but a path that has one is
            // preferred.
            NhtDep::Evpn(rd, prefix) => {
                if let Some(table) = self.local_rib.evpn.get_mut(rd) {
                    table.set_nexthop_state(prefix, nh, state);
                }
                self.local_rib.select_best_path_evpn(rd, prefix)
            }
            // SR Policy has no BGP best-path / advertise step; its ILM is
            // reconciled in the dispatch below, not via `selected`.
            NhtDep::SrPolicy { .. } => Vec::new(),
            // MUP has no shard best-path; the ST2→DSD re-dispatch is done
            // inline in the match below (it needs `nexthop_cache`).
            NhtDep::Mup(..) | NhtDep::MupEndpoint(..) => Vec::new(),
            // The next hop a `table-map` set: no path is gated on it.
            NhtDep::TableMap(ipnet::IpNet::V4(p)) => self.shard.v4.select_best_path(*p),
            NhtDep::TableMap(ipnet::IpNet::V6(p)) => self.shard.v6.select_best_path(*p),
        };

        let mut top = super::peer::BgpTop {
            router_id: &self.router_id,
            srv6_ipv6_export: self.srv6_ipv6_export.as_ref(),
            local_rib: &mut self.local_rib,
            shard: &mut self.shard,
            tx: &self.tx,
            rib_client: &self.ctx.rib,
            attr_store: &mut self.attr_store,
            update_groups: &mut self.update_groups,
            interface_addrs: &self.interface_addrs,
            color_policy: Some(&self.color_policy),
            flex_algo_routes: Some(&self.flex_algo_routes),
            flex_algo_srv6_routes: Some(&self.flex_algo_srv6_routes),
            vrf_export: None,
            vrf_import: None,
            // The re-eval installs unicast winners, whose entry shape
            // depends on the next-hop's resolved transport (SRv6
            // segment inheritance) — the install path needs the cache.
            nexthop_cache: Some(&mut self.nexthop_cache),
            vrf_transport_v4: None,
            vrf_transport_v6: None,
            as_sets_withdraw: self.as_sets_withdraw,
        };
        match &dep {
            NhtDep::V4(p) => {
                super::route::fib_install_v4(&mut top, *p, &selected);
                super::route::route_advertise_to_peers(
                    None,
                    *p,
                    &selected,
                    0,
                    &mut top,
                    &mut self.peers,
                );
                // Review finding #23: AddPath peers hold every candidate;
                // the plain fan-out above does not reach them.
                if flipped {
                    super::route::route_addpath_nexthop_flip(
                        None,
                        *p,
                        nh,
                        &mut top,
                        &mut self.peers,
                    );
                }
            }
            NhtDep::V6(p) => {
                super::route::fib_install_v6(&mut top, *p, &selected);
                super::route::route_advertise_to_peers_v6(*p, &selected, &mut top, &mut self.peers);
            }
            // Only the install uses the next hop a `table-map` set: best
            // path and advertisement stay as they are.
            NhtDep::TableMap(ipnet::IpNet::V4(p)) => {
                super::route::fib_install_v4(&mut top, *p, &selected);
            }
            NhtDep::TableMap(ipnet::IpNet::V6(p)) => {
                super::route::fib_install_v6(&mut top, *p, &selected);
            }
            // Labeled-Unicast reachability flip: re-install the FIB
            // label-push entry (or withdraw) and re-advertise. The cache
            // is read through `top`, which holds the borrow.
            NhtDep::V4lu(p) => {
                super::route::fib_install_labelv4(
                    top.rib_client,
                    top.nexthop_cache.as_deref(),
                    *p,
                    &selected,
                );
                super::route::route_advertise_to_peers_labelv4(
                    *p,
                    &selected,
                    &mut top,
                    &mut self.peers,
                );
            }
            NhtDep::V6lu(p) => {
                super::route::fib_install_labelv6(
                    top.rib_client,
                    top.nexthop_cache.as_deref(),
                    *p,
                    &selected,
                );
                super::route::route_advertise_to_peers_labelv6(
                    *p,
                    &selected,
                    &mut top,
                    &mut self.peers,
                );
            }
            NhtDep::V4vpn(rd, p) => {
                super::route::route_advertise_to_peers(
                    Some(*rd),
                    *p,
                    &selected,
                    0,
                    &mut top,
                    &mut self.peers,
                );
                if flipped {
                    super::route::route_addpath_nexthop_flip(
                        Some(*rd),
                        *p,
                        nh,
                        &mut top,
                        &mut self.peers,
                    );
                }
                // Register-then-gate: an imported VPNv4 route only
                // becomes (or stops being) best-path here, after the PE
                // next-hop resolves asynchronously. Whichever path is the
                // best now, the VRFs get it with its own next hop, which
                // need not be `nh`; without one, they lose the route.
                self.vrfs_follow_v4(*rd, *p, &selected, &[], None);
                // Inter-AS Option B transit: (re-)install the swap ILM for
                // our advertised local label now that the next-hop's
                // transport resolved, or tear it down if it went away —
                // including when the loss emptied the selection.
                let labels = &mut self.shard.labels;
                super::route::reconcile_vpn_swap_ilm(
                    &self.ctx.rib,
                    Some(&self.nexthop_cache),
                    self.shard.v4vpn.get(rd),
                    *p,
                    || labels.free_vpn_v4(*rd, *p),
                );
            }
            NhtDep::V6vpn(rd, p) => {
                super::route::route_advertise_to_peers_vpnv6(
                    *rd,
                    *p,
                    &selected,
                    &mut top,
                    &mut self.peers,
                );
                if flipped {
                    super::route::route_addpath_nexthop_flip_vpnv6(
                        *rd,
                        *p,
                        nh,
                        &mut top,
                        &mut self.peers,
                    );
                }
                // VPNv6 counterpart of the V4vpn arm.
                self.vrfs_follow_v6(*rd, *p, &selected, &[], None);
                // Inter-AS Option B transit (VPNv6, review finding #8): the
                // VPNv4 arm's swap-ILM re-program / tear-down.
                let labels = &mut self.shard.labels;
                super::route::reconcile_vpn_swap_ilm(
                    &self.ctx.rib,
                    Some(&self.nexthop_cache),
                    self.shard.v6vpn.get(rd),
                    *p,
                    || labels.free_vpn_v6(*rd, *p),
                );
            }
            NhtDep::Evpn(rd, prefix) => {
                // EVPN Type-5 analog: advertise the re-selected best-path
                // to peers, then have the VRFs follow.
                if !selected.is_empty() {
                    super::route::route_advertise_evpn_to_peers(
                        *rd,
                        prefix.clone(),
                        &selected,
                        &mut top,
                        &mut self.peers,
                    );
                }
                self.vrfs_follow_type5(*rd, prefix, &selected);
            }
            // SR Policy reachability flip: (re)install or tear down the
            // Binding-SID ILM via the endpoint's NHT resolution.
            NhtDep::SrPolicy { color, endpoint } => {
                let activated = super::route::sr_policy_reconcile_mpls(
                    top.rib_client,
                    top.nexthop_cache
                        .as_deref()
                        .expect("global task owns the NHT cache"),
                    &mut top.local_rib.sr_policy,
                    *color,
                    *endpoint,
                );
                // BSID activation edge: re-install colour-matched service
                // routes so they steer onto the now-installed BSID.
                if activated {
                    super::route::sr_policy_steer_resync(&mut top, *color);
                }
            }
            // MUP reachability flip: (re)dispatch the received DSD to
            // importing VRFs with its resolved transport (empty when
            // unreachable), so each dependent ST2→DSD endpoint encap
            // installs or is withdrawn. Inlined rather than
            // `mup_redispatch_segment` because `top` already borrows local_rib.
            NhtDep::Mup(rd, prefix) => {
                let selected = top.local_rib.select_best_path_mup(rd, prefix);
                // `nh` can be that of a path that is not the best any more.
                if let Some(winner) = selected
                    .first()
                    .filter(|path| super::nht::nht_target(&path.attr) == Some(nh))
                {
                    let transport = if state.reachable {
                        top.nexthop_cache
                            .as_deref()
                            .map_or(Vec::new(), |c| c.transport_for(vrf_id, nh).to_vec())
                    } else {
                        Vec::new()
                    };
                    let dispatcher = super::vrf::VrfImportDispatcher {
                        rib_known_vrfs: &self.rib_known_vrfs,
                        vrf_registry: &self.vrf_registry,
                    };
                    super::vrf::dispatch_mup(
                        &dispatcher,
                        *rd,
                        prefix,
                        Some(winner),
                        None,
                        &transport,
                        &[],
                    );
                }
            }
            // MUP endpoint reachability flip: (re)dispatch the ST1 with its GTP
            // endpoint's resolved transport (empty when unreachable), so the
            // `dataplane gtp` downlink encap installs or is withdrawn. The
            // endpoint rides `endpoint_transport`; segment transport stays empty.
            NhtDep::MupEndpoint(rd, prefix) => {
                let selected = top.local_rib.select_best_path_mup(rd, prefix);
                if let Some(winner) = selected
                    .first()
                    .filter(|path| path.mup_st1.is_some_and(|st1| st1.endpoint == nh))
                {
                    // Same RD-origin dispatch as `mup_redispatch_endpoint`: a
                    // locally-originated ST1 with no export RT reaches its
                    // origin VRF only by RD, so the first endpoint resolution
                    // (a reachability flip) must carry `origin_vrf`.
                    let origin_vrf = if winner.typ.is_originated() {
                        self.vrfs
                            .iter()
                            .find(|(_, cfg)| cfg.rd == Some(*rd))
                            .map(|(name, _)| name.clone())
                    } else {
                        None
                    };
                    let endpoint_transport = if state.reachable {
                        top.nexthop_cache
                            .as_deref()
                            .map_or(Vec::new(), |c| c.transport_for(vrf_id, nh).to_vec())
                    } else {
                        Vec::new()
                    };
                    let dispatcher = super::vrf::VrfImportDispatcher {
                        rib_known_vrfs: &self.rib_known_vrfs,
                        vrf_registry: &self.vrf_registry,
                    };
                    super::vrf::dispatch_mup(
                        &dispatcher,
                        *rd,
                        prefix,
                        Some(winner),
                        origin_vrf.as_deref(),
                        &[],
                        &endpoint_transport,
                    );
                }
            }
        }
    }

    fn route_redist_add(&mut self, rtype: crate::rib::RibType, batch: crate::rib::RouteBatch) {
        use bgp_packet::{Afi, AfiSafi, Safi};
        let source = Self::redist_source(rtype);
        // One RIB subscription (per AFI) can feed several configured
        // families: each that has this (afi-safi, source) row originates
        // the route through it.
        let families = |afi: Afi, this: &Self| -> Vec<AfiSafi> {
            let Some(source) = source else {
                return Vec::new();
            };
            [Safi::Unicast, Safi::MplsLabel]
                .into_iter()
                .map(|safi| AfiSafi::new(afi, safi))
                .filter(|afi_safi| this.redistribute.contains_key(&(*afi_safi, source)))
                .collect()
        };
        match batch {
            crate::rib::RouteBatch::V4(entries) => {
                let families = families(Afi::Ip, self);
                for e in entries {
                    let (prefix, cost) = (e.prefix, (e.metric, e.tag, e.subtype.clone()));
                    self.redist_v4.insert((rtype, prefix), e);
                    for afi_safi in &families {
                        self.redist_apply(*afi_safi, rtype, ipnet::IpNet::V4(prefix), cost.clone());
                    }
                }
            }
            crate::rib::RouteBatch::V6(entries) => {
                // With `segment-routing srv6 ipv6-unicast` on,
                // `route_redist_originate_v6` stamps the End.DT6
                // Prefix-SID at origination.
                let families = families(Afi::Ip6, self);
                for e in entries {
                    let (prefix, cost) = (e.prefix, (e.metric, e.tag, e.subtype.clone()));
                    self.redist_v6.insert((rtype, prefix), e);
                    for afi_safi in &families {
                        self.redist_apply(*afi_safi, rtype, ipnet::IpNet::V6(prefix), cost.clone());
                    }
                }
            }
        }
    }

    /// What the `redistribute` row of `afi_safi` for the source of
    /// `rtype` originates `prefix` with, the RIB's cost, tag and subtype
    /// of it being `rib`: the attribute — the row's `metric`, else that
    /// cost, as MED — and the weight, after the row's `policy`. `None`
    /// when there is no row, when the row's IS-IS levels or OSPF route
    /// types do not admit the subtype (the RIB delivers what the rows of
    /// every family of the AFI admit), when the policy denies the route,
    /// or when the
    /// policy the row names has not resolved: a bound name that does not
    /// resolve denies everything, as a neighbor's does.
    ///
    /// The policy's `match tag` reads the RIB's tag, and its `match
    /// rpki` the state of the route as originated, from the router's own
    /// AS (RFC 8481 section 4).
    fn redist_origination(
        &self,
        afi_safi: bgp_packet::AfiSafi,
        rtype: crate::rib::RibType,
        prefix: ipnet::IpNet,
        (rib_metric, rib_tag, subtype): RedistCost,
    ) -> Option<(bgp_packet::BgpAttr, u32)> {
        const WEIGHT: u32 = 32768;
        let source = Self::redist_source(rtype)?;
        let row = self.redistribute.get(&(afi_safi, source))?;
        if !super::config::redist_admits(source, row, &subtype) {
            return None;
        }
        let mut attr = bgp_packet::BgpAttr::new();
        attr.med = Some(bgp_packet::Med::new(row.metric.unwrap_or(rib_metric)));
        if row.policy.is_none() {
            return Some((attr, WEIGHT));
        }
        let list = row.policy_list.as_ref()?;
        let rpki = crate::rpki::Validity {
            origin: self.shard.rpki.state(prefix, &attr),
            ..Default::default()
        };
        let decision = super::route::policy_list_apply_net(
            list,
            prefix,
            attr,
            WEIGHT,
            rib_tag,
            rpki,
            self.router_id,
        )?;
        Some((decision.attr, decision.weight))
    }

    /// Originate `prefix`, which `rtype` delivered with cost and tag
    /// `rib`, in `afi_safi` as its `redistribute` row says
    /// ([`Self::redist_origination`]), or withdraw it from the family
    /// where the row does not let it in. A withdraw of a route not
    /// originated changes nothing.
    fn redist_apply(
        &mut self,
        afi_safi: bgp_packet::AfiSafi,
        rtype: crate::rib::RibType,
        prefix: ipnet::IpNet,
        rib: RedistCost,
    ) {
        use bgp_packet::{Afi, Safi};
        let route = self.redist_origination(afi_safi, rtype, prefix, rib);
        match (afi_safi.safi, prefix, route) {
            (Safi::Unicast, ipnet::IpNet::V4(p), Some((attr, weight)))
                if afi_safi.afi == Afi::Ip =>
            {
                self.route_redist_originate(rtype, p, attr, weight)
            }
            (Safi::Unicast, ipnet::IpNet::V4(p), None) if afi_safi.afi == Afi::Ip => {
                self.route_redist_withdraw(rtype, p)
            }
            (Safi::Unicast, ipnet::IpNet::V6(p), Some((attr, weight)))
                if afi_safi.afi == Afi::Ip6 =>
            {
                self.route_redist_originate_v6(rtype, p, attr, weight)
            }
            (Safi::Unicast, ipnet::IpNet::V6(p), None) if afi_safi.afi == Afi::Ip6 => {
                self.route_redist_withdraw_v6(rtype, p)
            }
            (Safi::MplsLabel, ipnet::IpNet::V4(p), Some((attr, weight)))
                if afi_safi.afi == Afi::Ip =>
            {
                self.route_redist_originate_labelv4(rtype, p, attr, weight)
            }
            (Safi::MplsLabel, ipnet::IpNet::V4(p), None) if afi_safi.afi == Afi::Ip => {
                self.route_redist_withdraw_labelv4(rtype, p)
            }
            (Safi::MplsLabel, ipnet::IpNet::V6(p), Some((attr, weight)))
                if afi_safi.afi == Afi::Ip6 =>
            {
                self.route_redist_originate_labelv6(rtype, p, attr, weight)
            }
            (Safi::MplsLabel, ipnet::IpNet::V6(p), None) if afi_safi.afi == Afi::Ip6 => {
                self.route_redist_withdraw_labelv6(rtype, p)
            }
            _ => {}
        }
    }

    /// `CommitEnd`: run the routes of the rows the commit changed
    /// ([`Self::redist_resync_pending`]) again. A row the commit deleted
    /// is gone by now, and its routes go with it.
    pub(super) fn redist_commit_end(&mut self) {
        for (afi_safi, source) in std::mem::take(&mut self.redist_resync_pending) {
            self.redist_resync(afi_safi, source);
        }
    }

    /// Run every route `source` has delivered through the `redistribute`
    /// row of `afi_safi` again: after its policy, the binding of one, or
    /// its metric changed.
    pub(super) fn redist_resync(
        &mut self,
        afi_safi: bgp_packet::AfiSafi,
        source: crate::bgp::config::BgpRedistSource,
    ) {
        self.redist_rerun(afi_safi, source, |_| true);
    }

    /// [`Self::redist_resync`] for the routes to a prefix `inside`
    /// says yes to.
    fn redist_rerun(
        &mut self,
        afi_safi: bgp_packet::AfiSafi,
        source: crate::bgp::config::BgpRedistSource,
        inside: impl Fn(&ipnet::IpNet) -> bool,
    ) {
        let of_source = |rtype: &crate::rib::RibType| Self::redist_source(*rtype) == Some(source);
        let routes: Vec<(crate::rib::RibType, ipnet::IpNet, RedistCost)> = match afi_safi.afi {
            bgp_packet::Afi::Ip => self
                .redist_v4
                .iter()
                .filter(|((rtype, _), _)| of_source(rtype))
                .map(|((rtype, prefix), e)| {
                    (
                        *rtype,
                        ipnet::IpNet::V4(*prefix),
                        (e.metric, e.tag, e.subtype.clone()),
                    )
                })
                .collect(),
            bgp_packet::Afi::Ip6 => self
                .redist_v6
                .iter()
                .filter(|((rtype, _), _)| of_source(rtype))
                .map(|((rtype, prefix), e)| {
                    (
                        *rtype,
                        ipnet::IpNet::V6(*prefix),
                        (e.metric, e.tag, e.subtype.clone()),
                    )
                })
                .collect(),
            _ => return,
        };
        for (rtype, prefix, rib) in routes {
            if !inside(&prefix) {
                continue;
            }
            self.redist_apply(afi_safi, rtype, prefix, rib);
        }
    }

    fn route_redist_del(&mut self, rtype: crate::rib::RibType, batch: crate::rib::RouteBatch) {
        match batch {
            crate::rib::RouteBatch::V4(entries) => {
                for e in entries {
                    let prefix = e.prefix;
                    self.redist_v4.remove(&(rtype, prefix));
                    // Withdraw from both v4 targets unconditionally: the
                    // config row may already be gone (this RouteDel can be
                    // the RIB's response to a RedistDel). A withdraw of a
                    // prefix never injected returns without touching the
                    // FIB or the peers.
                    self.route_redist_withdraw(rtype, prefix);
                    self.route_redist_withdraw_labelv4(rtype, prefix);
                }
            }
            crate::rib::RouteBatch::V6(entries) => {
                for e in entries {
                    let prefix = e.prefix;
                    self.redist_v6.remove(&(rtype, prefix));
                    // Withdraw from both v6 targets unconditionally (the
                    // config row may already be gone), mirroring the v4 path.
                    self.route_redist_withdraw_v6(rtype, prefix);
                    self.route_redist_withdraw_labelv6(rtype, prefix);
                }
            }
        }
    }

    /// Map a RIB route type to the `BgpRedistSource` it redistributes as,
    /// or `None` for RIB types BGP doesn't redistribute (e.g. BGP,
    /// Bgp itself).
    fn redist_source(rtype: crate::rib::RibType) -> Option<crate::bgp::config::BgpRedistSource> {
        use crate::bgp::config::BgpRedistSource;
        match rtype {
            crate::rib::RibType::Kernel => Some(BgpRedistSource::Kernel),
            crate::rib::RibType::Connected => Some(BgpRedistSource::Connected),
            crate::rib::RibType::Static => Some(BgpRedistSource::Static),
            crate::rib::RibType::Isis => Some(BgpRedistSource::Isis),
            crate::rib::RibType::Ospf => Some(BgpRedistSource::Ospf),
            crate::rib::RibType::Dhcp => Some(BgpRedistSource::Dhcp),
            _ => None,
        }
    }

    /// Replicate a peer's resolved **inbound** policy into the shard(s)
    /// so the shard applies the operator's real route-map / prefix-list in
    /// `compute_policy` (RIB sharding — closes the Phase C default-permit
    /// placeholder). Broadcast to every pool shard (a peer's prefixes hash
    /// across all of them) at N>1, or applied to the synchronous shard at
    /// N=1. Called on every inbound `PolicyRx` resolve, before the soft-in
    /// replay so replayed Adj-RIB-In routes see the new policy.
    pub(super) fn shard_replace_in_policy(&mut self, ident: usize) {
        let Some(peer) = self.peers.get_by_idx(ident) else {
            return;
        };
        // The shard only policy-filters IPv4 unicast ingress
        // (`compute_policy`), so it carries that family's effective
        // inbound policy (per-AFI binding, else the legacy fallback).
        let v4u = bgp_packet::AfiSafi::new(bgp_packet::Afi::Ip, bgp_packet::Safi::Unicast);
        let snap = std::sync::Arc::new(super::shard::InPolicy {
            prefix_set: peer.prefix_set_at(v4u, InOut::Input).clone(),
            policy_list: peer.policy_list_at(v4u, InOut::Input).clone(),
        });
        if let Some(pool) = self.shards.as_ref() {
            pool.broadcast(|| super::shard::ShardMsg::PolicyReplace {
                ident,
                policy: Some(snap.clone()),
            });
            return;
        }
        self.shard.set_in_policy(ident, Some(snap));
    }

    pub async fn process_policy_msg(&mut self, msg: policy::PolicyRx) {
        // Two responsibilities per message: refresh the per-peer policy
        // snapshot, then trigger a soft-reconfiguration so already-
        // received Adj-RIB-In or already-advertised Loc-RIB entries
        // get re-evaluated against the new policy. Without the second
        // step a prefix-set / policy-list edit only affects routes
        // that arrive *after* the edit.
        match msg {
            policy::PolicyRx::PrefixSet {
                name: _,
                ident,
                policy_type,
                prefix_set,
            } => {
                // The low bits of `ident` carry the family (or the
                // legacy peer-wide slot); the high bits the peer index.
                let (peer_idx, afi_opt) = super::config::peer_policy_ident_decode(ident);
                let Some(peer) = self.peers.get_mut_by_idx(peer_idx) else {
                    return;
                };
                let direction = match policy_type {
                    policy::PolicyType::PrefixSetIn => InOut::Input,
                    policy::PolicyType::PrefixSetOut => InOut::Output,
                    _ => return,
                };
                let config = match afi_opt {
                    Some(afi) => peer.prefix_set_slot(afi, direction),
                    None => peer.prefix_set_legacy.get_mut(&direction),
                };
                config.prefix_set = prefix_set;
                // Keep the cached outbound-policy snapshot (carried by
                // every `SyncCtx`) current before the soft-out re-advertise
                // reads it. Inbound resolves replicate via PolicyReplace.
                if direction == InOut::Output {
                    peer.rebuild_out_policy();
                }

                match direction {
                    InOut::Input => {
                        // Push the new inbound policy into the shard(s)
                        // before replaying Adj-RIB-In, so the replay
                        // re-evaluates against it (single-relay FIFO keeps
                        // PolicyReplace ahead of the replayed routes).
                        self.shard_replace_in_policy(peer_idx);
                        super::peer::apply_soft_in_peer(self, peer_idx);
                    }
                    InOut::Output => super::peer::apply_soft_out_peer(self, peer_idx),
                }
            }
            policy::PolicyRx::PolicyList {
                name,
                ident,
                policy_type,
                policy_list,
            } => {
                // Table-map bindings aren't peer-scoped — `ident`
                // encodes the AFI/SAFI — so route them before the
                // peer lookup. The refresh step is a FIB resync, not
                // a soft-reconfiguration: table-map never changes
                // best-path or what peers are advertised.
                // A `redistribute … policy`: `ident` names the row. The
                // routes of the row are run through what came.
                if policy_type == policy::PolicyType::Redistribute {
                    let Some((afi_safi, source)) = super::config::redist_policy_ident_decode(ident)
                    else {
                        return;
                    };
                    let Some(row) = self.redistribute.get_mut(&(afi_safi, source)) else {
                        return;
                    };
                    // An answer for a name the row is no longer bound to
                    // (the `None` an unbinding brings) is not this row's.
                    if row.policy.as_deref() != Some(name.as_str()) {
                        return;
                    }
                    row.policy_list = policy_list;
                    self.redist_resync(afi_safi, source);
                    return;
                }
                if policy_type == policy::PolicyType::TableMap {
                    let Some(afi_safi) = super::config::table_map_ident_decode(ident) else {
                        return;
                    };
                    let Some(tm) = self.local_rib.table_map.get_mut(&afi_safi) else {
                        return;
                    };
                    // Drop a stale in-flight push from a name the
                    // operator has since rebound away from.
                    if tm.name.as_deref() != Some(name.as_str()) {
                        return;
                    }
                    tm.policy = policy_list;
                    self.table_map_resync(afi_safi);
                    return;
                }
                let (peer_idx, afi_opt) = super::config::peer_policy_ident_decode(ident);
                let Some(peer) = self.peers.get_mut_by_idx(peer_idx) else {
                    return;
                };
                let direction = match policy_type {
                    policy::PolicyType::PolicyListIn => InOut::Input,
                    policy::PolicyType::PolicyListOut => InOut::Output,
                    _ => return,
                };
                let config = match afi_opt {
                    Some(afi) => peer.policy_list_slot(afi, direction),
                    None => peer.policy_list_legacy.get_mut(&direction),
                };
                config.policy_list = policy_list;
                // Keep the cached outbound-policy snapshot current before
                // the soft-out re-advertise reads it (see the prefix-set
                // arm above).
                if direction == InOut::Output {
                    peer.rebuild_out_policy();
                }

                match direction {
                    InOut::Input => {
                        // Push the new inbound policy into the shard(s)
                        // before replaying Adj-RIB-In, so the replay
                        // re-evaluates against it (single-relay FIFO keeps
                        // PolicyReplace ahead of the replayed routes).
                        self.shard_replace_in_policy(peer_idx);
                        super::peer::apply_soft_in_peer(self, peer_idx);
                    }
                    InOut::Output => super::peer::apply_soft_out_peer(self, peer_idx),
                }
            }
            policy::PolicyRx::KeyChain {
                name, key_chain, ..
            } => {
                // Apply the snapshot delta first so any downstream
                // resolve() sees the new state. Then reconcile the
                // TCP-AO MKTs installed on the listening sockets so a key
                // edit lands on the kernel before the peer's next SYN
                // arrives. `apply_ao_refresh_all` also bounces any live
                // session whose resolved key materially changed — that is
                // how an in-chain key-string rotation (same chain name,
                // same SendID/RecvID, new material) resets the session
                // instead of surviving on the old key until the hold
                // timer expires.
                if let Some(kc) = key_chain {
                    self.key_chains.insert(name, kc);
                } else {
                    self.key_chains.remove(&name);
                }
                super::config::apply_ao_refresh_all(self);
            }
        }
    }

    /// Re-run the FIB install for every Loc-RIB winner of `afi_safi`
    /// after a `table-map` binding or its policy content changed.
    /// Install-only sweep: best-path selection and egress attributes
    /// are unaffected by table-map, so nothing is re-advertised. The
    /// `Selected` side of the Loc-RIB table is authoritative for
    /// "currently has a winner" — prefixes absent from it have no FIB
    /// state to reconcile (their withdraw fired when the winner
    /// disappeared).
    pub(super) fn table_map_resync(&mut self, afi_safi: bgp_packet::AfiSafi) {
        use bgp_packet::{Afi, Safi};
        // Unicast families only, matching `table_map_afi_valid`.
        let afi = match (afi_safi.afi, afi_safi.safi) {
            (afi @ (Afi::Ip | Afi::Ip6), Safi::Unicast) => afi,
            _ => return,
        };
        // Snapshot the winners first — building the `BgpTop` below
        // takes `&mut local_rib`.
        let winners_v4: Vec<(ipnet::Ipv4Net, super::route::BgpRib)> = if afi == Afi::Ip {
            self.shard
                .v4
                .1
                .iter()
                .map(|(p, best)| (p, best.clone()))
                .collect()
        } else {
            Vec::new()
        };
        let winners_v6: Vec<(ipnet::Ipv6Net, super::route::BgpRib)> = if afi == Afi::Ip6 {
            self.shard
                .v6
                .1
                .iter()
                .map(|(p, best)| (p, best.clone()))
                .collect()
        } else {
            Vec::new()
        };
        let mut top = super::peer::BgpTop {
            router_id: &self.router_id,
            srv6_ipv6_export: self.srv6_ipv6_export.as_ref(),
            local_rib: &mut self.local_rib,
            shard: &mut self.shard,
            tx: &self.tx,
            rib_client: &self.ctx.rib,
            attr_store: &mut self.attr_store,
            update_groups: &mut self.update_groups,
            interface_addrs: &self.interface_addrs,
            color_policy: Some(&self.color_policy),
            flex_algo_routes: Some(&self.flex_algo_routes),
            flex_algo_srv6_routes: Some(&self.flex_algo_srv6_routes),
            vrf_export: None,
            vrf_import: None,
            // The re-install must see the NHT cache: a winner whose
            // next-hop resolution carries SRv6 segments re-derives its
            // inherited encapsulation here — without the cache it
            // would degrade to a plain (unencapsulated) entry.
            nexthop_cache: Some(&mut self.nexthop_cache),
            vrf_transport_v4: None,
            vrf_transport_v6: None,
            as_sets_withdraw: self.as_sets_withdraw,
        };
        for (prefix, best) in &winners_v4 {
            super::route::fib_install_v4(&mut top, *prefix, std::slice::from_ref(best));
        }
        for (prefix, best) in &winners_v6 {
            super::route::fib_install_v6(&mut top, *prefix, std::slice::from_ref(best));
        }
    }

    /// Release a prefix held by `suppress-fib-pending` and advertise it.
    ///
    /// Re-enters through `route_advertise_to_peers`, the same function
    /// the normal path uses, so a released prefix cannot take a
    /// different route to the peer than one that was never held. By the
    /// time this runs the prefix is out of `fib_pending`, so the gate
    /// lets it through.
    pub(super) fn fib_pending_release(&mut self, prefix: ipnet::IpNet) {
        // Re-run selection rather than reading `shard.vX.1`: that map
        // holds the winner alone, while the advertisement this hold
        // suppressed would have carried the full multipath set —
        // releasing less than was held would strip ECMP alternatives
        // from peers until unrelated churn re-ran selection. (At N>1
        // the main-side table is the mirrored read replica, kept in
        // step per delta, so re-selecting here is valid at every N.)
        let selected_v4 = match prefix {
            ipnet::IpNet::V4(p) => Some(self.shard.v4.select_best_path(p)),
            ipnet::IpNet::V6(_) => None,
        };
        let selected_v6 = match prefix {
            ipnet::IpNet::V6(p) => Some(self.shard.v6.select_best_path(p)),
            ipnet::IpNet::V4(_) => None,
        };
        let empty = selected_v4.as_deref().is_none_or(|s| s.is_empty())
            && selected_v6.as_deref().is_none_or(|s| s.is_empty());
        if empty {
            // Withdrawn between install and ack — nothing to advertise,
            // and the entry must not linger: a later reinstall of the
            // same prefix would consume the stale `Confirmed` and skip
            // the hold its own install deserves.
            self.local_rib.fib_pending.remove(&prefix);
            return;
        }
        let mut top = super::peer::BgpTop {
            router_id: &self.router_id,
            srv6_ipv6_export: self.srv6_ipv6_export.as_ref(),
            local_rib: &mut self.local_rib,
            shard: &mut self.shard,
            tx: &self.tx,
            rib_client: &self.ctx.rib,
            attr_store: &mut self.attr_store,
            update_groups: &mut self.update_groups,
            interface_addrs: &self.interface_addrs,
            color_policy: Some(&self.color_policy),
            flex_algo_routes: Some(&self.flex_algo_routes),
            flex_algo_srv6_routes: Some(&self.flex_algo_srv6_routes),
            vrf_export: None,
            vrf_import: None,
            nexthop_cache: Some(&mut self.nexthop_cache),
            vrf_transport_v4: None,
            vrf_transport_v6: None,
            as_sets_withdraw: self.as_sets_withdraw,
        };
        match (prefix, selected_v4, selected_v6) {
            (ipnet::IpNet::V4(p), Some(set), _) => {
                super::route::fib_pending_release_v4(&mut top, &mut self.peers, p, &set);
            }
            (ipnet::IpNet::V6(p), _, Some(set)) => {
                super::route::route_advertise_to_peers_v6(p, &set, &mut top, &mut self.peers);
            }
            _ => {}
        }
    }

    /// Advertise everything whose deadline has passed, and count it.
    ///
    /// A lost ack must cost latency, not permanent invisibility, so this
    /// runs off the instance tick rather than waiting for the next
    /// best-path event on the prefix — which for a stable prefix may
    /// never come.
    pub(super) fn fib_pending_sweep(&mut self) {
        if !self.local_rib.suppress_fib_pending || self.local_rib.fib_pending.is_empty() {
            return;
        }
        let expired: Vec<ipnet::IpNet> = self
            .local_rib
            .fib_pending
            .iter()
            .filter(|(_, st)| match st {
                super::route::FibPending::Waiting(at) => {
                    at.elapsed() >= super::route::FIB_PENDING_TIMEOUT
                }
                super::route::FibPending::Confirmed => false,
            })
            .map(|(p, _)| *p)
            .collect();
        for prefix in expired {
            // Same reason as the ack path: mark, so the release passes
            // the gate instead of re-arming it.
            self.local_rib
                .fib_pending
                .insert(prefix, super::route::FibPending::Confirmed);
            self.local_rib.fib_pending_timeouts += 1;
            tracing::warn!(
                "bgp: suppress-fib-pending timed out for {} — advertising without a FIB ack",
                prefix
            );
            self.fib_pending_release(prefix);
        }
    }

    /// Re-run best-path for a family after its multipath policy
    /// changed, and re-install the results.
    ///
    /// Unlike [`table_map_resync`](Self::table_map_resync) this cannot
    /// re-install from `shard.vX.1`: that map holds the winner alone,
    /// while the multipath set is computed *during* selection. Raising
    /// `maximum-paths` has to discover legs that were never selected,
    /// and lowering it has to withdraw legs that no longer fit, so both
    /// directions need selection re-run rather than install repeated.
    pub(super) fn multipath_resync(&mut self, afi_safi: bgp_packet::AfiSafi) {
        use bgp_packet::{Afi, Safi};
        // Unicast only — the multipath knobs augment the global
        // afi-safi list, but VPN / EVPN / flowspec installs resolve
        // their own transport and take other paths.
        let afi = match (afi_safi.afi, afi_safi.safi) {
            (afi @ (Afi::Ip | Afi::Ip6), Safi::Unicast) => afi,
            _ => return,
        };
        // At N>1 the pool owns IPv4-unicast selection and main's table is
        // only its read replica: hand the policy to every shard, which
        // re-runs selection and returns the sets for the reduce to install.
        if afi == Afi::Ip
            && let Some(pool) = self.shards.as_ref()
        {
            let cfg = self.shard.v4.2;
            pool.broadcast(|| super::shard::ShardMsg::MultipathResyncV4 { cfg });
            return;
        }
        // Only the prefixes whose set changed need a FIB install.
        let (selected_v4, selected_v6) = if afi == Afi::Ip {
            (self.shard.v4.reselect_changed(), Vec::new())
        } else {
            (Vec::new(), self.shard.v6.reselect_changed())
        };
        let mut top = super::peer::BgpTop {
            router_id: &self.router_id,
            srv6_ipv6_export: self.srv6_ipv6_export.as_ref(),
            local_rib: &mut self.local_rib,
            shard: &mut self.shard,
            tx: &self.tx,
            rib_client: &self.ctx.rib,
            attr_store: &mut self.attr_store,
            update_groups: &mut self.update_groups,
            interface_addrs: &self.interface_addrs,
            color_policy: Some(&self.color_policy),
            flex_algo_routes: Some(&self.flex_algo_routes),
            flex_algo_srv6_routes: Some(&self.flex_algo_srv6_routes),
            vrf_export: None,
            vrf_import: None,
            nexthop_cache: Some(&mut self.nexthop_cache),
            vrf_transport_v4: None,
            vrf_transport_v6: None,
            as_sets_withdraw: self.as_sets_withdraw,
        };
        for (prefix, set) in &selected_v4 {
            super::route::fib_install_v4(&mut top, *prefix, set);
        }
        for (prefix, set) in &selected_v6 {
            super::route::fib_install_v6(&mut top, *prefix, set);
        }
    }

    /// What the event loop does after every event, before it waits for the
    /// next. Our routes for addresses a remote takeover froze are withdrawn:
    /// a takeover happens wherever a remote MAC/IP route is re-run (an
    /// UPDATE, a reconcile, a best-path recompute after a knob change), and
    /// the withdrawal needs the peers, which those paths do not all have.
    /// Then the labels the event freed are reused by a transit row that
    /// went without, else their drained chunks go back, behind the ILM
    /// messages. And the E-Tree role check re-runs if a Type-2 on a segment
    /// won or lost, whichever path reselected it (a best-path recompute
    /// after a MED knob change has no UPDATE behind it).
    /// Reset `ident`'s session: the `Event::Stop` a config change, `clear
    /// bgp`, a BFD or an interface event asks for. The event queue is
    /// bounded and the reader tasks fill it during an ingest backlog, so a
    /// reset that does not fit is kept in [`Self::pending_stops`] rather
    /// than dropped: a lost one leaves the session up on what it negotiated
    /// before the change, with nothing to say so.
    pub(super) fn stop_peer(&mut self, ident: usize) {
        if self
            .tx
            .try_send(Message::Event(ident, super::peer::Event::Stop))
            .is_err()
        {
            self.pending_stops.insert(ident);
        }
    }

    /// Run the resets [`Self::stop_peer`] could not queue.
    pub(super) fn drain_pending_stops(&mut self) {
        for ident in std::mem::take(&mut self.pending_stops) {
            self.process_msg(Message::Event(ident, super::peer::Event::Stop));
        }
    }

    pub(super) fn event_upkeep(&mut self) {
        self.nht_restated_drain();
        self.drain_pending_stops();
        self.evpn_dad_drain();
        self.label_chunk_upkeep();
        self.etree_role_drain();
        self.evpn_ad_es_drain();
        self.bmp_upkeep();
    }

    pub async fn event_loop(&mut self) {
        if let Err(err) = self.listen().await {
            self.listen_err = Some(err);
        }
        loop {
            match self.rib_rx.recv().await {
                Some(RibRx::EoR) => {
                    // tracing::info!("BGP: Received EoR, entering main event loop");
                    break;
                }
                Some(msg) => self.process_rib_msg(msg),
                None => break,
            }
        }
        // tracing::info!(
        //     "BGP: Main event loop started with {} peers",
        //     self.peers.len()
        // );
        // Expiry clock for `suppress-fib-pending`. Ticks regardless of
        // traffic; the sweep returns immediately when the feature is off
        // or nothing is pending, so an unused feature costs one wakeup a
        // second and no allocation.
        let mut fib_pending_tick = tokio::time::interval(std::time::Duration::from_secs(1));
        fib_pending_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            // Priority lane first: keepalive / hold timer events must
            // not queue behind an ingest backlog on `rx` (see the
            // `ptx` field docs). `try_recv` keeps this non-blocking;
            // the select below still has a `prx` arm so a lone timer
            // event wakes the loop when everything else is idle.
            while let Ok(msg) = self.prx.try_recv() {
                self.process_msg(msg);
            }
            self.event_upkeep();
            let next_wait = self.nexthop_cache.next_wait();
            tokio::select! {
                // Paths that kept losing their next hop have waited long
                // enough: the upkeep before the next event looks at them.
                () = async {
                    match next_wait {
                        Some(at) => tokio::time::sleep_until(at).await,
                        None => std::future::pending().await,
                    }
                } => self.nexthop_cache.end_waits(),
                // `suppress-fib-pending` expiry. A prefix whose ack was
                // lost must be advertised eventually, and the next
                // best-path event on a stable prefix may never come — so
                // expiry needs its own clock rather than riding another
                // event.
                _ = fib_pending_tick.tick() => {
                    self.fib_pending_sweep();
                    self.srv6_sid_hold_tick(std::time::Instant::now());
                    if !self.commit_open { self.snmp_tick(); }
                }
                Some(msg) = self.prx.recv() => {
                    self.process_msg(msg);
                }
                Some(msg) = self.rib_rx.recv() => {
                    self.process_rib_msg(msg);
                }
                Some(msg) = self.rx.recv() => {
                    // Relisten needs `.await` (async bind), which the
                    // sync `process_msg` dispatcher cannot do — handle
                    // it here at the loop level.
                    if matches!(msg, Message::Relisten) {
                        self.relisten().await;
                    } else {
                        self.process_msg(msg);
                    }
                }
                Some(()) = self.bmp.tick_rx.recv() => {
                    // One chunk of the initial dump of every BMP
                    // session that has one running; it re-arms itself.
                    self.bmp_dump_tick();
                }
                Some(ident) = self.sync_tick_rx.recv() => {
                    // Tier 1a: one chunk of a peer's resumable IPv4
                    // sync dump, then it re-arms itself. Interleaves
                    // fairly with real events so a large dump never
                    // head-of-line-blocks ingest. Idle when the flag
                    // is off (nothing ever feeds `sync_tick_tx`).
                    self.drive_sync_v4(ident);
                }
                Some(msg) = self.cm.rx.recv() => {
                    self.process_cm_msg(msg);
                }
                Some(msg) = self.show.rx.recv() => {
                    self.process_show_msg(msg).await;
                }
                Some(msg) = self.policy_rx.recv() => {
                    self.process_policy_msg(msg).await;
                }
                Some(msg) = self.rpki_rx.recv() => {
                    self.process_rpki_msg(msg);
                }
                Some(event) = self.bfd_event_rx.recv() => {
                    self.process_bfd_event(event);
                }
                Some(event) = self.nd_event_rx.recv() => {
                    self.process_nd_event(event);
                }
                Some(msg) = self.vrf_global_rx.recv() => {
                    // VRF→global fan-in: peer register / accept
                    // dispatch and Export → VPNv4/v6.
                    self.process_vrf_global_msg(msg);
                }
                Some(msg) = self.srv6_locator_rx.recv() => {
                    // SRv6 locator resolution from the RIB SR manager.
                    self.process_sr_rx(msg);
                }
                Some(result) = self.shard_results_rx.recv() => {
                    // Best-path deltas from the parallel shard pool (the
                    // map-reduce "reduce" side). Idle at N=1 (the
                    // channel is closed). The ingest "map" side that feeds
                    // it lands in the next slice.
                    self.process_shard_result(result);
                }
            }
        }
    }

    /// Reduce side of the shard pool: act on one worker's best-path
    /// deltas — NHT untrack + FIB install per delta, then the advertise
    /// out-policy + attribute transform precomputed in parallel across the
    /// batch (Phase E.1), then serial bucketing — via the same post-work
    /// the synchronous path runs. Reachable only at N>1, where
    /// v4-unicast ingest fanned out to the pool.
    pub(super) fn process_shard_result(&mut self, result: super::shard::pool::ShardResult) {
        // A2 step ③ — peel the DumpV4 barrier acks off the delta stream.
        // For each shard's `DumpDoneV4`: record what it advertised into the
        // peer's Adj-RIB-Out (so a later withdraw reaches the peer),
        // spreading the inserts across the N acks to keep the main-loop
        // stall low; then decrement the `req_id`'s outstanding-ack count
        // and, on the last ack, emit EoR — every dump UPDATE is queued by
        // then (each shard enqueues its slice before acking). Everything
        // else is a best-path delta for the reduce below.
        let mut deltas = Vec::with_capacity(result.out.len());
        let mut multipath = Vec::new();
        // A re-validation's answers: one result answers one message. A
        // shard answers a `RpkiRevalidateV4` with these, and with a
        // best-path delta for each route this router originates that
        // has to be advertised again, which goes with the other deltas.
        let mut rpki = Vec::new();
        // Handled after the deltas, which a teardown must not overtake.
        let mut barrier_answers = Vec::new();
        let worker = result.shard;
        for out in result.out {
            match out {
                // BMP: what the message changed in the worker's IPv4
                // Adj-RIBs-In goes after what this turn's upkeep is to
                // report already, and a chunk of a session's first pass
                // over a neighbor's table goes to the session that asked.
                super::shard::ShardOut::BmpReceivedV4 { run, changes } => {
                    self.bmp
                        .worker_noted(&mut self.shard.bmp_received, run, changes);
                }
                super::shard::ShardOut::BmpAdjInV4 {
                    target,
                    session,
                    ident,
                    rows,
                    done,
                } => {
                    let workers = self.shards.as_ref().map_or(1, |pool| pool.n());
                    self.bmp.adj_in_gathered(super::bmp::Gathered {
                        worker,
                        workers,
                        target,
                        session,
                        ident,
                        rows,
                        done,
                    });
                }
                // BMP: a worker's part of a round of Statistics Reports;
                // the last worker's sends the round.
                super::shard::ShardOut::BmpStatsV4 { round, counts } => {
                    if let Some((due, gathered)) = self.bmp.stats_answer(round, counts) {
                        self.bmp_stats_report(due, Some(&gathered));
                    }
                }
                super::shard::ShardOut::RpkiReplayV4 { .. }
                | super::shard::ShardOut::RpkiStateV4 { .. } => rpki.push(out),
                super::shard::ShardOut::MaxPrefixBarrierV4 {
                    ident,
                    seq,
                    accepted,
                    received,
                } => {
                    barrier_answers.push((ident, seq, accepted, received));
                }
                super::shard::ShardOut::DumpDoneV4 {
                    req_id,
                    ident,
                    sent,
                    advertised,
                } => {
                    // The dump belongs to the session that started it. If
                    // that session has ended (`route_clean` cleared the
                    // mark), or the peer is gone or runs a later dump, the
                    // ack is only counted down: its rows would land in an
                    // Adj-RIB-Out that `route_clean` emptied or that is the
                    // next session's, and its End-of-RIB on a connection
                    // that never ran this dump, in whatever state it is in.
                    let current = self
                        .peers
                        .get_by_idx(ident)
                        .is_some_and(|p| p.dump_v4_req == Some(req_id));
                    if !current {
                        let _ = self.pending_dumps_v4.ack(req_id, sent);
                        continue;
                    }
                    // At gate-on `adj_out` lives in the egress task (group or
                    // PET), so forward the dump rows there as record-only — the
                    // shard already put the bytes on the wire. Group-task first
                    // (the N>1 twin of route_sync_ipv4's RecordAdjOut),
                    // then the per-peer PET, then main's adj_out at gate-off.
                    let v4 =
                        bgp_packet::AfiSafi::new(bgp_packet::Afi::Ip, bgp_packet::Safi::Unicast);
                    let group_tx = super::group_egress::egress_group_task_enabled()
                        .then(|| {
                            let gid = self
                                .peers
                                .get_by_idx(ident)?
                                .update_group_id
                                .get(&v4)?
                                .clone();
                            self.update_groups
                                .get(&v4)?
                                .group_by_id(&gid)?
                                .task
                                .as_ref()
                                .map(|t| t.delta_tx())
                        })
                        .flatten();
                    if let Some(tx) = group_tx {
                        for (nlri, rib) in advertised {
                            let _ =
                                tx.send(super::group_egress::GroupEgressDeltaV4::RecordAdjOut {
                                    prefix: nlri.prefix,
                                    rib,
                                });
                        }
                    } else if super::peer_egress::peer_egress_task_enabled()
                        && let Some(pet) = self.peers.get_by_idx(ident).and_then(|p| p.pet.as_ref())
                    {
                        for (nlri, rib) in advertised {
                            let _ = pet.delta_tx.send(
                                super::peer_egress::EgressDeltaV4::RecordAdjOut {
                                    prefix: nlri.prefix,
                                    rib,
                                },
                            );
                        }
                    } else if let Some(peer) = self.peers.get_mut_by_idx(ident) {
                        let add_path = peer.opt.is_add_path_send(v4.afi, v4.safi);
                        for (nlri, rib) in advertised {
                            peer.unsent.v4.remove(&(nlri.prefix, nlri.id));
                            peer.adj_out.record_out(None, nlri.prefix, rib, add_path);
                        }
                    }
                    if let Some(peer) = self.peers.get_mut_by_idx(ident)
                        && let Some(dumps) = peer.dump_v4_shards.get_mut(worker)
                    {
                        *dumps = false;
                    }
                    if let Some(done) = self.pending_dumps_v4.ack(req_id, sent) {
                        // The peer's extended next-hop changed while the dump
                        // was in flight: the shards sent its routes with the
                        // old one, or held them back, and the address event
                        // re-sent an Adj-RIB-Out still without them. Every
                        // row is recorded now, so catch up once more before
                        // EoR (reviewer follow-up on #29).
                        if self.peers.get_by_idx(done.ident).is_some_and(|p| {
                            p.state == super::peer::State::Established
                                && p.enhe_next_hop != done.enhe
                        }) {
                            self.enhe_catch_up_v4(done.ident);
                        }
                        if let Some(peer) = self.peers.get_mut_by_idx(done.ident) {
                            peer.dump_v4_req = None;
                            peer.dump_v4_shards.clear();
                            super::route::send_eor_ipv4_unicast(peer);
                        }
                        tracing::debug!(
                            req_id,
                            ident = done.ident,
                            sent = done.sent,
                            "DumpV4 complete"
                        );
                    }
                }
                // A multipath re-run's sets: one result answers one
                // message, and a shard answers a resync with these alone,
                // so none shares a result with a `BestPathV4` delta.
                super::shard::ShardOut::MultipathV4 { prefix, selected } => {
                    multipath.push((prefix, selected));
                }
                other => deltas.push(other),
            }
        }
        if deltas.is_empty() && multipath.is_empty() && rpki.is_empty() {
            self.max_prefix_barrier_answers(barrier_answers);
            return;
        }
        let import_dispatcher = super::vrf::VrfImportDispatcher {
            rib_known_vrfs: &self.rib_known_vrfs,
            vrf_registry: &self.vrf_registry,
        };
        let mut bgp_ref = BgpTop {
            router_id: &self.router_id,
            srv6_ipv6_export: self.srv6_ipv6_export.as_ref(),
            local_rib: &mut self.local_rib,
            shard: &mut self.shard,
            tx: &self.tx,
            rib_client: &self.ctx.rib,
            attr_store: &mut self.attr_store,
            update_groups: &mut self.update_groups,
            interface_addrs: &self.interface_addrs,
            vrf_export: None,
            color_policy: Some(&self.color_policy),
            flex_algo_routes: Some(&self.flex_algo_routes),
            flex_algo_srv6_routes: Some(&self.flex_algo_srv6_routes),
            vrf_import: Some(&import_dispatcher),
            nexthop_cache: Some(&mut self.nexthop_cache),
            vrf_transport_v4: None,
            vrf_transport_v6: None,
            as_sets_withdraw: self.as_sets_withdraw,
        };
        for (prefix, selected) in multipath {
            super::route::apply_multipath_v4(&mut bgp_ref, prefix, &selected);
        }
        if !deltas.is_empty() {
            super::route::route_apply_bestpath_v4_batch(&mut bgp_ref, &mut self.peers, deltas);
        }
        if !rpki.is_empty() {
            super::route::route_rpki_apply_v4(
                &mut bgp_ref,
                &mut self.peers,
                self.shards.as_ref(),
                rpki,
            );
        }
        self.max_prefix_barrier_answers(barrier_answers);
    }

    /// Read the daemon's validation database from now on, in this task
    /// and in every pool shard, and subscribe to its changes.
    ///
    /// The RPKI task answers the subscription with
    /// [`RpkiRx::ChangedAll`](crate::rpki::RpkiRx): a route validated
    /// before the task saw the subscription may have missed a change.
    ///
    /// The handle is kept for the VRFs, whose tasks are attached as
    /// they are started. `spawn_bgp` calls this before the instance has
    /// read any configuration, so no VRF's task is running yet.
    pub fn rpki_attach(&mut self, handle: crate::rpki::Handle) {
        debug_assert!(
            self.vrf_registry.is_empty(),
            "a VRF task started before the instance was attached validates nothing"
        );
        self.rpki_handle = Some(handle.clone());
        let view = super::rpki::RpkiView::new(handle.db, self.asn);
        if let Some(pool) = self.shards.as_ref() {
            pool.broadcast(|| super::shard::ShardMsg::RpkiAttach(view.clone()));
        }
        self.peers.rpki_attach(view.clone());
        self.shard.rpki = view;
        let (tx, rx) = mpsc::unbounded_channel();
        let _ = handle.tx.send(crate::rpki::Message::Subscribe {
            who: "bgp".to_string(),
            tx,
        });
        self.rpki_rx = rx;
    }

    /// VRPs changed: look again at the received routes they cover
    /// ([`route_rpki_changed`](super::route::route_rpki_changed)). Each
    /// VRF's task is told by the RPKI task itself and does the same for
    /// its own routes.
    pub(super) fn process_rpki_msg(&mut self, msg: crate::rpki::RpkiRx) {
        let redist = match &msg {
            crate::rpki::RpkiRx::Changed { v4, v6 } => Some((Some(v4.clone()), Some(v6.clone()))),
            crate::rpki::RpkiRx::ChangedAll => Some((None, None)),
            _ => None,
        };
        let import_dispatcher = super::vrf::VrfImportDispatcher {
            rib_known_vrfs: &self.rib_known_vrfs,
            vrf_registry: &self.vrf_registry,
        };
        let mut bgp_ref = BgpTop {
            router_id: &self.router_id,
            srv6_ipv6_export: self.srv6_ipv6_export.as_ref(),
            local_rib: &mut self.local_rib,
            shard: &mut self.shard,
            tx: &self.tx,
            rib_client: &self.ctx.rib,
            attr_store: &mut self.attr_store,
            update_groups: &mut self.update_groups,
            interface_addrs: &self.interface_addrs,
            vrf_export: None,
            color_policy: Some(&self.color_policy),
            flex_algo_routes: Some(&self.flex_algo_routes),
            flex_algo_srv6_routes: Some(&self.flex_algo_srv6_routes),
            vrf_import: Some(&import_dispatcher),
            nexthop_cache: Some(&mut self.nexthop_cache),
            vrf_transport_v4: None,
            vrf_transport_v6: None,
            as_sets_withdraw: self.as_sets_withdraw,
        };
        super::route::route_rpki_changed(&mut bgp_ref, &mut self.peers, self.shards.as_ref(), msg);
        if let Some((v4, v6)) = redist {
            self.redist_rpki_changed(v4.as_deref(), v6.as_deref());
        }
    }

    /// VRPs changed: the `redistribute` rows whose policy has a `match
    /// rpki` run their routes to a prefix inside one of `v4` / `v6` (all
    /// for `None`) through it again, so that a route the policy kept out
    /// for its state comes in when the state changes, and the other way
    /// round. A row whose policy does not read the state is left alone.
    /// ASPA does not come into it: a route of this router's own has no
    /// AS_PATH to verify.
    fn redist_rpki_changed(
        &mut self,
        v4: Option<&[ipnet::Ipv4Net]>,
        v6: Option<&[ipnet::Ipv6Net]>,
    ) {
        let rows: Vec<(bgp_packet::AfiSafi, crate::bgp::config::BgpRedistSource)> = self
            .redistribute
            .iter()
            .filter(|(_, row)| row.policy_list.as_ref().is_some_and(|l| l.uses_rpki()))
            .map(|(key, _)| *key)
            .collect();
        for (afi_safi, source) in rows {
            self.redist_rerun(afi_safi, source, |prefix| match prefix {
                ipnet::IpNet::V4(p) => v4.is_none_or(|within| within.iter().any(|w| w.contains(p))),
                ipnet::IpNet::V6(p) => v6.is_none_or(|within| within.iter().any(|w| w.contains(p))),
            });
        }
    }

    /// `maximum-prefix` at N>1: the last answer of a barrier round may end the
    /// session.
    fn max_prefix_barrier_answers(&mut self, answers: Vec<(usize, u64, usize, usize)>) {
        for (ident, seq, accepted, received) in answers {
            let event = super::max_prefix::barrier_answer(
                ident,
                seq,
                accepted,
                received,
                &mut self.peers,
                self.shards.as_ref(),
            );
            if let Some(event) = event {
                self.process_msg(Message::Event(ident, event));
            }
        }
    }

    /// A2 — fan a `DumpV4` to every pool shard for `ident`'s session-up
    /// IPv4-unicast dump, returning the `req_id` its per-shard `DumpDoneV4`
    /// acks carry. `None` when there is no pool (N=1, where the resumable
    /// cursor handles the dump), when `route_sync` gave the peer that
    /// cursor at N>1 (`suppress-fib-pending`, review finding #30), or
    /// when the peer did not negotiate IPv4 unicast — the gate
    /// `route_sync` applies at N=1. Each
    /// shard builds + sends its own slice
    /// from the shared `Arc<SyncCtx>` (the `&Peer`-free egress snapshot);
    /// main records the adj_out deltas + counts the N acks via
    /// [`DumpBarrierV4`], emitting EoR on the last. Called at session-up
    /// from the FSM-event handler once the peer reaches Established.
    fn broadcast_dump_v4(&mut self, ident: usize) -> Option<u64> {
        use bgp_packet::{Afi, AfiSafi, Safi};

        let n = self.shards.as_ref()?.n();
        let high_water = sync_egress_high_water();
        let peer = self.peers.get_by_idx(ident)?;
        if peer.sync_v4.is_some() || !peer.is_afi_safi(Afi::Ip, Safi::Unicast) {
            return None;
        }
        // The peer-derived egress params the shards can't reconstruct.
        let params = super::shard::msg::DumpParamsV4 {
            add_path: peer.opt.is_add_path_send(Afi::Ip, Safi::Unicast),
            llgr_v4: peer
                .cap_recv
                .llgr
                .contains_key(&AfiSafi::new(Afi::Ip, Safi::Unicast)),
            enhe: super::route::enhe_next_hop(peer, &self.interface_addrs),
            egress_high_water: high_water,
        };
        let ctx = std::sync::Arc::new(peer.sync_ctx(self.router_id, self.as_sets_withdraw));
        let req_id = self.pending_dumps_v4.start(ident, n, params.enhe);
        if let Some(peer) = self.peers.get_mut_by_idx(ident) {
            peer.dump_v4_req = Some(req_id);
            peer.dump_v4_shards = vec![true; n];
        }
        self.shards
            .as_ref()
            .expect("pool present (checked above)")
            .broadcast(|| super::shard::ShardMsg::DumpV4 {
                req_id,
                ctx: ctx.clone(),
                params,
            });
        Some(req_id)
    }

    /// If `vrf` is an `encapsulation srv6` VRF with an allocated
    /// End.DT46 SID and a resolved locator, attach the SRv6 L3 Service
    /// TLV (RFC 9252) to `attr` and return the IPv6 next-hop the VPN
    /// route should advertise — the PE's locator node address — with
    /// the label its NLRI carries: the transposed Function, or Implicit
    /// NULL ([`srv6_l3_vpn_service`]). Returns `None` for MPLS-mode VRFs
    /// (the caller keeps the MPLS service label and next-hop-self), and
    /// leaves `attr` untouched.
    fn srv6_export_nexthop(
        &self,
        vrf: &str,
        attr: &mut bgp_packet::BgpAttr,
    ) -> Option<Srv6VpnExport> {
        let (sid, _function) = self.vrf_registry.get(vrf)?.srv6_sid?;
        let locator = self.srv6_locator.as_ref()?;
        let nexthop = locator.node_sid_addr()?;
        let (prefix_sid, label) = srv6_l3_vpn_service(
            sid,
            locator.service_sid_structure(),
            bgp_packet::SRV6_BEHAVIOR_END_DT46,
            self.srv6_transposition,
        );
        attr.prefix_sid = Some(prefix_sid);
        Some(Srv6VpnExport { nexthop, label })
    }

    /// Advertise a VRF's export of `net` as an EVPN Type-5, when the VRF
    /// advertises them. `attr` and `label` are the export's, without this
    /// PE's route targets and encapsulation, and are kept for
    /// [`Self::reoriginate_vrf_type5`].
    fn export_vrf_type5(
        &mut self,
        vrf: &str,
        net: ipnet::IpNet,
        attr: &bgp_packet::BgpAttr,
        label: u32,
        via_ibgp: bool,
    ) {
        let attr = self.shard.intern(attr.clone());
        let route = VrfType5 {
            attr,
            label,
            via_ibgp,
            local_import: false,
            other: None,
        };
        self.hold_vrf_type5(vrf, net, route);
    }

    fn hold_vrf_type5(&mut self, vrf: &str, net: ipnet::IpNet, route: VrfType5) {
        let advertise = self.vrfs.get(vrf).is_some_and(|c| match net {
            ipnet::IpNet::V4(_) => c.evpn_advertise_v4,
            ipnet::IpNet::V6(_) => c.evpn_advertise_v6,
        });
        if !advertise {
            return;
        }
        let held = self.vrf_type5.entry(vrf.to_string()).or_default();
        held.insert(net, route);
        self.originate_vrf_type5(vrf, net);
    }

    /// Take back what [`Self::export_vrf_type5`] advertised.
    fn withdraw_vrf_type5(
        &mut self,
        vrf: &str,
        rd: bgp_packet::RouteDistinguisher,
        net: ipnet::IpNet,
    ) {
        let held = self.vrf_type5.get_mut(vrf).and_then(|t| t.remove(&net));
        if held.is_some() {
            self.evpn_withdraw_type5(rd, net);
        }
    }

    /// Originate the Type-5 routes of `vrf` again: the route targets, the
    /// SID or the VXLAN device they are made with changed.
    fn reoriginate_vrf_type5(&mut self, vrf: &str) {
        let Some(held) = self.vrf_type5.get(vrf) else {
            return;
        };
        for net in held.keys().copied().collect::<Vec<_>>() {
            self.originate_vrf_type5(vrf, net);
        }
    }

    /// Originate the Type-5 of the export of `net` that `vrf` holds, with
    /// the VRF's RD and its export RTs for EVPN: over VXLAN when its Type-5
    /// routes use it ([`Self::vxlan_type5`]), or else as its VPN route goes,
    /// with the service label or the SID. Peer-gated by the L2VPN/EVPN
    /// AFI/SAFI.
    ///
    /// The fabric of a gateway PE cannot use the core's encapsulation, so
    /// without its L3VNI, router MAC or VTEP it has no Type-5: one that was
    /// there is withdrawn. The VXLAN device's arrival brings it back. Nor has
    /// a local import one without them, in any VRF; the VRF's other path goes
    /// then, if it has one.
    fn originate_vrf_type5(&mut self, vrf: &str, net: ipnet::IpNet) {
        let held = self.vrf_type5.get(vrf).and_then(|t| t.get(&net));
        let (Some(mut route), Some(cfg)) = (held, self.vrfs.get(vrf)) else {
            return;
        };
        let Some(rd) = cfg.rd else {
            return;
        };
        let (label, vxlan) = match self.vxlan_type5(vrf) {
            Some((l3vni, vtep, rmac)) => (l3vni, Some((vtep, rmac))),
            None => {
                let instead = match &route.other {
                    Some(other) if route.local_import => Some(&**other),
                    _ => Some(route).filter(|route| !route.local_import),
                };
                let Some(instead) = instead.filter(|_| !cfg.gateway_pe) else {
                    self.evpn_withdraw_type5(rd, net);
                    return;
                };
                route = instead;
                (route.label, None)
            }
        };
        let via_ibgp = route.via_ibgp;
        let mut attr = (*route.attr).clone();
        let srv6 = self.srv6_export_nexthop(vrf, &mut attr);
        let afi = match net {
            ipnet::IpNet::V4(_) => bgp_packet::Afi::Ip,
            ipnet::IpNet::V6(_) => bgp_packet::Afi::Ip6,
        };
        let tagged = match self.rib_known_vrfs.get(vrf) {
            Some(known) => tag_attr_with_export_rts(
                attr,
                known.export_rts(afi, super::vrf::ImportSource::Evpn),
            ),
            None => attr,
        };
        self.evpn_originate_type5(rd, net, tagged, label, srv6, vxlan, via_ibgp);
    }

    /// The `(l3vni, vtep, rmac)` for an EVPN symmetric-IRB (`encapsulation
    /// vxlan` or `gateway-pe`) VRF export, or `None` for another VRF or one
    /// missing its L3VNI / router-MAC / VTEP. The VTEP is the L3VNI vxlan device's local
    /// address, registered in `local_vxlans` by `api_vxlan_add`.
    fn vxlan_type5(&self, vrf: &str) -> Option<(u32, std::net::IpAddr, [u8; 6])> {
        let cfg = self.vrfs.get(vrf)?;
        if !cfg.type5_vxlan() {
            return None;
        }
        let l3vni = cfg.l3vni?;
        let rmac = cfg.router_mac?;
        let vtep = self.local_vxlans.get(&l3vni)?;
        Some((l3vni, *vtep, rmac))
    }

    fn process_vrf_global_msg(&mut self, msg: super::vrf::BgpGlobalMsg) {
        match msg {
            super::vrf::BgpGlobalMsg::Local(update) => self.local_imports.publish(update),
            super::vrf::BgpGlobalMsg::LocalType5 {
                vrf,
                prefix,
                import,
                other,
                label,
            } => {
                // As for an `Export`.
                let rd = self.vrfs.get(&vrf).and_then(|cfg| cfg.rd);
                if rd.is_none() || self.vrf_there(&vrf).is_none() {
                    return;
                }
                let mut held = |path: super::vrf::Type5Path, local_import| {
                    let mut attr = path.attr;
                    clear_learned_forwarding_attrs(&mut attr);
                    VrfType5 {
                        attr: self.shard.intern(attr),
                        label,
                        via_ibgp: path.via_ibgp,
                        local_import,
                        other: None,
                    }
                };
                let other = other.map(|path| Box::new(held(path, false)));
                let mut route = held(import, true);
                route.other = other;
                self.hold_vrf_type5(&vrf, prefix, route);
            }
            super::vrf::BgpGlobalMsg::Export {
                vrf,
                prefix,
                attr,
                label,
                to,
                via_ibgp,
            } => {
                let Some(rd) = self.vrfs.get(&vrf).and_then(|cfg| cfg.rd) else {
                    tracing::warn!(
                        vrf = %vrf,
                        %prefix,
                        "bgp: export dropped — VRF has no RD configured",
                    );
                    return;
                };
                // An instance without its VRF exports nothing: there is
                // no table for what a remote PE would send to it.
                if self.vrf_there(&vrf).is_none() {
                    return;
                }
                let export_rts = self
                    .rib_known_vrfs
                    .get(&vrf)
                    .map(|k| k.export_rts_v4.clone())
                    .unwrap_or_default();
                // SRv6 L3VPN: for an `encapsulation srv6` VRF, attach
                // the SRv6 L3 Service TLV (End.DT46 SID) and advertise
                // the PE's locator as the IPv6 next-hop; the MPLS
                // service label is suppressed (the SID carries
                // forwarding). MPLS-mode VRFs are unaffected. Whatever
                // forwarding attributes the route arrived with are not
                // this PE's and go first.
                let mut attr = attr;
                clear_learned_forwarding_attrs(&mut attr);
                if to.evpn() {
                    self.export_vrf_type5(&vrf, ipnet::IpNet::V4(prefix), &attr, label, via_ibgp);
                }
                if !to.vpn() {
                    return;
                }
                let srv6 = self.srv6_export_nexthop(&vrf, &mut attr);

                // Tag with export-RT extcommunities, then intern
                // the result in the global attr_store. The VRF
                // task sent us `attr` by value so it could be
                // mutated independently; this is the only place
                // the global instance interns it.
                let tagged = tag_attr_with_export_rts(attr, &export_rts);
                let interned = self.shard.intern(tagged);

                // VPNv4 NLRI carries a single MPLS label per route.
                // VRF tasks without an allocator pass `0`, which we
                // treat as "no label allocated yet":
                // `make_bgp_rib_entry_v4` and the VPNv4 emit path
                // interpret it as "skip install / advertise" rather
                // than emit the explicit-null label. An SRv6-mode route
                // carries its SID's transposed Function, or Implicit
                // NULL (RFC 9252 §5.1), never the MPLS service label.
                let label_obj = match srv6 {
                    Some(e) => Some(e.label_obj()),
                    None if label != 0 => Some(bgp_packet::Label {
                        label,
                        exp: 0,
                        bos: true,
                    }),
                    None => None,
                };
                let nexthop = bgp_packet::Vpnv4Nexthop {
                    rd,
                    nhop: match srv6 {
                        Some(e) => std::net::IpAddr::V6(e.nexthop),
                        None => std::net::IpAddr::V4(self.router_id),
                    },
                };

                let rib = super::route::BgpRib {
                    // An exported route is not validated.
                    rpki: crate::rpki::Validity::default(),
                    evpn_label2: None,
                    evpn_gw_ip: None,
                    remote_id: 0,
                    local_id: 0,
                    attr: interned,
                    // Originated (VRF-exported) routes carry the
                    // `ORIGINATED_PEER` sentinel, NOT 0: a literal 0
                    // collides with the PeerMap index of whichever peer
                    // happens to occupy slot 0, and the advertise-path
                    // split-horizon (`rib.ident == peer.ident`) would then
                    // silently suppress this VPN route toward that peer
                    // (e.g. an Inter-AS Option C multihop VPNv4 PE whose
                    // session landed on slot 0). `usize::MAX` never matches
                    // a real peer.
                    ident: super::route::ORIGINATED_PEER,
                    router_id: self.router_id,
                    peer_addr: None,
                    weight: 0,
                    tag: 0,
                    typ: super::route::BgpRibType::Originated,
                    from_client: false,
                    best_path: false,
                    multipath: false,
                    best_reason: super::route::Reason::Default,
                    label: label_obj,
                    local_label: None,
                    nexthop: Some(super::route::VpnNexthop::V4(nexthop)),
                    nexthop_reachable: true,
                    igp_metric: 0,
                    enhe_egress: None,
                    stale: false,
                    esi: None,
                    vrf_transit_only: false,
                    vrf_imported: false,
                    via_ibgp,
                    local_import: None,
                    smet_flags: 0,
                    igmp_max_resp_time: 0,
                    ingress_region: None,
                    mup_st1: None,
                    vxlan_vtep: None,
                };

                let (replaced, selected, local_id) = self.shard.update(Some(rd), prefix, rib);
                let selected_len = selected.len();

                // Local intra-router leak: the sibling VRFs follow, as they
                // do a route that was received. Not the originating VRF, so
                // that a `rt both` config doesn't re-import what it just
                // exported.
                self.vrfs_follow_v4(rd, prefix, &selected, &replaced, Some(&vrf));

                // Fan out the new VPNv4 winner to PE peers via the
                // `route_advertise_local_path` helper. The
                // helper iterates Established peers matching
                // (Afi=Ip, Safi=MplsVpn), runs split-horizon +
                // outbound policy + RTC, and pushes to each peer's
                // `cache_vpnv4` (debounced flush). The global
                // instance has `vrf_export = None`, so no infinite
                // loop on the export hook in `route_ipv4_update`.
                let mut top = super::peer::BgpTop {
                    router_id: &self.router_id,
                    srv6_ipv6_export: self.srv6_ipv6_export.as_ref(),
                    local_rib: &mut self.local_rib,
                    shard: &mut self.shard,
                    tx: &self.tx,
                    rib_client: &self.ctx.rib,
                    attr_store: &mut self.attr_store,
                    update_groups: &mut self.update_groups,
                    interface_addrs: &self.interface_addrs,
                    color_policy: Some(&self.color_policy),
                    flex_algo_routes: Some(&self.flex_algo_routes),
                    flex_algo_srv6_routes: Some(&self.flex_algo_srv6_routes),
                    vrf_export: None,
                    vrf_import: None,
                    nexthop_cache: None,
                    vrf_transport_v4: None,
                    vrf_transport_v6: None,
                    as_sets_withdraw: self.as_sets_withdraw,
                };
                super::route::route_advertise_local_path(
                    Some(rd),
                    prefix,
                    &selected,
                    local_id,
                    &mut top,
                    &mut self.peers,
                );

                bgp_vpn_trace!(
                    self.tracing,
                    vrf = %vrf,
                    %prefix,
                    rd = %rd,
                    export_rts = export_rts.len(),
                    label,
                    winners = selected_len,
                    "bgp: export written to LocalRib.v4vpn and advertised to PE peers",
                );
            }
            super::vrf::BgpGlobalMsg::WithdrawExport { vrf, prefix, to } => {
                let Some(rd) = self.vrfs.get(&vrf).and_then(|cfg| cfg.rd) else {
                    bgp_vpn_trace!(
                        self.tracing,
                        vrf = %vrf,
                        %prefix,
                        "bgp: withdraw-export dropped — VRF has no RD configured",
                    );
                    return;
                };
                if to.vpn() {
                    self.withdraw_vrf_export_v4(&vrf, rd, prefix);
                }
                if to.evpn() {
                    self.withdraw_vrf_type5(&vrf, rd, ipnet::IpNet::V4(prefix));
                }
            }
            super::vrf::BgpGlobalMsg::ExportV6 {
                vrf,
                prefix,
                attr,
                label,
                to,
                via_ibgp,
            } => {
                let Some(rd) = self.vrfs.get(&vrf).and_then(|cfg| cfg.rd) else {
                    tracing::warn!(
                        vrf = %vrf,
                        %prefix,
                        "bgp: v6 export dropped — VRF has no RD configured",
                    );
                    return;
                };
                // As for IPv4: nothing is exported without the VRF.
                if self.vrf_there(&vrf).is_none() {
                    return;
                }
                let export_rts = self
                    .rib_known_vrfs
                    .get(&vrf)
                    .map(|k| k.export_rts_v6.clone())
                    .unwrap_or_default();
                // SRv6 L3VPN (VPNv6 over an SRv6 underlay): attach the
                // End.DT46 SID + advertise the locator next-hop; the
                // service label is suppressed. See the VPNv4 arm, which
                // also clears the forwarding attributes learned with it.
                let mut attr = attr;
                clear_learned_forwarding_attrs(&mut attr);
                if to.evpn() {
                    self.export_vrf_type5(&vrf, ipnet::IpNet::V6(prefix), &attr, label, via_ibgp);
                }
                if !to.vpn() {
                    return;
                }
                let srv6 = self.srv6_export_nexthop(&vrf, &mut attr);

                let tagged = tag_attr_with_export_rts(attr, &export_rts);
                let interned = self.shard.intern(tagged);

                // See the VPNv4 arm: an SRv6-mode route carries the
                // transposed Function or Implicit NULL (RFC 9252 §5.2).
                let label_obj = match srv6 {
                    Some(e) => Some(e.label_obj()),
                    None if label != 0 => Some(bgp_packet::Label {
                        label,
                        exp: 0,
                        bos: true,
                    }),
                    None => None,
                };
                // The on-wire next-hop is rewritten per-peer in
                // `route_update_ipv6` (next-hop-self), except SRv6
                // service routes, which carry the PE's locator address;
                // only the RD matters for the MPLS-mode placeholder.
                let nexthop = bgp_packet::Vpnv6Nexthop {
                    rd,
                    nhop: srv6
                        .map(|e| e.nexthop)
                        .unwrap_or(std::net::Ipv6Addr::UNSPECIFIED),
                };

                let rib = super::route::BgpRib {
                    // An exported route is not validated.
                    rpki: crate::rpki::Validity::default(),
                    evpn_label2: None,
                    evpn_gw_ip: None,
                    remote_id: 0,
                    local_id: 0,
                    attr: interned,
                    // Originated (VRF-exported) routes carry the
                    // `ORIGINATED_PEER` sentinel, NOT 0: a literal 0
                    // collides with the PeerMap index of whichever peer
                    // happens to occupy slot 0, and the advertise-path
                    // split-horizon (`rib.ident == peer.ident`) would then
                    // silently suppress this VPN route toward that peer
                    // (e.g. an Inter-AS Option C multihop VPNv4 PE whose
                    // session landed on slot 0). `usize::MAX` never matches
                    // a real peer.
                    ident: super::route::ORIGINATED_PEER,
                    router_id: self.router_id,
                    peer_addr: None,
                    weight: 0,
                    tag: 0,
                    typ: super::route::BgpRibType::Originated,
                    from_client: false,
                    best_path: false,
                    multipath: false,
                    best_reason: super::route::Reason::Default,
                    label: label_obj,
                    local_label: None,
                    nexthop: Some(super::route::VpnNexthop::V6(nexthop)),
                    nexthop_reachable: true,
                    igp_metric: 0,
                    enhe_egress: None,
                    stale: false,
                    esi: None,
                    vrf_transit_only: false,
                    vrf_imported: false,
                    via_ibgp,
                    local_import: None,
                    smet_flags: 0,
                    igmp_max_resp_time: 0,
                    ingress_region: None,
                    mup_st1: None,
                    vxlan_vtep: None,
                };

                let mut addpath_rib = rib.clone();
                let (replaced, selected, local_id) = self.shard.update_v6vpn(rd, prefix, rib);
                addpath_rib.local_id = local_id;
                let winners = selected.len();

                // Local intra-router leak, as in the VPNv4 arm.
                self.vrfs_follow_v6(rd, prefix, &selected, &replaced, Some(&vrf));

                let mut top = super::peer::BgpTop {
                    router_id: &self.router_id,
                    srv6_ipv6_export: self.srv6_ipv6_export.as_ref(),
                    local_rib: &mut self.local_rib,
                    shard: &mut self.shard,
                    tx: &self.tx,
                    rib_client: &self.ctx.rib,
                    attr_store: &mut self.attr_store,
                    update_groups: &mut self.update_groups,
                    interface_addrs: &self.interface_addrs,
                    color_policy: Some(&self.color_policy),
                    flex_algo_routes: Some(&self.flex_algo_routes),
                    flex_algo_srv6_routes: Some(&self.flex_algo_srv6_routes),
                    vrf_export: None,
                    vrf_import: None,
                    nexthop_cache: None,
                    vrf_transport_v4: None,
                    vrf_transport_v6: None,
                    as_sets_withdraw: self.as_sets_withdraw,
                };
                super::route::route_advertise_to_peers_vpnv6(
                    rd,
                    prefix,
                    &selected,
                    &mut top,
                    &mut self.peers,
                );
                // The plain fan-out leaves the ADD-PATH neighbors out.
                super::route::route_advertise_to_peers_vpnv6_addpath(
                    rd,
                    prefix,
                    &addpath_rib,
                    &mut top,
                    &mut self.peers,
                );

                bgp_vpn_trace!(
                    self.tracing,
                    vrf = %vrf,
                    %prefix,
                    rd = %rd,
                    export_rts = export_rts.len(),
                    label,
                    winners,
                    "bgp: v6 export written to LocalRib.v6vpn and advertised to PE peers",
                );
            }
            super::vrf::BgpGlobalMsg::WithdrawExportV6 { vrf, prefix, to } => {
                let Some(rd) = self.vrfs.get(&vrf).and_then(|cfg| cfg.rd) else {
                    return;
                };
                if to.vpn() {
                    self.withdraw_vrf_export_v6(&vrf, rd, prefix);
                }
                if to.evpn() {
                    self.withdraw_vrf_type5(&vrf, rd, ipnet::IpNet::V6(prefix));
                }
            }
            super::vrf::BgpGlobalMsg::Reimport { vrf, table } => {
                self.reimport_vrf_table(&vrf, table);
                self.local_imports.replay(&vrf, table);
            }
            super::vrf::BgpGlobalMsg::RegisterPeer { vrf, addr } => {
                peer_index_register(&mut self.peer_index, vrf, addr);
            }
            super::vrf::BgpGlobalMsg::UnregisterPeer { vrf, addr } => {
                peer_index_unregister(&mut self.peer_index, &vrf, addr);
            }
            // VRF-first MUP origination: a per-VRF task built a controller ST
            // route and exported it. Stamp the RD / export-RTs / controller
            // next-hop and promote it into the SAFI-85 Loc-RIB + advertise.
            super::vrf::BgpGlobalMsg::MupExport {
                vrf,
                prefix,
                st1,
                attr,
            } => {
                self.mup_export(vrf, prefix, st1, attr);
            }
            super::vrf::BgpGlobalMsg::WithdrawMupExport { vrf, prefix } => {
                self.mup_withdraw_export(vrf, prefix);
            }
        }
    }

    /// Handle an ND `NeighborDiscovered` notification by checking for
    /// a configured `interface-neighbor` on the matching ifindex and,
    /// if found, materializing the peer. The operator-typed leaf is
    /// keyed by name, so the ifindex resolves to the link's current
    /// name through `link_name_by_index`; `link_index_by_name` also
    /// keeps deleted and renamed links' last ifindex, and a scan of it
    /// could answer with a name the ifindex no longer belongs to.
    pub(super) fn process_nd_event(&mut self, event: crate::nd::engine::NdEvent) {
        let crate::nd::engine::NdEvent::NeighborDiscovered { ifindex, src } = event;
        let Some(name) = self.link_name_by_index.get(&ifindex).cloned() else {
            // RA arrived on an interface RIB hasn't told us about yet
            // — possible during early startup — or one deleted since.
            // Drop; the next RA will re-trigger this path.
            return;
        };
        super::interface_neighbor::materialize_peer(self, &name, ifindex, src);
    }

    /// Handle a [`crate::bfd::inst::BfdEvent`] forwarded by the BFD
    /// instance. RFC 5882 §5 prescribes that a BFD signal of session
    /// Down should be treated as a path-failure indication for the
    /// IGP/BGP session — we react by sending `Event::Stop` to the
    /// matching peer's FSM, which triggers the usual BGP teardown
    /// path (NOTIFICATION + TCP close + transition to Idle).
    ///
    /// Synthetic Down→Down notifications (emitted by BFD when a new
    /// subscriber attaches before any peer Rx has arrived) are
    /// ignored — they carry no state-transition information and
    /// would otherwise tear down a peer that hasn't yet had a chance
    /// to establish.
    pub fn process_bfd_event(&mut self, event: crate::bfd::inst::BfdEvent) {
        let crate::bfd::inst::BfdEvent::StateChange { key, change } = event;
        bgp_bfd_trace!(
            self.tracing,
            ?key,
            from = %change.from,
            to = %change.to,
            diag = %change.diag,
            "bgp: bfd session state change",
        );

        // Synthetic "current state" mirror from `Bfd::subscribe`
        // — no transition has occurred.
        if change.from == change.to {
            return;
        }

        if change.to != bfd_packet::State::Down {
            return;
        }

        // A missing peer means the user removed the neighbor since
        // BGP last subscribed; safe to ignore.
        let Some(peer) = self.bfd_session_peer_mut(&key) else {
            bgp_bfd_trace!(
                self.tracing,
                ?key,
                "bgp: bfd-down for unknown peer; ignoring",
            );
            return;
        };
        let peer_idx = peer.ident;
        peer.down_reason = Some(super::peer::PeerDownReason::BfdDown);
        tracing::warn!(
            peer = %key.remote,
            diag = %change.diag,
            "bgp: tearing down peer on bfd-down (RFC 5882 §5)",
        );
        self.stop_peer(peer_idx);
    }

    /// Resolve the peer that owns a BFD session, for a `SessionKey`
    /// handed back by BFD.
    ///
    /// `SessionKey.remote` is the BGP neighbor address, so an addressed
    /// peer is a direct `PeerKey::Addr` lookup. An IPv6-unnumbered
    /// (`interface-neighbor`) peer is keyed by its ifindex
    /// (`PeerKey::Interface`), NOT by the RA-learned link-local that
    /// sits in `key.remote`, so the address lookup can never find it —
    /// which is exactly how #2343 left such peers Established after
    /// BFD went Down. `bfd_apply_ident` pins a single-hop session to the
    /// peer's egress ifindex (`Peer::resolve_session_ifindex` returns
    /// the interface key itself for an unnumbered peer), so `key.ifindex`
    /// is the map key to fall back to. The peer's recorded
    /// `bfd_session_key` must match exactly: a stale event for a
    /// session that has since been re-keyed (the neighbour moved to a
    /// new link-local) must not tear down whatever peer now owns that
    /// interface.
    fn bfd_session_peer_mut(
        &mut self,
        key: &crate::bfd::session::SessionKey,
    ) -> Option<&mut super::peer::Peer> {
        if self.peers.get(&key.remote).is_some() {
            return self.peers.get_mut(&key.remote);
        }
        if key.multihop || key.ifindex == 0 {
            return None;
        }
        let peer = self
            .peers
            .get_mut_by_key(&super::peer_key::PeerKey::Interface(key.ifindex))?;
        (peer.bfd_session_key == Some(*key)).then_some(peer)
    }
}

pub fn serve(mut bgp: Bgp) -> Task<()> {
    Task::spawn(async move {
        bgp.event_loop().await;
    })
}

#[cfg(test)]
mod tests {
    //! Pure-function tests on the `peer_index` mutations.
    //! Building a full `Bgp` to drive `process_vrf_global_msg`
    //! end-to-end would require netlink — out of reach for unit
    //! tests; BDD scenarios cover that path. Here we exercise the
    //! index helpers directly.
    use std::collections::BTreeMap;
    use std::net::IpAddr;

    use super::DumpBarrierV4;
    use super::peer_index_register;

    fn addr(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn srv6_l2_service_prefix_sid_emits_end_dt2m() {
        // The EVPN End.DT2M producer must emit an SRv6 *L2* Service TLV (not
        // the L3VPN one) carrying the End.DT2M behavior + the SID value.
        let sid: std::net::Ipv6Addr = "2001:db8:1:2::".parse().unwrap();
        let ps = super::srv6_l2_service_prefix_sid(sid, None, bgp_packet::SRV6_BEHAVIOR_END_DT2M);
        match &ps.tlvs[0] {
            bgp_packet::PrefixSidTlv::Srv6L2Service(svc) => {
                assert_eq!(svc.sids[0].sid, sid);
                assert_eq!(svc.sids[0].behavior, bgp_packet::SRV6_BEHAVIOR_END_DT2M);
            }
            other => panic!("expected SRv6 L2 Service TLV, got {other:?}"),
        }
    }

    #[test]
    fn shard_count_resolution_policy() {
        use super::resolve_shard_count;
        // C.4: the YANG `shards` leaf wins over the env var...
        assert_eq!(resolve_shard_count(Some(4), Some(8)), 4);
        // ...the env var is the fallback when the leaf is unset...
        assert_eq!(resolve_shard_count(None, Some(8)), 8);
        // ...and `1` (synchronous) is the default when neither is set.
        assert_eq!(resolve_shard_count(None, None), 1);
        // The chosen value is clamped to 1..=64 from either source.
        assert_eq!(resolve_shard_count(Some(100), None), 64);
        assert_eq!(resolve_shard_count(Some(0), None), 1);
        assert_eq!(resolve_shard_count(None, Some(0)), 1);
        assert_eq!(resolve_shard_count(None, Some(999)), 64);
    }

    #[test]
    fn dump_barrier_completes_on_last_ack() {
        // A2 step ① — the per-req_id barrier: N acks complete one dump,
        // summing the per-shard `sent` counts.
        let mut b = DumpBarrierV4::default();
        let req = b.start(7, 3, crate::bgp::route::EnheNextHop::Off); // peer ident 7, fanned to 3 shards
        assert!(b.ack(req, 10).is_none(), "1/3");
        assert!(b.ack(req, 5).is_none(), "2/3");
        let done = b.ack(req, 2).expect("3/3 completes");
        assert_eq!(done.ident, 7);
        assert_eq!(done.sent, 17); // 10 + 5 + 2 summed across shards
        assert!(b.ack(req, 1).is_none(), "ack after completion is ignored");
    }

    #[test]
    fn dump_barrier_tracks_concurrent_dumps_independently() {
        let mut b = DumpBarrierV4::default();
        let a = b.start(1, 2, crate::bgp::route::EnheNextHop::Off);
        let c = b.start(2, 2, crate::bgp::route::EnheNextHop::Off);
        assert_ne!(a, c, "req_ids are distinct");
        assert!(b.ack(a, 1).is_none());
        assert!(b.ack(c, 4).is_none());
        let done_c = b.ack(c, 6).expect("c completes");
        assert_eq!((done_c.ident, done_c.sent), (2, 10));
        let done_a = b.ack(a, 3).expect("a completes");
        assert_eq!((done_a.ident, done_a.sent), (1, 4));
    }

    #[test]
    fn dump_barrier_ignores_unknown_req_id() {
        let mut b = DumpBarrierV4::default();
        assert!(b.ack(999, 5).is_none());
    }

    /// `/clear/bgp/...` path → (AFI/SAFI filter, op) mapping, both the
    /// per-AFI containers and the AFI-less form (filter = None, meaning
    /// every AFI/SAFI). Pinned here because the vtyctl clear surface is
    /// garbage-tolerant: an unmapped path silently no-ops.
    #[test]
    fn clear_bgp_path_mapping() {
        use crate::bgp::peer::BgpClearOp;
        use bgp_packet::{Afi, Safi};

        let cases = [
            (
                "/clear/bgp/ipv4/neighbor",
                Some((Some((Afi::Ip, Safi::Unicast)), BgpClearOp::Hard)),
            ),
            (
                "/clear/bgp/ipv6/neighbor/soft",
                Some((Some((Afi::Ip6, Safi::Unicast)), BgpClearOp::SoftBoth)),
            ),
            (
                "/clear/bgp/vpnv4/neighbor/soft/in",
                Some((Some((Afi::Ip, Safi::MplsVpn)), BgpClearOp::SoftIn)),
            ),
            (
                "/clear/bgp/evpn/neighbor/soft/out",
                Some((Some((Afi::L2vpn, Safi::Evpn)), BgpClearOp::SoftOut)),
            ),
            ("/clear/bgp/neighbor", Some((None, BgpClearOp::Hard))),
            (
                "/clear/bgp/neighbor/soft",
                Some((None, BgpClearOp::SoftBoth)),
            ),
            (
                "/clear/bgp/neighbor/soft/in",
                Some((None, BgpClearOp::SoftIn)),
            ),
            (
                "/clear/bgp/neighbor/soft/out",
                Some((None, BgpClearOp::SoftOut)),
            ),
            ("/clear/bgp/bogus/neighbor", None),
            ("/clear/bgp/neighbor/bogus", None),
        ];
        for (path, want) in cases {
            assert_eq!(super::parse_clear_bgp_path(path), want, "path `{path}`");
        }
    }

    #[test]
    fn srv6_l3_service_prefix_sid_round_trips_to_end_dt46() {
        use bgp_packet::{AttrEmitter, ParseBe};
        use bytes::BytesMut;

        let sid: std::net::Ipv6Addr = "2001:db8:1:40::".parse().unwrap();
        let structure = crate::rib::SidStructure {
            lb_bits: 32,
            ln_bits: 16,
            fun_bits: 16,
            arg_bits: 0,
        };
        let ps = super::srv6_l3_service_prefix_sid(
            sid,
            Some(structure),
            bgp_packet::SRV6_BEHAVIOR_END_DT46,
        );

        // Emit the attribute body and parse it back; the SID + behavior
        // must survive so a remote PE reads End.DT46.
        let mut buf = BytesMut::new();
        ps.emit(&mut buf);
        let (_, parsed) = bgp_packet::PrefixSid::parse_be(&buf).expect("parse");
        let attr = bgp_packet::BgpAttr {
            prefix_sid: Some(parsed),
            ..Default::default()
        };
        assert_eq!(
            attr.srv6_l3_sid(),
            Some((sid, bgp_packet::SRV6_BEHAVIOR_END_DT46))
        );
    }

    /// The global IPv6 unicast origination path builds the Prefix-SID
    /// with End.DT6 (decap into the main table). Emit + parse it and
    /// assert `srv6_l3_sid()` — the exact accessor the encapsulation-type
    /// filter consults — reads back the SID with behavior End.DT6.
    #[test]
    fn srv6_l3_service_prefix_sid_round_trips_to_end_dt6() {
        use bgp_packet::{AttrEmitter, ParseBe};
        use bytes::BytesMut;

        let sid: std::net::Ipv6Addr = "2001:db8:1:41::".parse().unwrap();
        let structure = crate::rib::SidStructure {
            lb_bits: 32,
            ln_bits: 16,
            fun_bits: 16,
            arg_bits: 0,
        };
        let ps = super::srv6_l3_service_prefix_sid(
            sid,
            Some(structure),
            bgp_packet::SRV6_BEHAVIOR_END_DT6,
        );

        let mut buf = BytesMut::new();
        ps.emit(&mut buf);
        let (_, parsed) = bgp_packet::PrefixSid::parse_be(&buf).expect("parse");
        let attr = bgp_packet::BgpAttr {
            prefix_sid: Some(parsed),
            ..Default::default()
        };
        assert_eq!(
            attr.srv6_l3_sid(),
            Some((sid, bgp_packet::SRV6_BEHAVIOR_END_DT6))
        );
    }

    #[test]
    fn register_inserts_the_mapping() {
        let mut index: BTreeMap<IpAddr, String> = BTreeMap::new();
        peer_index_register(&mut index, "vrfA".to_string(), addr("192.0.2.1"));
        assert_eq!(index.get(&addr("192.0.2.1")), Some(&"vrfA".to_string()));
    }

    #[test]
    fn register_overrides_a_conflicting_owner() {
        // FRR-style "most recent wins" behaviour. A different
        // VRF claiming the same peer IP is a config error the
        // operator must fix, but we don't refuse the update.
        let mut index: BTreeMap<IpAddr, String> = BTreeMap::new();
        peer_index_register(&mut index, "vrfA".to_string(), addr("192.0.2.1"));
        peer_index_register(&mut index, "vrfB".to_string(), addr("192.0.2.1"));
        assert_eq!(index.get(&addr("192.0.2.1")), Some(&"vrfB".to_string()));
    }

    #[test]
    fn re_register_same_owner_is_idempotent() {
        let mut index: BTreeMap<IpAddr, String> = BTreeMap::new();
        peer_index_register(&mut index, "vrfA".to_string(), addr("192.0.2.1"));
        peer_index_register(&mut index, "vrfA".to_string(), addr("192.0.2.1"));
        assert_eq!(index.get(&addr("192.0.2.1")), Some(&"vrfA".to_string()));
        assert_eq!(index.len(), 1);
    }

    #[test]
    fn unregister_drops_the_owning_mapping() {
        let mut index: BTreeMap<IpAddr, String> = BTreeMap::new();
        peer_index_register(&mut index, "vrfA".to_string(), addr("192.0.2.1"));
        super::peer_index_unregister(&mut index, "vrfA", addr("192.0.2.1"));
        assert!(index.is_empty());
    }

    #[test]
    fn unregister_leaves_a_reclaimed_mapping_alone() {
        // A stale RemovePeer for vrfA must not clobber a fresh claim vrfB
        // made on the same address after a move.
        let mut index: BTreeMap<IpAddr, String> = BTreeMap::new();
        peer_index_register(&mut index, "vrfB".to_string(), addr("192.0.2.1"));
        super::peer_index_unregister(&mut index, "vrfA", addr("192.0.2.1"));
        assert_eq!(index.get(&addr("192.0.2.1")), Some(&"vrfB".to_string()));
    }

    /// `clear_learned_forwarding_attrs`: what a VRF route arrived with
    /// that only describes the PE it came from goes, everything else stays.
    mod clear_forwarding_attrs {
        use bgp_packet::{BgpAttr, ExtCommunity, ExtCommunityValue};

        use super::super::{clear_learned_forwarding_attrs, srv6_l3_service_prefix_sid};

        fn ec(high_type: u8, low_type: u8, val: [u8; 6]) -> ExtCommunityValue {
            ExtCommunityValue {
                high_type,
                low_type,
                val,
            }
        }

        #[test]
        fn drops_the_sid_encapsulation_and_router_mac_only() {
            let rt = ec(0x00, 0x02, [0xfd, 0xe8, 0, 0, 0, 100]);
            let color = ec(0x03, 0x0b, [0, 0, 0, 0, 0, 7]);
            let encap_vxlan = ec(0x03, 0x0c, [0, 0, 0, 0, 0, 8]);
            let rmac = ExtCommunityValue::router_mac([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]);
            let mut attr = BgpAttr {
                prefix_sid: Some(srv6_l3_service_prefix_sid(
                    "fc00:0:2:e000::".parse().unwrap(),
                    None,
                    bgp_packet::SRV6_BEHAVIOR_END_DT46,
                )),
                ecom: Some(ExtCommunity::from([
                    rt.clone(),
                    color.clone(),
                    encap_vxlan,
                    rmac,
                ])),
                ..Default::default()
            };
            clear_learned_forwarding_attrs(&mut attr);
            assert_eq!(attr.prefix_sid, None);
            assert_eq!(attr.ecom, Some(ExtCommunity::from([rt, color])));
        }

        #[test]
        fn an_emptied_community_list_is_dropped() {
            let mut attr = BgpAttr {
                ecom: Some(ExtCommunity::from([ExtCommunityValue::router_mac([
                    2, 0, 0, 0, 0, 1,
                ])])),
                ..Default::default()
            };
            clear_learned_forwarding_attrs(&mut attr);
            assert_eq!(attr, BgpAttr::default());
        }
    }

    /// Helper that takes a `BgpAttr` and tags it with one
    /// `ExtCommunity` per RT in the export set. Sub-type 0x02
    /// distinguishes RT from Route Origin (sub-type 0x03);
    /// `high_type` (0x00 for ASN, 0x01 for IPv4) is carried over
    /// from the matching `RouteDistinguisher`.
    mod tag_attr {
        use std::str::FromStr;

        use bgp_packet::{BgpAttr, RouteDistinguisher};

        use super::super::tag_attr_with_export_rts;

        fn rt(s: &str) -> RouteDistinguisher {
            RouteDistinguisher::from_str(s).unwrap()
        }

        #[test]
        fn empty_export_set_returns_attr_unchanged() {
            // No exports configured -> no ExtCommunity added.
            // Critical: tagging an empty set would otherwise
            // create an empty `Some(ExtCommunity::from([]))` and
            // upset the dedup pool's PartialEq.
            let attr = BgpAttr::default();
            let out = tag_attr_with_export_rts(attr.clone(), &Default::default());
            assert_eq!(out, attr);
        }

        #[test]
        fn single_rt_adds_one_extcom_with_subtype_2() {
            let mut rts = std::collections::BTreeSet::new();
            rts.insert(rt("65000:100"));

            let out = tag_attr_with_export_rts(BgpAttr::default(), &rts);
            let ecom = out.ecom.expect("ecom populated");
            assert_eq!(ecom.0.len(), 1);
            let entry = ecom.0.first().unwrap();
            // Two-byte ASN RD -> high_type 0x00.
            assert_eq!(entry.high_type, 0x00);
            assert_eq!(entry.low_type, 0x02, "RT sub-type per RFC 4360");
        }

        #[test]
        fn ipv4_rt_uses_high_type_1() {
            // The `From<RouteDistinguisher>` impl picks
            // `high_type = 0x01` for IPv4-shaped RDs; the
            // tagging helper must preserve that.
            let mut rts = std::collections::BTreeSet::new();
            rts.insert(rt("192.0.2.1:100"));

            let out = tag_attr_with_export_rts(BgpAttr::default(), &rts);
            let ecom = out.ecom.expect("ecom populated");
            assert_eq!(ecom.0.len(), 1);
            let entry = ecom.0.first().unwrap();
            assert_eq!(entry.high_type, 0x01);
            assert_eq!(entry.low_type, 0x02);
        }

        #[test]
        fn multiple_rts_yield_one_extcom_per_rt() {
            let mut rts = std::collections::BTreeSet::new();
            rts.insert(rt("65000:1"));
            rts.insert(rt("65000:2"));
            rts.insert(rt("65001:3"));

            let out = tag_attr_with_export_rts(BgpAttr::default(), &rts);
            let ecom = out.ecom.expect("ecom populated");
            assert_eq!(ecom.0.len(), 3);
            for entry in &ecom.0 {
                assert_eq!(entry.low_type, 0x02);
            }
        }

        #[test]
        fn pre_existing_ecom_is_preserved() {
            // Caller-attached extcomms (colour, etc.) MUST NOT be
            // dropped by the RT tag — append, don't replace.
            let mut attr = BgpAttr::default();
            let preexisting = bgp_packet::ExtCommunityValue::from_color(0, 100);
            attr.ecom = Some(bgp_packet::ExtCommunity::from([preexisting.clone()]));

            let mut rts = std::collections::BTreeSet::new();
            rts.insert(rt("65000:1"));

            let out = tag_attr_with_export_rts(attr, &rts);
            let ecom = out.ecom.expect("ecom populated");
            assert_eq!(ecom.0.len(), 2, "colour + RT");
            assert!(ecom.0.contains(&preexisting), "colour preserved");
            assert!(
                ecom.0.iter().any(|v| v.low_type == 0x02),
                "RT added alongside"
            );
        }
    }

    /// `matching_import_vrfs` walks `rib_known_vrfs` and returns
    /// every VRF whose `import_rts_v4` intersects the route's RT
    /// ext-communities.
    mod matching_import_vrfs_tests {
        use crate::bgp::vrf::ImportSource;
        use std::collections::{BTreeMap, BTreeSet};
        use std::str::FromStr;

        use bgp_packet::{ExtCommunity, ExtCommunityValue, RouteDistinguisher};

        use super::super::{
            RibKnownVrf, import_targets, import_targets_v6, matching_import_vrfs,
            matching_import_vrfs_mup, matching_import_vrfs_v6, mup_dispatch_targets,
        };

        fn rt(s: &str) -> RouteDistinguisher {
            RouteDistinguisher::from_str(s).unwrap()
        }

        fn rt_extcom(rt_str: &str) -> ExtCommunityValue {
            let mut v: ExtCommunityValue = rt(rt_str).into();
            v.low_type = 0x02;
            v
        }

        fn vrf_with_imports(rts: &[&str]) -> RibKnownVrf {
            let mut import_rts_v4 = BTreeSet::new();
            for s in rts {
                import_rts_v4.insert(rt(s));
            }
            RibKnownVrf {
                table_id: 100,
                ifindex: 1,
                import_rts_v4,
                export_rts_v4: BTreeSet::new(),
                import_rts_v6: BTreeSet::new(),
                export_rts_v6: BTreeSet::new(),
                mup_import_rts: BTreeSet::new(),
                mup_export_rts: BTreeSet::new(),
                evpn_import_rts: BTreeSet::new(),
                evpn_export_rts: BTreeSet::new(),
                inter_as_hybrid: false,
                going: false,
            }
        }

        fn vrf_with_imports_v6(rts: &[&str]) -> RibKnownVrf {
            let mut import_rts_v6 = BTreeSet::new();
            for s in rts {
                import_rts_v6.insert(rt(s));
            }
            RibKnownVrf {
                table_id: 100,
                ifindex: 1,
                import_rts_v4: BTreeSet::new(),
                export_rts_v4: BTreeSet::new(),
                import_rts_v6,
                export_rts_v6: BTreeSet::new(),
                mup_import_rts: BTreeSet::new(),
                mup_export_rts: BTreeSet::new(),
                evpn_import_rts: BTreeSet::new(),
                evpn_export_rts: BTreeSet::new(),
                inter_as_hybrid: false,
                going: false,
            }
        }

        #[test]
        fn no_ecom_attr_matches_no_vrf() {
            // A VPNv4 route with no RT ext-communities can't be
            // imported anywhere.
            let mut index = BTreeMap::new();
            index.insert("v1".to_string(), vrf_with_imports(&["65000:1"]));
            assert!(matching_import_vrfs(&index, ImportSource::Vpn, &None).is_empty());
        }

        #[test]
        fn empty_ecom_attr_matches_no_vrf() {
            let mut index = BTreeMap::new();
            index.insert("v1".to_string(), vrf_with_imports(&["65000:1"]));
            let ecom = Some(ExtCommunity::default());
            assert!(matching_import_vrfs(&index, ImportSource::Vpn, &ecom).is_empty());
        }

        #[test]
        fn rt_matches_single_importing_vrf() {
            let mut index = BTreeMap::new();
            index.insert("v1".to_string(), vrf_with_imports(&["65000:1"]));
            index.insert("v2".to_string(), vrf_with_imports(&["65000:2"]));
            let ecom = Some(ExtCommunity::from([rt_extcom("65000:1")]));
            assert_eq!(
                matching_import_vrfs(&index, ImportSource::Vpn, &ecom),
                vec!["v1".to_string()]
            );
        }

        #[test]
        fn rt_matches_multiple_importing_vrfs() {
            // Two VRFs both import RT 65000:99. A route with that
            // RT should be delivered to both. Order follows
            // BTreeMap key iteration (sorted by name) — caller
            // doesn't depend on order but the test pins it for
            // determinism.
            let mut index = BTreeMap::new();
            index.insert("v1".to_string(), vrf_with_imports(&["65000:99"]));
            index.insert("v2".to_string(), vrf_with_imports(&["65000:99"]));
            let ecom = Some(ExtCommunity::from([rt_extcom("65000:99")]));
            let mut got = matching_import_vrfs(&index, ImportSource::Vpn, &ecom);
            got.sort();
            assert_eq!(got, vec!["v1".to_string(), "v2".to_string()]);
        }

        #[test]
        fn import_targets_skips_originating_vrf() {
            // `rt both 1:1`: a route exported by v1 carries RT
            // 65000:1, and v1 also imports 65000:1. On the
            // local-leak path the originating VRF (v1) must be
            // excluded so it doesn't re-import what it exported,
            // while a sibling (v2) that imports the same RT still
            // gets it.
            let mut index = BTreeMap::new();
            index.insert("v1".to_string(), vrf_with_imports(&["65000:1"]));
            index.insert("v2".to_string(), vrf_with_imports(&["65000:1"]));
            let ecom = Some(ExtCommunity::from([rt_extcom("65000:1")]));

            let mut got = import_targets(&index, ImportSource::Vpn, &ecom, Some("v1"));
            got.sort();
            assert_eq!(got, vec!["v2".to_string()]);
        }

        #[test]
        fn import_targets_none_skip_keeps_all_matches() {
            // The remote-VPNv4 ingress path passes `skip_vrf: None`
            // — no originating local VRF — so every matching VRF is
            // a target, identical to `matching_import_vrfs`.
            let mut index = BTreeMap::new();
            index.insert("v1".to_string(), vrf_with_imports(&["65000:1"]));
            index.insert("v2".to_string(), vrf_with_imports(&["65000:1"]));
            let ecom = Some(ExtCommunity::from([rt_extcom("65000:1")]));

            let mut got = import_targets(&index, ImportSource::Vpn, &ecom, None);
            got.sort();
            assert_eq!(got, vec!["v1".to_string(), "v2".to_string()]);
        }

        fn vrf_with_mup_imports(rts: &[&str]) -> RibKnownVrf {
            let mut mup_import_rts = BTreeSet::new();
            for s in rts {
                mup_import_rts.insert(rt(s));
            }
            RibKnownVrf {
                table_id: 100,
                ifindex: 1,
                import_rts_v4: BTreeSet::new(),
                export_rts_v4: BTreeSet::new(),
                import_rts_v6: BTreeSet::new(),
                export_rts_v6: BTreeSet::new(),
                mup_import_rts,
                mup_export_rts: BTreeSet::new(),
                evpn_import_rts: BTreeSet::new(),
                evpn_export_rts: BTreeSet::new(),
                inter_as_hybrid: false,
                going: false,
            }
        }

        #[test]
        fn mup_rt_matches_mup_importing_vrf() {
            // A peer-learned MUP route carrying RT 65501:10 is mirrored
            // into the VRF whose `mup import` set contains it.
            let mut index = BTreeMap::new();
            index.insert("N3".to_string(), vrf_with_mup_imports(&["65501:10"]));
            index.insert("N4".to_string(), vrf_with_mup_imports(&["65501:20"]));
            let ecom = Some(ExtCommunity::from([rt_extcom("65501:10")]));
            assert_eq!(
                matching_import_vrfs_mup(&index, &ecom),
                vec!["N3".to_string()]
            );
        }

        #[test]
        fn mup_ignores_v4_import_rts() {
            // The MUP fan-out keys on `mup_import_rts` only: a VRF that
            // imports the same RT for VPNv4 unicast (but not MUP) must
            // not receive the MUP route.
            let mut index = BTreeMap::new();
            index.insert("v1".to_string(), vrf_with_imports(&["65501:10"]));
            let ecom = Some(ExtCommunity::from([rt_extcom("65501:10")]));
            assert!(matching_import_vrfs_mup(&index, &ecom).is_empty());
        }

        #[test]
        fn mup_no_ecom_matches_no_vrf() {
            let mut index = BTreeMap::new();
            index.insert("N3".to_string(), vrf_with_mup_imports(&["65501:10"]));
            assert!(matching_import_vrfs_mup(&index, &None).is_empty());
        }

        #[test]
        fn mup_dispatch_includes_origin_vrf_without_rt() {
            // A locally-originated MUP route whose VRF has NO matching
            // import RT (and the route carries no RTs at all) is still
            // mirrored into its originating VRF, so `show bgp vrf <name>
            // mup` shows it with no import/export configured.
            let mut index = BTreeMap::new();
            index.insert("N6".to_string(), vrf_with_mup_imports(&[]));
            assert_eq!(
                mup_dispatch_targets(&index, &None, Some("N6")),
                vec!["N6".to_string()]
            );
        }

        #[test]
        fn mup_dispatch_origin_not_duplicated_when_rt_also_matches() {
            // When the originating VRF also imports the route's own RT, it
            // is a target exactly once (not via both the RT match and the
            // RD origin).
            let mut index = BTreeMap::new();
            index.insert("N6".to_string(), vrf_with_mup_imports(&["65501:10"]));
            let ecom = Some(ExtCommunity::from([rt_extcom("65501:10")]));
            assert_eq!(
                mup_dispatch_targets(&index, &ecom, Some("N6")),
                vec!["N6".to_string()]
            );
        }

        #[test]
        fn mup_dispatch_origin_plus_cross_vrf_rt_import() {
            // The cross-VRF case: N6 originates a route (RD origin),
            // and a sibling N3 imports the route's RT. Both are targets —
            // N6 by RD origin, N3 by RT import.
            let mut index = BTreeMap::new();
            index.insert("N3".to_string(), vrf_with_mup_imports(&["65501:10"]));
            index.insert("N6".to_string(), vrf_with_mup_imports(&[]));
            let ecom = Some(ExtCommunity::from([rt_extcom("65501:10")]));
            let mut got = mup_dispatch_targets(&index, &ecom, Some("N6"));
            got.sort();
            assert_eq!(got, vec!["N3".to_string(), "N6".to_string()]);
        }

        #[test]
        fn mup_dispatch_no_origin_is_rt_only() {
            // The receive path passes `origin = None` → pure RT import,
            // identical to `matching_import_vrfs_mup`.
            let mut index = BTreeMap::new();
            index.insert("N3".to_string(), vrf_with_mup_imports(&["65501:10"]));
            index.insert("N6".to_string(), vrf_with_mup_imports(&[]));
            let ecom = Some(ExtCommunity::from([rt_extcom("65501:10")]));
            assert_eq!(
                mup_dispatch_targets(&index, &ecom, None),
                vec!["N3".to_string()]
            );
        }

        #[test]
        fn mup_segment_catalog_requires_kernel_table_and_correlatable_id() {
            use crate::bgp::inst::mup_segment_catalog_from;
            use crate::bgp::vrf_config::{BgpVrfConfig, BgpVrfMobileUplane, MupSegmentMode};
            fn vrf_cfg(mobile_uplane: BgpVrfMobileUplane) -> BgpVrfConfig {
                BgpVrfConfig {
                    mobile_uplane,
                    ..Default::default()
                }
            }
            fn known(table_id: u32) -> RibKnownVrf {
                RibKnownVrf {
                    table_id,
                    ..Default::default()
                }
            }
            let mut vrfs = BTreeMap::new();
            vrfs.insert(
                "N3".to_string(),
                vrf_cfg(BgpVrfMobileUplane {
                    segment: Some(MupSegmentMode::Interwork),
                    interwork_prefix: Some("10.0.1.0/24".parse().unwrap()),
                    ..Default::default()
                }),
            );
            vrfs.insert(
                "N6".to_string(),
                vrf_cfg(BgpVrfMobileUplane {
                    segment: Some(MupSegmentMode::Direct),
                    mup_ext_comm: Some("1:6".parse().unwrap()),
                    ..Default::default()
                }),
            );
            // Direct without a Direct-segment id: uncorrelatable → skipped.
            vrfs.insert(
                "N7".to_string(),
                vrf_cfg(BgpVrfMobileUplane {
                    segment: Some(MupSegmentMode::Direct),
                    ..Default::default()
                }),
            );
            // Interwork whose kernel table hasn't arrived: skipped until
            // `VrfAdd` lands and the catalog is rebuilt.
            vrfs.insert(
                "N8".to_string(),
                vrf_cfg(BgpVrfMobileUplane {
                    segment: Some(MupSegmentMode::Interwork),
                    ..Default::default()
                }),
            );
            // No segment declared at all.
            vrfs.insert("N9".to_string(), BgpVrfConfig::default());

            let mut kn = BTreeMap::new();
            kn.insert("N3".to_string(), known(7));
            kn.insert("N6".to_string(), known(9));
            kn.insert("N7".to_string(), known(11));
            kn.insert("N9".to_string(), known(13));

            let cat = mup_segment_catalog_from(&vrfs, &kn);
            assert_eq!(
                cat.gtp_context_of("N3"),
                Some(7),
                "self-context interwork: the declaring VRF's own table"
            );
            assert_eq!(
                cat.gtp_context_of("N8"),
                None,
                "no kernel table yet → not cataloged"
            );
            assert_eq!(
                cat.gtp_context_of("N6"),
                None,
                "a direct segment is not interwork"
            );
            let seg: bgp_packet::RouteDistinguisher = "1:6".parse().unwrap();
            assert_eq!(cat.direct_table(&seg.val), Some(9));
            assert_eq!(cat.direct.len(), 1, "the id-less direct segment is skipped");
            assert_eq!(cat.interwork.len(), 1);
            assert_eq!(
                cat.interwork[0].prefix,
                Some("10.0.1.0/24".parse().unwrap())
            );
        }

        #[test]
        fn mup_segment_catalog_lookup_ni_overrides_the_gtp_context() {
            use crate::bgp::inst::mup_segment_catalog_from;
            use crate::bgp::vrf_config::{BgpVrfConfig, BgpVrfMobileUplane, MupSegmentMode};
            fn vrf_cfg(mobile_uplane: BgpVrfMobileUplane) -> BgpVrfConfig {
                BgpVrfConfig {
                    mobile_uplane,
                    ..Default::default()
                }
            }
            fn known(table_id: u32) -> RibKnownVrf {
                RibKnownVrf {
                    table_id,
                    ..Default::default()
                }
            }
            // The split/GTP-gateway shape: the service VRF declares the
            // interwork association, naming N3 as the GTP-side context.
            let mut vrfs = BTreeMap::new();
            vrfs.insert(
                "mobile".to_string(),
                vrf_cfg(BgpVrfMobileUplane {
                    segment: Some(MupSegmentMode::Interwork),
                    interwork_prefix: Some("10.0.12.0/24".parse().unwrap()),
                    interwork_lookup_ni: Some("N3".to_string()),
                    ..Default::default()
                }),
            );
            // A second declarer whose named context has no kernel table yet.
            vrfs.insert(
                "early".to_string(),
                vrf_cfg(BgpVrfMobileUplane {
                    segment: Some(MupSegmentMode::Interwork),
                    interwork_lookup_ni: Some("missing".to_string()),
                    ..Default::default()
                }),
            );
            let mut kn = BTreeMap::new();
            kn.insert("mobile".to_string(), known(2));
            kn.insert("early".to_string(), known(4));
            kn.insert("N3".to_string(), known(1));

            let cat = mup_segment_catalog_from(&vrfs, &kn);
            assert_eq!(
                cat.gtp_context_of("mobile"),
                Some(1),
                "lookup-network-instance overrides the context to N3's table"
            );
            assert_eq!(
                cat.interwork[0].prefix,
                Some("10.0.12.0/24".parse().unwrap()),
                "the prefix still resolves downlink endpoints — into table 1"
            );
            assert_eq!(
                cat.gtp_context_of("early"),
                None,
                "a named context without a kernel table is not cataloged yet"
            );
        }

        #[test]
        fn non_rt_extcomm_does_not_count_as_rt() {
            // An ext-community with low_type != 0x02 (e.g.
            // Route-Origin sub-type 0x03) must not be treated as
            // an RT — even if its 6-octet value happens to match
            // a configured RT.
            let mut origin: ExtCommunityValue = rt("65000:1").into();
            origin.low_type = 0x03;
            let mut index = BTreeMap::new();
            index.insert("v1".to_string(), vrf_with_imports(&["65000:1"]));
            let ecom = Some(ExtCommunity::from([origin]));
            assert!(matching_import_vrfs(&index, ImportSource::Vpn, &ecom).is_empty());
        }

        #[test]
        fn v6_matching_uses_import_rts_v6() {
            // The v6 matcher consults `import_rts_v6`, independent of
            // the v4 set: a route with RT 65000:9 matches the VRF that
            // imports it under v6, not one that imports it under v4.
            let mut index = BTreeMap::new();
            index.insert("v4only".to_string(), vrf_with_imports(&["65000:9"]));
            index.insert("v6only".to_string(), vrf_with_imports_v6(&["65000:9"]));
            let ecom = Some(ExtCommunity::from([rt_extcom("65000:9")]));

            assert_eq!(
                matching_import_vrfs_v6(&index, ImportSource::Vpn, &ecom),
                vec!["v6only".to_string()]
            );
            // And the v4 matcher sees only the v4-importing VRF.
            assert_eq!(
                matching_import_vrfs(&index, ImportSource::Vpn, &ecom),
                vec!["v4only".to_string()]
            );
        }

        #[test]
        fn import_targets_v6_skips_originating_vrf() {
            // `rt both 1:1` on the v6 AF: the originating VRF is
            // excluded on the local-leak path; a sibling that imports
            // the same v6 RT still gets it.
            let mut index = BTreeMap::new();
            index.insert("v1".to_string(), vrf_with_imports_v6(&["65000:1"]));
            index.insert("v2".to_string(), vrf_with_imports_v6(&["65000:1"]));
            let ecom = Some(ExtCommunity::from([rt_extcom("65000:1")]));

            let mut got = import_targets_v6(&index, ImportSource::Vpn, &ecom, Some("v1"));
            got.sort();
            assert_eq!(got, vec!["v2".to_string()]);
        }
    }
}

#[cfg(test)]
#[path = "tests/addpath_announce_first.rs"]
mod addpath_announce_first_tests;

#[cfg(test)]
#[path = "tests/addpath_llgr_shared_queue.rs"]
mod addpath_llgr_shared_queue_tests;

#[cfg(test)]
#[path = "tests/addpath_local_routes.rs"]
mod addpath_local_routes_tests;

#[cfg(test)]
#[path = "tests/hybrid_ibgp.rs"]
mod hybrid_ibgp_tests;

#[cfg(test)]
#[path = "tests/addpath_nht_review.rs"]
mod addpath_nht_review_tests;

#[cfg(test)]
#[path = "tests/network_wait.rs"]
mod network_wait_tests;

#[cfg(test)]
#[path = "tests/nht_self_resolve.rs"]
mod nht_self_resolve_tests;

#[cfg(test)]
#[path = "tests/igp_metric.rs"]
mod igp_metric_tests;

#[cfg(test)]
#[path = "tests/plain_shared_queue.rs"]
mod plain_shared_queue_tests;

#[cfg(test)]
#[path = "tests/srv6_service_argument.rs"]
mod srv6_service_argument_tests;

#[cfg(test)]
#[path = "tests/local_vrf.rs"]
mod local_vrf_tests;

#[cfg(test)]
#[path = "tests/gateway_pe.rs"]
mod gateway_pe_tests;
#[cfg(test)]
#[path = "tests/vrf_srv6_function.rs"]
mod vrf_srv6_function_tests;

#[cfg(test)]
#[path = "tests/vrf_rt_change_review.rs"]
mod vrf_rt_change_review_tests;

#[cfg(test)]
#[path = "tests/vrf_task_restart.rs"]
mod vrf_task_restart_tests;

#[cfg(test)]
#[path = "tests/rtc_mid_session_review.rs"]
mod rtc_mid_session_review_tests;

#[cfg(test)]
#[path = "tests/router_id_change_review.rs"]
mod router_id_change_review_tests;

#[cfg(test)]
#[path = "tests/system_hostname.rs"]
mod system_hostname_tests;

#[cfg(test)]
#[path = "tests/pet_sync_review.rs"]
mod pet_sync_review_tests;

#[cfg(test)]
#[path = "tests/fs_srp_egress_review.rs"]
mod fs_srp_egress_review_tests;

#[cfg(test)]
#[path = "tests/enhe_link_local_review.rs"]
mod enhe_link_local_review_tests;

#[cfg(test)]
#[path = "tests/show_nexthop.rs"]
mod show_nexthop_tests;

#[cfg(test)]
#[path = "tests/fib_pending_dump_review.rs"]
mod fib_pending_dump_review_tests;

#[cfg(test)]
#[path = "tests/local_withdraw_noop.rs"]
pub(super) mod local_withdraw_noop_tests;

#[cfg(test)]
#[path = "tests/adj_out_one_path.rs"]
mod adj_out_one_path_tests;

#[cfg(test)]
#[path = "tests/redist_pool.rs"]
mod redist_pool_tests;

#[cfg(test)]
#[path = "tests/dump_v4_afi.rs"]
mod dump_v4_afi_tests;

#[cfg(test)]
#[path = "tests/v4_receive_afi.rs"]
mod v4_receive_afi_tests;

#[cfg(test)]
#[path = "tests/multipath_pool.rs"]
mod multipath_pool_tests;

#[cfg(test)]
#[path = "tests/rpki.rs"]
mod rpki_tests;

#[cfg(test)]
#[path = "tests/enhe_pool.rs"]
mod enhe_pool_tests;

#[cfg(test)]
#[path = "tests/v6_link_local_pin.rs"]
mod v6_link_local_pin_tests;

#[cfg(test)]
#[path = "tests/soft_in_vpn.rs"]
mod soft_in_vpn_tests;
#[cfg(test)]
#[path = "tests/vpn_import_next_hop.rs"]
mod vpn_import_next_hop_tests;

#[cfg(test)]
#[path = "tests/vpn_link_local.rs"]
mod vpn_link_local_tests;

#[cfg(test)]
#[path = "tests/replica_flags.rs"]
mod replica_flags_tests;

#[cfg(test)]
#[path = "tests/multipath_resync.rs"]
mod multipath_resync_tests;

#[cfg(test)]
#[path = "tests/max_prefix_teardown_review.rs"]
mod max_prefix_teardown_review_tests;

#[cfg(test)]
#[path = "tests/srv6_transposition.rs"]
mod srv6_transposition_tests;
