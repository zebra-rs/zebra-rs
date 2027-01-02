//! Message types crossing the boundary between the global
//! `Bgp` task and a per-VRF [`BgpVrf`] task.
//!
//! - [`BgpVrfMsg`] travels global → VRF. It carries handoffs from
//!   the global passive-accept dispatcher, incremental CE-peer
//!   add/remove/reconfigure (the neighbor edits the global side
//!   resolves and ships rather than respawning the task), VPNv4/v6
//!   import deliveries from the global Loc-RIB, and the `Shutdown`
//!   signal that ends the VRF task's event loop.
//! - [`BgpGlobalMsg`] travels VRF → global. It carries the
//!   inverse: best-path exports the global task should re-emit as
//!   VPNv4/v6, peer registration so the global accept dispatcher
//!   knows which VRF to forward a given source IP to, and the
//!   matching withdraw/unregister events.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use tokio::net::TcpStream;

use bgp_packet::{AfiSafi, BgpAttr, RouteDistinguisher};

use crate::bgp::neighbor_group::InheritableKnobs;
use crate::bgp::peer::PeerConfig;
use crate::bgp::vrf_config::VrfPolicyRef;
use crate::rib::nht::ResolvedNexthop;

/// Which global table an imported VRF route came from. One origin RD can
/// carry the same prefix both as VPNv4/v6 and as an EVPN Type-5 (zebra-rs
/// itself exports both under the VRF's RD), and the two change on separate
/// events, so the VRF keeps them as separate candidates: withdrawing one
/// leaves the other in place.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ImportSource {
    /// An EVPN Type-5 (IP Prefix) route.
    Evpn,
    /// A VPNv4 or VPNv6 route.
    Vpn,
}

/// The global tables a VRF's export goes to: both, as a rule, or one of
/// them for a gateway PE, which sends what it imported from one side to
/// the other alone. The table it does not name is left as it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportTo {
    Both,
    /// The VPNv4 or VPNv6 table.
    Vpn,
    /// The EVPN table, as a Type-5, when the VRF advertises them.
    Evpn,
    /// The EVPN table, for a selected local import: see
    /// [`BgpGlobalMsg::LocalType5`].
    LocalEvpn,
}

impl ExportTo {
    /// The tables both name, or `None` when there is none.
    pub fn and(self, other: Self) -> Option<Self> {
        match (self, other) {
            (Self::Both, to) | (to, Self::Both) => Some(to),
            (Self::LocalEvpn, Self::Evpn) | (Self::Evpn, Self::LocalEvpn) => Some(Self::LocalEvpn),
            (a, b) => (a == b).then_some(a),
        }
    }

    pub fn vpn(self) -> bool {
        matches!(self, Self::Both | Self::Vpn)
    }

    pub fn evpn(self) -> bool {
        self != Self::Vpn
    }
}

/// A path that a VRF has for the EVPN table.
#[derive(Debug, Clone)]
pub struct Type5Path {
    pub attr: BgpAttr,
    /// As in [`BgpGlobalMsg::Export`].
    pub via_ibgp: bool,
}

/// A locally exported VPN winner can hide a received path under the
/// same RD. Carry both atomically, so a replacement clears an old backup.
#[derive(Debug)]
pub enum ImportOrigin {
    Received,
    Sibling(Option<Box<ReceivedVpn>>),
}

#[derive(Debug)]
pub struct ReceivedVpn {
    pub via_ibgp: bool,
    pub attr: BgpAttr,
    pub label: u32,
    pub transport: Vec<ResolvedNexthop>,
}

/// Message from the global `Bgp` task to a per-VRF [`BgpVrf`]
/// task. The receiver lives on `BgpVrf::global_rx`.
#[derive(Debug)]
pub enum BgpVrfMsg {
    /// Re-evaluate unicast selection after a global MED policy edit.
    ReselectMed(crate::bgp::route::MedPolicy),
    /// The VPN winner is a sibling whose RTs do not match. Withdraw
    /// any ordinary import and retain only the matching received path.
    PublicationOnly {
        rd: RouteDistinguisher,
        prefix: ipnet::IpNet,
        received: Box<ReceivedVpn>,
    },
    LocalWatch {
        family: super::local::Family,
        generation: Option<u64>,
    },
    LocalImport {
        source: String,
        prefix: ipnet::IpNet,
        path: Option<std::sync::Arc<super::local::LocalPath>>,
    },
    /// Inbound TCP connection accepted on `:179` whose source IP
    /// matches a peer configured in this VRF. The global accept
    /// dispatcher hands the stream off here; `process_global_msg`
    /// drives it through the per-VRF passive-accept FSM path
    /// (`peer::handle_peer_connection` against the VRF's own peers).
    Accept(TcpStream, SocketAddr),

    /// Add a CE peer to a running VRF task (`router bgp vrf <name>
    /// neighbor <addr>` created *after* the VRF task spawned). The
    /// global side computes the neighbor add/remove diff at `CommitEnd`
    /// (`compute_vrf_neighbor_diff`) and resolves the peer's config
    /// against `Bgp::neighbor_groups` there (the VRF task holds no group
    /// map), shipping already-resolved values: `remote_as`, the fully
    /// resolved [`PeerConfig`] (its `mp` family set and per-family
    /// `next_hop_self` filled), the resolved [`InheritableKnobs`], and the
    /// staged policy / prefix-set references. The handler builds the peer
    /// with `insert_started_peer`, mirroring the spawn-time materialize —
    /// the same primitive, so a peer added at runtime is built identically
    /// to one present at spawn. `config` / `knobs` are boxed to keep the
    /// enum small. The global side also emits
    /// [`BgpGlobalMsg::RegisterPeer`] so the accept dispatcher routes
    /// inbound connects from this IP here.
    AddPeer {
        addr: IpAddr,
        remote_as: u32,
        config: Box<PeerConfig>,
        knobs: Box<InheritableKnobs>,
        policy_refs: BTreeMap<(AfiSafi, VrfPolicyRef), String>,
    },

    /// Remove a CE peer from a running VRF task (`neighbor <addr>`
    /// deleted). Mirrors the global `remove_peer_full`: `route_clean`
    /// withdraws the peer's routes, `update_group::detach` drops its
    /// update-group membership, then the peer leaves `peers`. The global
    /// side pairs this with [`BgpGlobalMsg::UnregisterPeer`] so the
    /// accept dispatcher stops routing this IP here.
    RemovePeer { addr: IpAddr },

    /// Reconfigure an existing CE peer on a running VRF task (a leaf under
    /// `neighbor <addr>` changed). Carries the same already-resolved
    /// values as [`Self::AddPeer`]. The handler applies the new config to
    /// the running peer and bounces it (`Event::Stop`) only when the
    /// change requires re-OPEN (the negotiated family set changed via the
    /// resolved session knobs) and the session is Established; otherwise
    /// it swaps the config live (timers / description / next-hop-self take
    /// effect on the next advertisement). `config` / `knobs` are boxed to
    /// keep the enum small.
    ReconfigurePeer {
        addr: IpAddr,
        remote_as: u32,
        config: Box<PeerConfig>,
        knobs: Box<InheritableKnobs>,
        policy_refs: BTreeMap<(AfiSafi, VrfPolicyRef), String>,
    },

    /// VPNv4 (or IPv4 EVPN Type-5, per `source`) best-path import. The
    /// global Loc-RIB resolved a route whose RT list intersects this
    /// VRF's `import_rts_v4`; the per-VRF task strips the RD and
    /// inserts the route into its own IPv4 unicast Loc-RIB, as the
    /// candidate of its `(rd, source)`. `attr` travels by value so the
    /// per-VRF task can re-intern into its own `BgpAttrStore`
    /// without locking; `label` is the per-VRF MPLS label the
    /// originator advertised.
    ImportV4 {
        origin: ImportOrigin,
        rd: RouteDistinguisher,
        source: ImportSource,
        prefix: ipnet::Ipv4Net,
        attr: BgpAttr,
        label: u32,
        /// Resolved transport egress(es) for the remote PE next-hop,
        /// from the global NHT cache. The per-VRF task pushes the VPN
        /// service `label` (inner) plus each egress's transport labels
        /// (outer) and installs the result into the VRF FIB. Empty for
        /// a label-less / unresolved transport (no FIB install).
        transport: Vec<ResolvedNexthop>,
        /// An iBGP peer sent the route ([`BgpRib::learned_from_ibgp`]).
        ///
        /// [`BgpRib::learned_from_ibgp`]: crate::bgp::route::BgpRib::learned_from_ibgp
        via_ibgp: bool,
    },

    /// Withdraw a previously-imported route. RD and source identify
    /// the origin row; the per-VRF task locates the matching imported
    /// path and runs best-path withdraw.
    WithdrawImport {
        rd: RouteDistinguisher,
        source: ImportSource,
        prefix: ipnet::Ipv4Net,
    },

    /// A MUP (SAFI 85) best-path the global Loc-RIB selected whose route
    /// targets match this VRF's `mup_import_rts` (RT-import, dispatched via
    /// [`super::inst::dispatch_mup`]). The per-VRF task imports it
    /// authoritatively into its own per-RD MUP Loc-RIB and best-paths it, so
    /// `show bgp vrf <name> mup` (which the manager redirects into this task)
    /// renders the VRF's imported MUP routes. The global `Bgp` instance
    /// remains the BGP-peer advertiser (MUP has no CE peers); the per-VRF
    /// task owns only the control-plane RIB — no re-advertise, no FIB yet.
    MupUpdate {
        rd: RouteDistinguisher,
        prefix: bgp_packet::MupPrefix,
        rib: crate::bgp::route::BgpRib,
        /// Resolved underlay transport for the route's next-hop, when the
        /// global instance has NHT-resolved it (currently only populated
        /// for a received DSD, whose next-hop the ST2→DSD encap install
        /// resolves through). Empty for locally-originated routes and for
        /// route types the install doesn't steer. Mirrors `ImportV4`'s
        /// `transport`.
        transport: Vec<ResolvedNexthop>,
        /// Resolved v4 underlay transport for a Type-1 ST route's GTP endpoint
        /// (gNB), when the global instance has NHT-resolved it
        /// (register-then-gate on `st1.endpoint`). Consumed by the `dataplane
        /// gtp` downlink reconcile to fill the cradle `GTP4.E` encap nexthop's
        /// underlay gateway/oif. Empty for non-ST1 routes and unresolved
        /// endpoints.
        endpoint_transport: Vec<ResolvedNexthop>,
    },
    /// Withdraw a previously-imported MUP route (the global RIB no longer has
    /// a selected path for it). Flooded to every VRF; the per-VRF removal is
    /// idempotent for a VRF that never imported the prefix.
    MupWithdraw {
        rd: RouteDistinguisher,
        prefix: bgp_packet::MupPrefix,
    },

    /// Originate the controller Session-Transformed (ST1/ST2) routes in this
    /// VRF (VRF-first MUP origination). The global task correlates a PFCP
    /// session's Network Instance to the matching VRF(s) and forwards the
    /// session here with every matched direction binding (st1=Encapsulation /
    /// st2=Decapsulation, each with its optional st2 Direct-segment
    /// ext-comm) — one message per (VRF, session) carrying the VRF's full
    /// desired direction set. A VRF binding both directions (single-N6 UPF,
    /// issue #1947) builds both the T1ST and the T2ST here; the classic
    /// two-VRF split gets one binding each. The per-VRF task builds the
    /// **RD-free** ST NLRIs and emits [`BgpGlobalMsg::MupExport`]; the global
    /// export handler applies the RD, export route-targets and controller
    /// next-hop. A repeat for a known seid (PFCP Modification) reconciles
    /// against the prior exports: an unchanged NLRI key re-exports in place —
    /// an ST1 keys on RD+Prefix alone, so a handover's new TEID/QFI/endpoint
    /// replaces without a withdraw — and only a prior export whose key is no
    /// longer built (changed key, or its direction unbound since) is
    /// withdrawn explicitly.
    MupOriginate {
        session: crate::mup_c::session::MupSession,
        bindings: Vec<(
            crate::bgp::vrf_config::MupSrv6Direction,
            Option<RouteDistinguisher>,
        )>,
    },

    /// Withdraw every ST route this VRF originated for `seid` (PFCP Session
    /// Deletion or association teardown; a Modification instead replaces via
    /// [`Self::MupOriginate`]). Broadcast to every VRF; the per-VRF removal
    /// is idempotent for a VRF that never originated for this session.
    MupWithdrawOriginate { seid: u64 },

    /// Originate (or refresh) this VRF's MUP Segment Discovery route — a DSD
    /// (`Direct`) or ISD (`Interwork`) (VRF-first segment origination). The
    /// global task gates on the SID / locator / kernel-VRF / RD being ready
    /// and sends the resolved segment config; the per-VRF task builds the
    /// RD-free segment NLRI (DSD = its router-id, ISD = `interwork_prefix`)
    /// and emits [`BgpGlobalMsg::MupExport`]. The global export handler stamps
    /// the RD, export route-targets, locator next-hop and End.DT46
    /// Prefix-SID. A VRF has at most one segment, so a new `MupSegmentOriginate`
    /// replaces a prior one (the per-VRF task withdraws the old NLRI if the
    /// key changed — a direct↔interwork switch or router-id change).
    MupSegmentOriginate {
        mode: crate::bgp::vrf_config::MupSegmentMode,
        ext_comm: Option<RouteDistinguisher>,
        interwork_prefix: Option<ipnet::IpNet>,
    },

    /// Withdraw this VRF's MUP Segment Discovery route (a SID / locator /
    /// kernel-VRF / config precondition dropped). Idempotent for a VRF that
    /// never originated a segment.
    MupSegmentWithdraw,

    /// VPNv6 counterpart of [`Self::ImportV4`] — a VPNv6 route whose
    /// RT list intersects this VRF's `import_rts_v6`; inserted into
    /// the VRF's IPv6 unicast Loc-RIB and advertised to CE peers.
    ImportV6 {
        origin: ImportOrigin,
        rd: RouteDistinguisher,
        source: ImportSource,
        prefix: ipnet::Ipv6Net,
        attr: BgpAttr,
        label: u32,
        /// Resolved transport egress(es) for the remote PE next-hop —
        /// VPNv6 counterpart of [`Self::ImportV4`]'s `transport`.
        transport: Vec<ResolvedNexthop>,
        /// As in [`Self::ImportV4`].
        via_ibgp: bool,
    },

    /// VPNv6 counterpart of [`Self::WithdrawImport`].
    WithdrawImportV6 {
        rd: RouteDistinguisher,
        source: ImportSource,
        prefix: ipnet::Ipv6Net,
    },

    /// Originate one self-network into the running VRF's Loc-RIB
    /// (`router bgp vrf X afi-safi ipv4 network <p>` added *after*
    /// the VRF task spawned). [`super::compute_vrf_diff`] only
    /// spawns / despawns on the VRF *name* set, so a `network`
    /// change to an already-running VRF never reaches it through the
    /// spawn path — it arrives here instead. The not-yet-spawned
    /// case is still handled by the spawn-time materialize.
    OriginateNetwork { prefix: Ipv4Net },

    /// Inverse of [`Self::OriginateNetwork`]: a `network` was
    /// removed from a running VRF. Drop the self-originated row
    /// (ident 0 / remote 0) from the VRF Loc-RIB and emit
    /// `BgpGlobalMsg::WithdrawExport` so the global instance
    /// withdraws the VPNv4 advertisement.
    WithdrawNetwork { prefix: Ipv4Net },

    /// IPv6 counterpart of [`Self::OriginateNetwork`].
    OriginateNetworkV6 { prefix: Ipv6Net },

    /// IPv6 counterpart of [`Self::WithdrawNetwork`].
    WithdrawNetworkV6 { prefix: Ipv6Net },

    /// A `redistribute {connected,static}` source was enabled for this
    /// VRF/AFI on a running task. The task sends `Message::RedistAdd`
    /// to the RIB (proto `bgp:vrf:<name>`, vrf_id = this VRF's table
    /// id), so the RIB walks `vrf_tables[table_id]` and streams the
    /// matching routes back on `rib_rx` for origination + VPN export.
    RedistEnable {
        afi: crate::rib::RedistAfi,
        source: crate::bgp::config::BgpRedistSource,
    },

    /// Inverse of [`Self::RedistEnable`]: a redistribute source was
    /// removed. The task sends `Message::RedistDel`; the RIB replays
    /// the matching prefixes as `RouteDel` so the task withdraws them.
    RedistDisable {
        afi: crate::rib::RedistAfi,
        source: crate::bgp::config::BgpRedistSource,
    },

    /// Snapshot of the global colour-steering state (Color→Flex-Algo
    /// bindings + the per-algo SRv6 End-SID shadow) so the per-VRF FIB
    /// install can steer imported SRv6 L3VPN routes into a Flex-Algo.
    /// The shadow is rebuilt on every IS-IS SPF; the global task
    /// re-sends this on change (and once at VRF spawn). Both travel by
    /// value so the VRF task owns its copy without locking the global.
    ColourSteering {
        color_policy: crate::bgp::color_policy::ColorPolicy,
        srv6_shadow: crate::bgp::color_policy::FlexAlgoSrv6Shadow,
    },

    /// Snapshot of the instance-wide `router bgp tracing { … }` config,
    /// so the per-VRF task's gated trace sites (`bgp_vpn_trace!`,
    /// `bgp_vrf_trace!`) can read it. The per-VRF `ConfigChannel` only
    /// receives `/router/bgp/vrf/<name>/…` paths, so an instance-scoped
    /// `/router/bgp/tracing/…` edit can't reach the task by config
    /// dispatch — the global task mirrors it here on every change, the
    /// same way `ColourSteering` mirrors the colour shadow. Spawn-time
    /// initialisation goes through `spawn_bgp_vrf` instead, so a VRF
    /// task never runs a single event with a stale snapshot.
    Tracing(crate::bgp::tracing::BgpTracing),

    /// Refresh the config-derived MUP segment catalog (which VRFs are
    /// interwork / direct segments, with their kernel tables). The global
    /// task seeds it right after spawn and re-broadcasts diff-gated
    /// whenever segment config or table ids change (`Tracing`-style — the
    /// per-VRF `ConfigChannel` never sees the *other* VRFs' segment
    /// config). Consumed by the `dataplane gtp` reconcilers for the PDR
    /// match context and the decap target.
    MupSegmentCatalog(crate::bgp::vrf_config::MupSegmentCatalog),

    /// BMP: the targets this VRF reports to (`router bgp vrf <name> bmp
    /// target <target>`), or what the task of one of them said about a
    /// session. The targets and their tasks belong to the default
    /// instance, which is the only one a target's task speaks to; it
    /// passes on here what a VRF that reports to the target has to know.
    /// As with [`Self::Tracing`], the configuration of a target is
    /// instance-wide and never reaches this task by config dispatch.
    Bmp(crate::bgp::bmp::BmpVrfMsg),

    /// The import and export policies bound in the VRF's configuration, all
    /// of them. A change does not start the task again.
    Policies(super::policy::VrfPolicyNames),

    /// The domains the VRF uses D-PATH with, or `None` when it no longer
    /// does. A change does not start the task again.
    Domains(Option<super::domains::Domains>),

    /// Export the routes for this table once more. The default instance has
    /// others to tag them with, and does not know which of the route targets
    /// they have the export policy gave them.
    Reexport(super::policy::VrfPolicyTable),

    /// Start or stop read-only BGP polling in this VRF’s SNMP context.
    Snmp(Option<(String, Option<u32>, bool)>),

    /// The kernel VRF this task runs in is about to be deleted
    /// (`RibRx::VrfGoing`). The task closes every session it has, while
    /// the VRF is still whole and the close reaches the neighbor, and
    /// lets `hold` go when the sockets are closed. It stays, with its
    /// peers at rest, until the VRF is back and the task is spawned
    /// again.
    VrfGoing { hold: crate::rib::api::VrfHold },

    /// Tear the VRF task down cleanly. The event loop exits on the
    /// next select iteration after receiving this. Used by
    /// `despawn_bgp_vrf` and during daemon shutdown.
    Shutdown,
}

/// Message from a per-VRF [`BgpVrf`] task to the global `Bgp`
/// task. The receiver lives on the global task; each VRF holds an
/// `UnboundedSender<BgpGlobalMsg>` in `BgpVrf::global_tx`.
#[derive(Debug)]
pub enum BgpGlobalMsg {
    Local(super::local::Publication),
    /// A best-path winner inside this VRF that the global task
    /// should re-emit as VPNv4. The VRF name lets the global side
    /// look up the matching RD (from `Bgp::vrfs`) and the export
    /// RT set (from `Bgp::rib_known_vrfs`). `attr` travels by
    /// value — the receiver re-interns into its own
    /// `BgpAttrStore`. `label` is a per-VRF MPLS label; callers
    /// without an allocator may pass `0`, which the global instance
    /// treats as "no label yet" (skip the install until a real
    /// label arrives).
    Export {
        vrf: String,
        prefix: Ipv4Net,
        attr: BgpAttr,
        label: u32,
        to: ExportTo,
        /// The route is made from one an iBGP peer sent in the table `to`
        /// names, and not for iBGP peers ([`BgpRib::via_ibgp`]).
        ///
        /// [`BgpRib::via_ibgp`]: crate::bgp::route::BgpRib::via_ibgp
        via_ibgp: bool,
    },

    /// Inverse of [`Self::Export`]. The global instance withdraws
    /// the VPNv4 advertisement matching this VRF's RD and the
    /// given prefix.
    WithdrawExport {
        vrf: String,
        prefix: Ipv4Net,
        to: ExportTo,
    },

    /// A local import is the best path, for the EVPN table. Its Type-5
    /// requires VXLAN, which the VRF may not use, or whose device may come and
    /// go: the global task knows. Meanwhile `other` goes, the path that would
    /// without the import. Both are in one message, so that neither outlives
    /// the other. Withdrawn as an [`Self::Export`] is, or replaced by one.
    LocalType5 {
        vrf: String,
        prefix: IpNet,
        import: Type5Path,
        other: Option<Type5Path>,
        label: u32,
    },

    /// VPNv6 counterpart of [`Self::Export`] — an IPv6 unicast
    /// best-path winner in this VRF that the global task re-emits as
    /// VPNv6 (and, once 3b lands, leaks into sibling VRFs).
    ExportV6 {
        vrf: String,
        prefix: Ipv6Net,
        attr: BgpAttr,
        label: u32,
        to: ExportTo,
        /// As in [`Self::Export`].
        via_ibgp: bool,
    },

    /// Inverse of [`Self::ExportV6`].
    WithdrawExportV6 {
        vrf: String,
        prefix: Ipv6Net,
        to: ExportTo,
    },

    /// A controller ST route this VRF originated (VRF-first MUP), for the
    /// global task to promote into the SAFI-85 Loc-RIB and advertise. The
    /// VRF name lets the global side resolve the RD (from `Bgp::vrfs`), the
    /// export route-targets (from `Bgp::rib_known_vrfs`) and the controller
    /// next-hop (from `Bgp::mup_c_config`) — applied at this export boundary,
    /// mirroring [`Self::Export`] for VPNv4. `prefix` is RD-free; `attr`
    /// carries only route-specific extended communities (e.g. the st2
    /// Direct-segment id), no RD / RT / next-hop.
    MupExport {
        vrf: String,
        prefix: bgp_packet::MupPrefix,
        /// The ST1 (Type-1 Session-Transformed) off-key NLRI fields
        /// (draft §3.2.1), when `prefix` is a `MupPrefix::T1st`. Stamped onto
        /// the originated path so the global re-advertise / FIB reconcile see
        /// the real TEID/QFI/endpoint. `None` for DSD/ISD/ST2.
        st1: Option<bgp_packet::MupSt1Fields>,
        attr: BgpAttr,
    },

    /// Inverse of [`Self::MupExport`]. The global instance removes the
    /// originated ST route under this VRF's RD and re-runs best-path.
    WithdrawMupExport {
        vrf: String,
        prefix: bgp_packet::MupPrefix,
    },

    /// Send the VRF the routes it imports from `table` once more: its
    /// import policy for them is another one, and the VRF does not keep
    /// what the policy denied or changed.
    Reimport {
        vrf: String,
        table: super::policy::VrfPolicyTable,
    },

    /// Register a peer IP with the global accept dispatcher so an
    /// inbound `:179` connect from that IP is handed to this VRF
    /// via [`BgpVrfMsg::Accept`]. Emitted by the per-VRF spawn
    /// site for every materialised peer.
    RegisterPeer {
        vrf: String,
        addr: std::net::IpAddr,
    },

    /// Inverse of [`Self::RegisterPeer`]: drop the `Bgp::peer_index`
    /// entry claiming `addr` for `vrf` so an inbound `:179` connect from
    /// that IP is no longer handed to this VRF. Emitted by the global
    /// runtime-diff dispatch when a CE peer is removed from a running VRF
    /// (paired with [`BgpVrfMsg::RemovePeer`]).
    UnregisterPeer {
        vrf: String,
        addr: std::net::IpAddr,
    },
}
