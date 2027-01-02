//! Per-VRF BGP task — owns the runtime state for one
//! `router bgp vrf X` block.
//!
//! Mirrors the global [`crate::bgp::Bgp`] structure on a smaller
//! surface: a [`PeerMap`] for CE peers, a per-VRF [`LocalRib`]
//! for the IPv4/IPv6 unicast Loc-RIB (populated by best-path /
//! import), and the identity (`name`, `rd`, `router_id`) the
//! global task supplies at spawn time.

use std::borrow::Cow;
use std::net::Ipv4Addr;
use std::sync::Arc;

use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};

use crate::config::{ConfigChannel, ShowChannel};
use crate::context::{ProtoContext, Task};
use crate::{bgp_vpn_trace, bgp_vrf_trace};

use super::super::Message;
use super::super::config::BgpRedistSource;
use super::super::interface_addrs::InterfaceAddrs;
use super::super::neighbor_group::InheritableKnobs;
use super::super::peer::PeerConfig;
use super::super::peer_map::PeerMap;
use super::super::route::{
    BgpRib, LocalRib, LocalRibTable, MedPolicy, ORIGINATED_PEER, PolicyDecision,
};
use super::super::shard::BgpShard;
use super::super::store::BgpAttrStore;
use super::super::update_group::UpdateGroupMap;
use super::super::vrf_config::Reexport;
use super::domains::Domains;
use super::msg::{BgpGlobalMsg, BgpVrfMsg, ExportTo, ImportSource, Type5Path};
use super::policy::{
    PolicyRoute, VrfPolicies, VrfPolicyDir, VrfPolicyNames, VrfPolicyTable, VrfPolicyUse,
};

/// RFC 9252 §4: a PE that transposes sends its service SID's Function in
/// the route's label, and the SID value carries the locator alone. Put
/// the SID back together on the VRF's copy of an imported route, so its
/// FIB entry encapsulates toward the whole SID. `label` is the route's
/// label as the import carries it: the 20-bit Label Value of a VPNv4 /
/// VPNv6 NLRI, the raw 24-bit label field of an EVPN Type-5. The global
/// table keeps the attribute as it arrived, so a route reflected from
/// there leaves the way it came. A SID ignored on receipt (RFC 9252 §7)
/// is taken out of the VRF's copy, which is passed on with another label.
pub(in crate::bgp) fn untranspose_import_sid(
    attr: &mut bgp_packet::BgpAttr,
    source: ImportSource,
    label: u32,
) {
    let Some(ps) = attr.prefix_sid.as_mut() else {
        return;
    };
    let bits = match source {
        ImportSource::Vpn => bgp_packet::SRV6_TRANSPOSITION_LABEL_BITS,
        ImportSource::Evpn => bgp_packet::SRV6_TRANSPOSITION_EVPN_BITS,
    };
    ps.drop_ignored_srv6_sids();
    if ps.has_transposed_sid() {
        *ps = ps.untransposed(label, bits);
    }
}

/// Per-VRF BGP runtime. One task per `router bgp vrf X` block.
pub struct BgpVrf {
    pub(super) local: super::local::LocalState,
    /// VRF name (matches the YANG list key under
    /// `/router/bgp/vrf/<name>`). Used in log lines, `show bgp vrf
    /// <name> ...` dispatch, and as the `BgpGlobalMsg::Export` /
    /// `RegisterPeer` payload so the global task can attribute
    /// cross-task messages back to a VRF.
    pub name: String,
    /// Spawn-time runtime context built via
    /// [`ProtoContext::for_vrf`]. Every socket the per-VRF runtime
    /// opens flows through `ctx.tcp_socket_v*` / `ctx.tcp_listen`
    /// and therefore inherits the `SO_BINDTODEVICE` binding.
    pub ctx: ProtoContext,
    /// Per-VRF peer table — CE peers configured under
    /// `/router/bgp/vrf/<name>/neighbor/...`.
    pub peers: PeerMap,
    pub(crate) snmp: Option<crate::bgp::snmp::VrfMonitor>,
    /// IPv4/IPv6 unicast Loc-RIB scoped to this VRF. VPNv4/v6 /
    /// EVPN stay anchored on the global Loc-RIB; the per-VRF Loc-
    /// RIB holds only the CE-facing surface plus routes imported
    /// from the global Loc-RIB via [`BgpVrfMsg::ImportV4`].
    pub local_rib: LocalRib,
    /// Shard-scope Loc-RIB tables (unicast/LU/VPN) — the per-VRF
    /// twin of [`crate::bgp::shard::BgpShard`] on the global task.
    pub shard: BgpShard,
    /// Mirror of the instance-wide `router bgp tracing { … }` config,
    /// seeded at spawn by `spawn_bgp_vrf` and refreshed on every edit
    /// via [`BgpVrfMsg::Tracing`] (the per-VRF `ConfigChannel` never
    /// sees the instance-scoped path). Read by this task's gated trace
    /// sites — `bgp_vpn_trace!` for the import/withdraw pipeline,
    /// `bgp_vrf_trace!` for task lifecycle. There is no per-neighbor
    /// overlay here: the CE peers in a VRF are traced through the
    /// instance config only.
    pub tracing: super::super::tracing::BgpTracing,
    /// Per-VRF BGP router-id. Defaults to the global router-id at
    /// spawn time; the operator may override via
    /// `set router bgp vrf <name> router-id <addr>`, in which case
    /// the VRF is respawned with the new value.
    pub router_id: Ipv4Addr,
    /// This VRF's Route Distinguisher (`set router bgp vrf <name> rd`),
    /// or `None` if unset. The per-VRF MUP RIB is scoped to this single
    /// RD: an imported MUP route is re-keyed under the VRF's *own* RD,
    /// not the route's origin RD — the MUP analog of L3VPN dropping the
    /// VPNv4 RD on import (a VRF owns its routes under its own RD).
    /// Captured from the VRF config at spawn; an `rd` edit on a live VRF
    /// doesn't yet re-key the running task (same spawn-time-capture
    /// limitation as `router_id`).
    pub rd: Option<bgp_packet::RouteDistinguisher>,
    /// MUP `dataplane {end-dt46|gtp}` mode for this VRF, captured from the
    /// config at spawn (same spawn-time-capture as `rd`/`router_id`). `Gtp`
    /// programs GTP-U tunnels via cradle instead of the End.DT46 stand-in.
    pub dataplane: super::super::vrf_config::MupDataplane,
    /// Config-manager subscription. Path-dispatch routes
    /// `/router/bgp/vrf/<name>/...` callbacks here so the per-VRF
    /// runtime owns its own commit sequencing.
    pub cm: ConfigChannel,
    /// Show-command subscription. `show bgp vrf <name> ...`
    /// dispatches through this channel.
    pub show: ShowChannel,
    /// Outbound channel to the global `Bgp` task. Used for peer
    /// registration and per-VRF best-path exports.
    pub global_tx: UnboundedSender<BgpGlobalMsg>,
    /// Inbound channel from the global `Bgp` task. The accept
    /// dispatcher and the import pipeline push here. `Shutdown`
    /// from `despawn_bgp_vrf` also arrives on this channel.
    pub global_rx: BgpVrfReceiver,
    /// RIB redistribute stream. The receive half of the per-VRF RIB
    /// subscription (`subscribe_for_vrf("bgp:vrf:<name>", table_id)`):
    /// after the task sends `Message::RedistAdd`, the RIB walks
    /// `vrf_tables[table_id]` and streams the matching connected/static
    /// routes here as `RibRx::RouteAdd`/`RouteDel`, which the event
    /// loop turns into per-VRF Loc-RIB originations + VPNv4/v6 exports.
    /// A placeholder-context spawn (kernel VRF not yet known) holds a
    /// closed channel here, so the select arm stays inert until the
    /// kernel-ctx respawn installs a live subscription.
    pub rib_rx: UnboundedReceiver<super::super::super::rib::api::RibRx>,
    /// FSM event channel. Per-VRF peers send `Event(ident, ...)`
    /// here when their timers expire or their TCP state changes;
    /// the per-VRF event loop drives the FSM from these. Bounded
    /// (8192) to match the global `Bgp::tx/rx`.
    pub tx: tokio::sync::mpsc::Sender<Message>,
    pub rx: tokio::sync::mpsc::Receiver<Message>,
    /// Session resets [`Self::stop_peer`] could not put on `tx` because it
    /// was full; the event loop runs them before its next message. The
    /// per-VRF mirror of the global `Bgp::pending_stops`.
    pub pending_stops: std::collections::BTreeSet<usize>,
    /// The kernel VRF this task is configured for is not there. It was
    /// not created yet (the task was spawned with a context that is not
    /// bound to a VRF device), it is being deleted, or it is gone
    /// ([`Self::vrf_going`]).
    ///
    /// An instance without its VRF runs no session. Its peers rest in
    /// Idle, a peer added later as well, and it has no listener: it
    /// would otherwise dial its neighbors through the default table,
    /// and take the connections the global listener hands it. The task
    /// is spawned again, on the VRF's device, when the VRF is there
    /// (`RibRx::VrfAdd`).
    pub no_vrf: bool,
    /// BMP: this VRF's side of the targets it reports to (`bmp target
    /// <target>` under the VRF). The targets are the default instance's;
    /// the handles here follow them, told what to follow over
    /// [`BgpVrfMsg::Bmp`]. Empty, and every tap a no, for a VRF that
    /// reports to none. How the neighbors are named to a station is
    /// set where the task is started (`spawn_bgp_vrf`); until then
    /// nothing names them and nothing is followed.
    pub bmp: crate::bgp::bmp::Bmp,
    /// Priority lane for session-liveness events (keepalive / hold
    /// timer fires), the per-VRF mirror of the global `Bgp::ptx`.
    /// A CE-side ingest burst backs `rx` up with queued UPDATEs;
    /// timer events queued behind them would not be serviced for
    /// minutes and this VRF's quiet-but-alive sessions would die of
    /// hold-timer expiry on the remote side. The event loop drains
    /// this lane at the top of every turn, so timer latency is
    /// bounded by one `process_msg` call.
    pub ptx: tokio::sync::mpsc::Sender<Message>,
    pub prx: tokio::sync::mpsc::Receiver<Message>,
    /// Local AS number. Threaded in from the global `Bgp::asn` at
    /// spawn time so per-VRF peers `Peer::new` can fill
    /// `local_as`. The per-VRF runtime does not maintain a
    /// separate ASN today; if a future spec requires one this is
    /// where it lives.
    pub asn: u32,
    /// Per-VRF MPLS label, allocated from `Bgp::service_labels`
    /// at spawn time. Stamped onto every `BgpGlobalMsg::Export`
    /// this VRF emits so receiving PEs can identify the egress
    /// VRF; the matching AF_MPLS ILM pops this label and routes
    /// the inner packet into `vrf_tables[table_id]`.
    pub label: u32,
    /// Which of the routes it *imports* this VRF exports (not just
    /// `network` / CE-learned routes). Inter-AS MPLS/VPN Option AB
    /// (`inter-as-hybrid`): an ASBR relays a remote AS's VPN routes to its
    /// own PEs (and the other ASBR) over a single MP-eBGP VPNv4 session
    /// while still forwarding per-VRF (the VPN label terminates at the ASBR
    /// → VRF lookup). A gateway PE (`gateway-pe`): the routes of an EVPN
    /// fabric go to the VPN core, and the core's to the fabric. The
    /// re-import loop is broken by `VpnRouteChange::exporter` (the
    /// originating VRF is excluded) and by eBGP AS-path. None by default,
    /// so an ordinary VRF's behaviour is unchanged.
    pub reexport: Reexport,
    /// The domains the VRF uses D-PATH with ([`BgpVrfMsg::Domains`]).
    pub domains: Option<Domains>,
    /// The import and export policies of the VRF ([`BgpVrfMsg::Policies`]).
    pub policies: Arc<VrfPolicies>,
    /// Dedup pool for `BgpAttr` instances seen by this VRF's
    /// peers. Every per-VRF runtime gets its own pool (cheaper
    /// than threading a shared lock across the `!Send` boundary,
    /// and the attribute populations are largely disjoint between
    /// VRFs in practice).
    pub attr_store: BgpAttrStore,
    /// IOS-XR-style update-groups scoped to this VRF. Same
    /// rationale as `attr_store`: per-VRF copy avoids cross-task
    /// sharing.
    pub update_groups: UpdateGroupMap,
    /// Per-link IPv6 link-local cache for RFC 8950 next-hop
    /// resolution. The per-VRF runtime starts with an empty
    /// cache; BGP unnumbered (interface-neighbor) lives on the
    /// global instance and isn't yet exposed at the VRF surface.
    /// Threaded through `BgpTop` so the FSM driver compiles even
    /// though no path here populates it today.
    pub interface_addrs: InterfaceAddrs,
    /// This VRF's interfaces and their addresses, from the RIB's link
    /// and address events: what a neighbor's `update-source <interface>`
    /// is resolved against ([`Self::update_source_resolve`]), and where
    /// the interface a CE is connected on is found, which keys its BFD
    /// session ([`Self::bfd_reconcile`]). Not
    /// [`Self::interface_addrs`], which stays empty.
    pub source_interfaces: super::super::update_source::SourceInterfaces,
    /// Slot of each origin RD this VRF imported from, in order of first
    /// sight; [`Self::import_id`] turns `(slot, source)` into the
    /// synthetic Loc-RIB candidate id of an imported row. A dual-homed
    /// prefix arrives from two PEs under two RDs; storing every import
    /// under one `(remote_id 0, ORIGINATED_PEER)` identity aliased them
    /// to a single row, so the first PE's withdraw removed the row that
    /// by then held the *surviving* PE's route — a CE-side blackhole
    /// (review finding #4). The same holds within one RD across the two
    /// [`ImportSource`]s: a PE exporting a prefix as both VPNv4 and EVPN
    /// Type-5 under one RD must leave two rows, or the last import
    /// overwrites the other and either withdraw removes both. Never
    /// recycled; bounded by the number of distinct origin RDs this VRF
    /// ever imported from.
    pub import_slots: std::collections::BTreeMap<bgp_packet::RouteDistinguisher, u32>,
    /// Resolved transport of each imported candidate, keyed by
    /// `(prefix, candidate id)` — the id [`Self::import_id`] gives the
    /// imported Loc-RIB row as its `remote_id`. Read by
    /// `fib_install_v4`/`v6` (via `BgpTop`) with the best-path winner's
    /// own id, so an imported VPN winner installs its
    /// `{transport,service}` labelled tunnel entry while CE routes
    /// install plain entries — one FIB install path arbitrating both.
    /// Keyed per candidate rather than per prefix: when a CE route that
    /// beat the import withdraws, the import wins with no import event
    /// in between, and it must still find its transport.
    pub import_transport_v4:
        std::collections::BTreeMap<(ipnet::Ipv4Net, u32), Vec<crate::rib::nht::ResolvedNexthop>>,
    pub import_transport_v6:
        std::collections::BTreeMap<(ipnet::Ipv6Net, u32), Vec<crate::rib::nht::ResolvedNexthop>>,
    /// Colour-steering state mirrored from the global task via
    /// `BgpVrfMsg::ColourSteering`: the Color→Flex-Algo bindings and the
    /// per-algo SRv6 End-SID shadow. Read by `fib_install_v4`/`v6` (via
    /// `BgpTop`) so an imported SRv6 L3VPN route whose Color binds to a
    /// Flex-Algo gets the algo-N End SID prepended before its service
    /// SID. Empty until the first snapshot arrives.
    pub color_policy: super::super::color_policy::ColorPolicy,
    pub flex_algo_srv6_routes: super::super::color_policy::FlexAlgoSrv6Shadow,
    /// Changes of the VRPs, from the RPKI task, for the routes of this
    /// VRF they may give another origin validation state. The VRF's
    /// own subscription: the default instance relays nothing. Closed
    /// and idle until [`Self::rpki_attach`].
    pub rpki_rx: UnboundedReceiver<crate::rpki::RpkiRx>,
    /// Sender toward the policy actor, set by
    /// [`Self::subscribe_policy`] at spawn. `None` in unit tests that
    /// build a `BgpVrf` directly, which simply means their peers never
    /// register a policy watch.
    pub policy_tx: Option<UnboundedSender<crate::policy::Message>>,
    /// Replies from the policy actor for THIS VRF's registrations.
    ///
    /// The actor keys its client channels by `proto`, so the per-VRF
    /// subscription uses `bgp-vrf:<name>` rather than the global
    /// `"bgp"`. That is not cosmetic: `peer_policy_ident` encodes an
    /// index into the *owning task's* `PeerMap`, and a per-VRF peer's
    /// index means nothing in the global map. Sharing the `"bgp"` proto
    /// would deliver this VRF's resolutions to whichever global peer
    /// happened to sit at that index.
    pub policy_rx: UnboundedReceiver<crate::policy::PolicyRx>,
    /// Our half of the reply channel, kept so `subscribe_policy` can
    /// hand a clone to the actor (and a respawn can re-subscribe).
    policy_reply_tx: UnboundedSender<crate::policy::PolicyRx>,
    /// Sender toward the BFD subsystem, set by [`Self::set_bfd_client`]
    /// at spawn. `None` in unit tests / when BFD is unavailable, which
    /// simply means CE peers never bring up a BFD session.
    ///
    /// Per-VRF BFD is single-hop only: the BFD `SessionKey` has no
    /// VRF/table dimension and the daemon's socket is not VRF-bound, so
    /// a session is disambiguated (and made reachable) purely by the
    /// egress ifindex of a directly-connected CE. Multihop, which keys
    /// on ifindex 0, would conflate overlapping-address VRFs and can't
    /// egress a VRF-only route, so it is refused at config time.
    pub bfd_client_tx: Option<UnboundedSender<crate::bfd::inst::ClientReq>>,
    /// BFD state-change events for THIS VRF's sessions. Each Subscribe
    /// carries `bfd_notifier` as the notifier, and the client id is
    /// `bfd-vrf:<name>` so two VRFs with overlapping CE addresses get
    /// distinct subscriptions.
    pub bfd_event_rx: UnboundedReceiver<crate::bfd::inst::BfdEvent>,
    bfd_notifier: UnboundedSender<crate::bfd::inst::BfdEvent>,
    /// This VRF's snapshot of the key-chains its CE peers reference for
    /// TCP-AO, populated from the policy actor's `PolicyRx::KeyChain`
    /// replies (subscribed under `bgp-vrf:<name>`, so a chain edit is
    /// delivered here rather than to the global task). Read to resolve
    /// each peer's `resolved_ao_key`.
    pub key_chains: std::collections::BTreeMap<String, crate::policy::KeyChain>,
    /// Dedicated channel for streams this VRF's own listener accepts.
    /// Separate from the `BgpVrfMsg` inbox on purpose: the accept
    /// sub-tasks hold `accept_tx` clones, and routing them through the
    /// inbox would keep `global_rx` alive and defeat the "all senders
    /// dropped -> exit" detection. The task drops `accept_rx` when it
    /// ends, which lets the accept loops notice and exit.
    accept_tx: tokio::sync::mpsc::UnboundedSender<(tokio::net::TcpStream, std::net::SocketAddr)>,
    accept_rx: tokio::sync::mpsc::UnboundedReceiver<(tokio::net::TcpStream, std::net::SocketAddr)>,
    /// Raw fds of this VRF's own listener sockets (VRF-bound, opened in
    /// `open_listeners`). Held so the passive-side MD5/AO key installs
    /// (`set_tcp_md5_key` / `set_tcp_ao_key`) can target them — the whole
    /// point of the per-VRF listener. `None` until opened (a
    /// placeholder-ctx spawn never opens one).
    listen_fd_v4: Option<std::os::fd::RawFd>,
    listen_fd_v6: Option<std::os::fd::RawFd>,
    /// Accept-loop tasks for the listeners above; abort when the VRF task
    /// ends (dropping `self`), closing the listeners.
    #[allow(dead_code)]
    listen_tasks: Vec<crate::context::Task<()>>,
    /// VRF-first MUP origination tracking: per PFCP SEID, the RD-free ST
    /// prefixes this VRF exported to the global SAFI-85 RIB. Lets a Session
    /// Deletion / Modification (`MupWithdrawOriginate`) withdraw exactly the
    /// routes that session created. Up to one prefix per bound direction —
    /// a single-direction VRF holds one, a dual-direction VRF (single-N6
    /// UPF, issue #1947) holds the session's T1ST and T2ST together.
    pub mup_originated: std::collections::BTreeMap<u64, Vec<bgp_packet::MupPrefix>>,
    /// VRF-first MUP segment tracking: the RD-free DSD/ISD prefix this VRF
    /// currently has exported (`MupSegmentOriginate`), or `None`. A VRF has at
    /// most one segment route, so a re-originate under a different NLRI key
    /// (direct↔interwork switch / router-id change) withdraws this prior one
    /// first.
    pub mup_segment_prefix: Option<bgp_packet::MupPrefix>,
    /// Installed ST1→ISD encap FIB entries: ST1 UE prefix → the ISD's
    /// End.DT46 SID it is steered into. A selected ST1 whose GTP endpoint
    /// (gNB) address is covered by an imported ISD's prefix installs a
    /// resolved-underlay seg6 H.Encaps route for its UE prefix into this
    /// VRF's table (`dst = UE prefix, via <underlay egress> encap seg6 segs
    /// [SID]`). Tracked so `reconcile_mup_st1_isd` can diff and withdraw when
    /// the ST1 or the covering ISD goes away.
    pub mup_st1_isd_installed: std::collections::BTreeMap<ipnet::IpNet, std::net::Ipv6Addr>,
    /// Resolved underlay transport for each imported segment route (DSD/ISD)
    /// next-hop, keyed by its `(rd, prefix)`. Supplied by the global NHT via
    /// `MupUpdate.transport` and consumed by `reconcile_mup_st2_dsd` /
    /// `reconcile_mup_st1_isd` to build the resolved-underlay seg6 encap for
    /// an ST2 (by Direct-segment id) / ST1 (by prefix containment) that
    /// matches. Absent/empty ⇒ the segment next-hop hasn't resolved, so no
    /// encap is installable for it.
    pub mup_segment_transport: std::collections::BTreeMap<
        (bgp_packet::RouteDistinguisher, bgp_packet::MupPrefix),
        Vec<crate::rib::nht::ResolvedNexthop>,
    >,
    /// Installed ST2→DSD encap FIB entries: ST2 endpoint host prefix → the
    /// DSD's End.DT46 SID it is steered into. Diff base for
    /// `reconcile_mup_st2_dsd`, mirroring `mup_st1_isd_installed`.
    pub mup_st2_dsd_installed: std::collections::BTreeMap<ipnet::IpNet, std::net::Ipv6Addr>,
    /// Installed GTP-U decap PDRs for `dataplane gtp` (the ST2 uplink /
    /// `H.M.GTP4.D`), teed to cradle: `(match VRF, endpoint, TEID)` → the
    /// inner-lookup table. Diff base for `reconcile_mup_gtp` — a vanished
    /// key withdraws; a changed inner table re-installs in place (the
    /// cradle map insert overwrites).
    pub mup_gtp_pdr_installed: std::collections::BTreeMap<(u32, std::net::IpAddr, u32), u32>,
    /// Config-derived MUP segment catalog (which VRFs are interwork /
    /// direct segments, with their kernel tables). Seeded by the global
    /// task right after spawn and refreshed via
    /// `BgpVrfMsg::MupSegmentCatalog` (`tracing`-style). Consumed by the
    /// `dataplane gtp` reconcilers: interwork membership of THIS VRF picks
    /// the uplink PDR match context, and the Direct-segment id of an ST2's
    /// MUP Extended Community picks its decap target.
    pub mup_segment_catalog: super::super::vrf_config::MupSegmentCatalog,
    /// Resolved v4 underlay transport for each selected ST1's GTP endpoint
    /// (gNB), keyed by the ST1's `(rd, prefix)`. Supplied by the global NHT via
    /// `MupUpdate.endpoint_transport` (register-then-gate on `st1.endpoint`) and
    /// consumed by the `dataplane gtp` downlink reconcile to fill the cradle
    /// GTP encap nexthop's underlay gateway/oif. Absent/empty ⇒ the endpoint
    /// hasn't resolved, so no `GTP4.E` encap is installable for it.
    pub mup_endpoint_transport: std::collections::BTreeMap<
        (bgp_packet::RouteDistinguisher, bgp_packet::MupPrefix),
        Vec<crate::rib::nht::ResolvedNexthop>,
    >,
    /// Installed GTP-U encap routes for `dataplane gtp` (the ST1 downlink /
    /// `GTP4.E`): UE prefix → the encap key `(gtp_src, endpoint, TEID, gw,
    /// oif)` teed to cradle. Diff base for the downlink reconcile — a changed
    /// key re-installs, a vanished UE prefix withdraws.
    pub mup_gtp_encap_installed: std::collections::BTreeMap<ipnet::IpNet, MupGtpEncapKey>,
    /// SRGW-composite default steering state for a `dataplane gtp` VRF whose
    /// ST2s resolve to a REMOTE direct segment: the End.DT46-family SIDs the
    /// installed v4/v6 default H.Encaps routes currently point at (`None` =
    /// no default installed for that family). Diff base for
    /// `reconcile_mup_gtp_srgw_uplink`.
    pub mup_gtp_srgw_default: (Option<std::net::Ipv6Addr>, Option<std::net::Ipv6Addr>),
}

/// The cradle GTP-U encap install key for one downlink (`GTP4.E`) UE prefix:
/// outer source, gNB endpoint, TEID, and the resolved v4 underlay
/// `(gateway, oif)`. Re-installed only when this tuple changes.
pub type MupGtpEncapKey = (
    std::net::IpAddr,
    std::net::IpAddr,
    u32,
    Option<std::net::IpAddr>,
    u32,
);

/// Sender side of the per-VRF inbound channel — handed back to
/// the global task at spawn time so `despawn_bgp_vrf` can send
/// `BgpVrfMsg::Shutdown`, and so the accept / import dispatchers
/// can locate the matching VRF's queue.
#[derive(Clone)]
pub struct BgpVrfInbox {
    normal: UnboundedSender<BgpVrfMsg>,
    going: UnboundedSender<crate::rib::api::VrfHold>,
}

pub struct BgpVrfReceiver {
    normal: UnboundedReceiver<BgpVrfMsg>,
    going: UnboundedReceiver<crate::rib::api::VrfHold>,
}

impl BgpVrfInbox {
    pub(in crate::bgp) fn channel() -> (Self, BgpVrfReceiver) {
        let (normal, normal_rx) = mpsc::unbounded_channel();
        let (going, going_rx) = mpsc::unbounded_channel();
        (
            Self { normal, going },
            BgpVrfReceiver {
                normal: normal_rx,
                going: going_rx,
            },
        )
    }

    pub fn same_channel(&self, other: &Self) -> bool {
        self.normal.same_channel(&other.normal)
    }

    pub(in crate::bgp) fn send(&self, msg: BgpVrfMsg) -> Result<(), mpsc::error::SendError<()>> {
        match msg {
            BgpVrfMsg::VrfGoing { hold } => self
                .going
                .send(hold)
                .map_err(|_| mpsc::error::SendError(())),
            _ => self
                .normal
                .send(msg)
                .map_err(|_| mpsc::error::SendError(())),
        }
    }
}

impl BgpVrfReceiver {
    /// A source deleted first can already have queued its entire table
    /// for withdrawal. Close sockets before draining that backlog while
    /// keeping all ordinary messages (including Shutdown) in FIFO order.
    pub(in crate::bgp) async fn recv(&mut self) -> Option<BgpVrfMsg> {
        tokio::select! {
            biased;
            Some(hold) = self.going.recv() => Some(BgpVrfMsg::VrfGoing { hold }),
            msg = self.normal.recv() => msg,
        }
    }

    #[cfg(test)]
    pub(in crate::bgp) fn try_recv(&mut self) -> Result<BgpVrfMsg, mpsc::error::TryRecvError> {
        self.going
            .try_recv()
            .map(|hold| BgpVrfMsg::VrfGoing { hold })
            .or_else(|_| self.normal.try_recv())
    }
}

/// Hook handed to the shared `route_update_ipv4` path so a
/// per-VRF best-path winner gets pushed up to the global Bgp
/// task as a VPNv4 export candidate. Carries the VRF name (so
/// the global side can look up RD + RT) and the per-VRF
/// `global_tx` channel.
///
/// The global `Bgp` task constructs its own `BgpTop` with
/// `vrf_export = None`, so the shared route pipeline doesn't
/// fire any export for default-VRF traffic. Per-VRF tasks build
/// a `BgpTop` with `Some(VrfExporter { ... })` and the same
/// code path emits exports as a side-effect.
pub struct VrfExporter {
    med: MedPolicy,
    pub name: String,
    pub tx: UnboundedSender<BgpGlobalMsg>,
    /// Per-VRF MPLS label, allocated from `Bgp::service_labels`.
    /// Stamped onto every `BgpGlobalMsg::Export` emitted from
    /// this exporter; the receiving PE binds an AF_MPLS ILM at
    /// this label so data-plane forwarding pops the label and
    /// looks the inner packet up in the matching VRF table.
    pub label: u32,
    /// Which of the routes it imports the VRF exports. An ordinary VRF
    /// exports none (see [`vrf_export_best_v4`]).
    pub reexport: Reexport,
    /// The domains the VRF uses D-PATH with, if it does.
    pub domains: Option<Domains>,
    /// The VRF's policies, of which the export ones say what goes to each
    /// table, and as what.
    pub policies: Arc<VrfPolicies>,
}

/// The attributes an imported route starts from when this VRF originates it
/// again (`inter-as-hybrid`, `gateway-pe`): those of `attr` that do not
/// belong to the route it was imported from.
///
/// - Route Targets (RFC 4360 sub-type 0x02): the ones it was imported by.
///   The global Export handler tags the route with this VRF's export RTs;
///   without the strip one copy would accumulate per hop.
/// - ORIGINATOR_ID and CLUSTER_LIST (RFC 4456 §8): the reflection path of
///   the imported route. The new one, under this VRF's RD, was reflected by
///   nobody yet. With them, a route reflector that serves both sides finds
///   its own cluster in the list and drops the route.
fn attr_for_reexport(attr: &bgp_packet::BgpAttr) -> bgp_packet::BgpAttr {
    let mut a = attr.clone();
    if let Some(ref mut ecom) = a.ecom {
        ecom.0.retain(|v| v.low_type != 0x02);
    }
    a.originator_id = None;
    a.cluster_list = None;
    a
}

/// Send a `BgpGlobalMsg::Export` for `prefix` carrying the
/// winner's `BgpAttr` (cloned out of the `Arc` so the global
/// task can re-intern). Called from `route_update_ipv4` after
/// best-path returns a non-empty `selected`. `label = 0` means
/// "no per-VRF label allocated" — the global handler treats it as
/// "skip the per-route install" rather than emit an
/// explicit-null label.
pub fn vrf_emit_export(
    exporter: &VrfExporter,
    prefix: ipnet::Ipv4Net,
    attr: &bgp_packet::BgpAttr,
    to: ExportTo,
    via_ibgp: bool,
) {
    let _ = exporter.tx.send(BgpGlobalMsg::Export {
        vrf: exporter.name.clone(),
        prefix,
        attr: attr.clone(),
        label: exporter.label,
        to,
        via_ibgp,
    });
}

/// Send a `BgpGlobalMsg::WithdrawExport` for `prefix`. Step
/// 17b-iii calls this when `route_update_ipv4` / withdraw path
/// observes the per-VRF best-path go from "has a winner" to
/// "empty" — the global instance drops the matching VPNv4 row.
pub fn vrf_emit_withdraw(exporter: &VrfExporter, prefix: ipnet::Ipv4Net, to: ExportTo) {
    let _ = exporter.tx.send(BgpGlobalMsg::WithdrawExport {
        vrf: exporter.name.clone(),
        prefix,
        to,
    });
}

/// VPNv6 counterpart of [`vrf_emit_export`] — push a per-VRF IPv6
/// unicast best-path winner up to the global task as a VPNv6 export
/// candidate.
pub fn vrf_emit_export_v6(
    exporter: &VrfExporter,
    prefix: ipnet::Ipv6Net,
    attr: &bgp_packet::BgpAttr,
    to: ExportTo,
    via_ibgp: bool,
) {
    let _ = exporter.tx.send(BgpGlobalMsg::ExportV6 {
        vrf: exporter.name.clone(),
        prefix,
        attr: attr.clone(),
        label: exporter.label,
        to,
        via_ibgp,
    });
}

/// VPNv6 counterpart of [`vrf_emit_withdraw`].
pub fn vrf_emit_withdraw_v6(exporter: &VrfExporter, prefix: ipnet::Ipv6Net, to: ExportTo) {
    let _ = exporter.tx.send(BgpGlobalMsg::WithdrawExportV6 {
        vrf: exporter.name.clone(),
        prefix,
        to,
    });
}

/// Send a `BgpGlobalMsg::LocalType5` for `prefix`.
fn vrf_emit_local_type5(exporter: &VrfExporter, prefix: ipnet::IpNet, mut sent: Sent) {
    let other = sent.other.take().map(|other| other.type5());
    let _ = exporter.tx.send(BgpGlobalMsg::LocalType5 {
        vrf: exporter.name.clone(),
        prefix,
        import: sent.type5(),
        other,
        label: exporter.label,
    });
}

/// A path a VRF exports: the attributes, and what else of the path the
/// export policy can match.
struct Exported<'a> {
    attr: Cow<'a, bgp_packet::BgpAttr>,
    weight: u32,
    tag: u32,
    rpki: crate::rpki::Validity,
    /// Not for iBGP peers: see [`BgpRib::via_ibgp`].
    via_ibgp: bool,
    /// For [`ExportTo::LocalEvpn`]: what goes while VXLAN is not there.
    other: Option<Box<Exported<'a>>>,
}

/// What a VRF exports to a table, after the export policy.
struct Sent<'a> {
    attr: Cow<'a, bgp_packet::BgpAttr>,
    /// See [`BgpRib::via_ibgp`].
    via_ibgp: bool,
    /// As in [`Exported`].
    other: Option<Box<Sent<'a>>>,
}

impl<'a> From<Exported<'a>> for Sent<'a> {
    fn from(path: Exported<'a>) -> Self {
        Self {
            attr: path.attr,
            via_ibgp: path.via_ibgp,
            other: path.other.map(|other| Box::new((*other).into())),
        }
    }
}

impl Sent<'_> {
    fn type5(self) -> Type5Path {
        Type5Path {
            attr: self.attr.into_owned(),
            via_ibgp: self.via_ibgp,
        }
    }
}

impl<'a> Exported<'a> {
    fn new(path: &BgpRib, attr: Cow<'a, bgp_packet::BgpAttr>) -> Self {
        Self {
            attr,
            weight: path.weight,
            tag: path.tag,
            rpki: path.rpki,
            via_ibgp: false,
            other: None,
        }
    }
}

/// Tables that use the imported winner instead of falling back to an
/// independent own path.
fn relay_sides(exporter: &VrfExporter, winner: &BgpRib) -> (bool, bool) {
    let from = import_source_of(winner.remote_id);
    let looped = exporter.domains.is_some_and(|d| d.looped(&winner.attr));
    (
        !looped && from.is_some_and(|src| exporter.reexport.to_vpn(src)),
        !looped && from.is_some_and(|src| exporter.reexport.to_evpn(src)),
    )
}

fn best_own<P: prefix_trie::Prefix + Copy>(candidates: &[BgpRib], med: MedPolicy) -> Option<usize> {
    LocalRibTable::<P>::best_matching(candidates, med, |r| !r.vrf_imported && r.nexthop_reachable)
        .map(|(i, _)| i)
}

/// Is what the VRF exports of `path` to `table` not for iBGP peers, because
/// an iBGP peer sent it ([`Reexport::ibgp_to_ibgp`])?
fn not_for_ibgp(exporter: &VrfExporter, path: &BgpRib, table: ImportSource) -> bool {
    path.vrf_imported
        && path.via_ibgp
        && import_source_of(path.remote_id)
            .is_some_and(|from| !exporter.reexport.ibgp_to_ibgp(from, table))
}

/// The best of the paths the VRF can export to `table`: its own, and the
/// imports [`Reexport`] sends there, without the looped ones. One for all
/// peers goes before those [`not_for_ibgp`] (`true`).
fn best_export<P: prefix_trie::Prefix + Copy>(
    exporter: &VrfExporter,
    table: ImportSource,
    candidates: &[BgpRib],
    med: MedPolicy,
) -> Option<(usize, bool)> {
    let eligible = |r: &BgpRib| {
        let exported = !r.vrf_imported
            || import_source_of(r.remote_id).is_some_and(|src| match table {
                ImportSource::Vpn => exporter.reexport.to_vpn(src),
                ImportSource::Evpn => exporter.reexport.to_evpn(src),
            });
        let looped = r.vrf_imported && exporter.domains.is_some_and(|d| d.looped(&r.attr));
        exported && !looped && r.nexthop_reachable
    };
    [false, true].into_iter().find_map(|restricted| {
        let (best, _) = LocalRibTable::<P>::best_matching(candidates, med, |r| {
            eligible(r) && not_for_ibgp(exporter, r, table) == restricted
        })?;
        Some((best, restricted))
    })
}

/// What a VRF exports for a prefix whose candidates changed: for each
/// table, the path, or `None` to withdraw. That is the best path,
/// unless it was imported. An ordinary VRF never re-originates an imported
/// route under its own RD: the copy would carry another PE's route with this
/// PE as the next hop, nothing would take it back when that PE withdraws (an
/// import does not touch the export), and two PEs importing each other's
/// copies would keep the prefix alive after both origins are gone. It
/// exports its best own candidate instead, or nothing. An `inter-as-hybrid`
/// or `gateway-pe` VRF does so on purpose, to the tables [`Reexport`] names
/// for where the route came from, and without its route targets and
/// reflection path ([`attr_for_reexport`]).
///
/// A VPN or Type-5 route that an iBGP peer sent goes from an
/// `inter-as-hybrid` VRF to both tables for eBGP peers alone
/// ([`BgpRib::via_ibgp`]), and only if the VRF has no other path for the
/// prefix ([`best_export`]), even where the other one is not the best. Two
/// ASBRs of one AS can each find the other's copy better than what the other
/// AS sent them. With the best path alone, both would take their own copy
/// back, and send it again once the other's is gone. The table does not
/// matter: what goes from the VPN to the EVPN table in one ASBR can come back
/// in the other. With `gateway-pe` as well, a route does go from one table to
/// the other for all peers.
///
/// With D-PATH (`VrfExporter::domains`), a route gets the domain it leaves,
/// and an import that has crossed one of the VRF's already is exported to
/// neither table (RFC 10039 §4, point 4).
fn vrf_exports<'a, P: prefix_trie::Prefix + Copy>(
    exporter: &VrfExporter,
    selected: &'a [BgpRib],
    candidates: &[BgpRib],
) -> Vec<(ExportTo, Option<Exported<'a>>)> {
    let Some(winner) = selected.first() else {
        return vec![(ExportTo::Both, None)];
    };
    let leave = |mut attr: Cow<'a, bgp_packet::BgpAttr>, from| {
        if let Some(domains) = &exporter.domains {
            domains.leave(attr.to_mut(), from);
        }
        attr
    };
    if !winner.vrf_imported {
        let own = Exported::new(winner, leave(Cow::Borrowed(&winner.attr), None));
        return vec![(ExportTo::Both, Some(own))];
    }
    let from = import_source_of(winner.remote_id);
    let export = |reexported: bool| {
        if reexported {
            let attr = Cow::Owned(attr_for_reexport(&winner.attr));
            return Some(Exported::new(winner, leave(attr, from)));
        }
        let best = best_own::<P>(candidates, exporter.med)?;
        let own = &candidates[best];
        let attr = Cow::Owned((*own.attr).clone());
        Some(Exported::new(own, leave(attr, None)))
    };
    // The path for `table` where the best one is not it, or not for all
    // peers.
    let beside = |table| {
        let (best, restricted) = best_export::<P>(exporter, table, candidates, exporter.med)?;
        let best = &candidates[best];
        let (attr, from) = if best.vrf_imported {
            let attr = attr_for_reexport(&best.attr);
            (attr, import_source_of(best.remote_id))
        } else {
            ((*best.attr).clone(), None)
        };
        let mut path = Exported::new(best, leave(Cow::Owned(attr), from));
        path.via_ibgp = restricted;
        Some(path)
    };
    if let Some(local) = &winner.local_import {
        // A local import goes to the EVPN table alone, and a looped one to
        // neither. The VRF's other paths go where they would without it.
        let vpn = (ExportTo::Vpn, beside(ImportSource::Vpn));
        if exporter.domains.is_some_and(|d| d.looped(&winner.attr)) {
            return vec![vpn, (ExportTo::Evpn, beside(ImportSource::Evpn))];
        }
        if winner.local_import_pending() {
            return vec![vpn, (ExportTo::LocalEvpn, None)];
        }
        // The local candidate ID names a VRF, not the original SAFI. Keep the
        // source domain and, for a route of the fabric, the iBGP restriction
        // across the leak. One of the core goes to all peers: no VRF takes a
        // local import back to the VPN table.
        let source = &local.path.winner;
        let from = source
            .vrf_imported
            .then(|| import_source_of(source.remote_id))
            .flatten();
        let attr = Cow::Owned(attr_for_reexport(&winner.attr));
        let mut import = Exported::new(winner, leave(attr, from));
        import.via_ibgp =
            source.vrf_imported && source.via_ibgp && from == Some(ImportSource::Evpn);
        let other = beside(ImportSource::Evpn);
        // As in the fabric's own case below: first what is for all peers.
        if import.via_ibgp && other.as_ref().is_some_and(|other| !other.via_ibgp) {
            return vec![vpn, (ExportTo::Evpn, other)];
        }
        import.other = other.map(Box::new);
        return vec![vpn, (ExportTo::LocalEvpn, Some(import))];
    }
    let (vpn, evpn) = relay_sides(exporter, winner);
    let side = |relayed, table| {
        if relayed && not_for_ibgp(exporter, winner, table) {
            beside(table)
        } else {
            export(relayed)
        }
    };
    let apart = not_for_ibgp(exporter, winner, ImportSource::Vpn)
        != not_for_ibgp(exporter, winner, ImportSource::Evpn);
    if vpn == evpn && !(vpn && apart) {
        return vec![(ExportTo::Both, side(vpn, ImportSource::Vpn))];
    }
    vec![
        (ExportTo::Vpn, side(vpn, ImportSource::Vpn)),
        (ExportTo::Evpn, side(evpn, ImportSource::Evpn)),
    ]
}

/// [`vrf_exports`] to the tables of `only`, through the export policies of
/// the VRF: the attributes each table gets, or `None` to withdraw, which is
/// also what a route the policy denies comes to. Where it denies a local
/// import, the VRF's other path goes.
fn vrf_exports_policed<'a, P: prefix_trie::Prefix + Copy + Into<ipnet::IpNet>>(
    exporter: &VrfExporter,
    only: ExportTo,
    prefix: P,
    selected: &'a [BgpRib],
    candidates: &[BgpRib],
) -> Vec<(ExportTo, Option<Sent<'a>>)> {
    let exports = vrf_exports::<P>(exporter, selected, candidates);
    if !exporter.policies.any_export() {
        return exports
            .into_iter()
            .filter_map(|(to, path)| Some((to.and(only)?, path.map(Sent::from))))
            .collect();
    }
    let prefix = prefix.into();
    let mut out = Vec::new();
    for (to, path) in &exports {
        for (side, source) in [
            (ExportTo::Vpn, ImportSource::Vpn),
            (ExportTo::Evpn, ImportSource::Evpn),
        ] {
            let Some(side) = to.and(only).and_then(|to| to.and(side)) else {
                continue;
            };
            let at = VrfPolicyUse::new(VrfPolicyTable::of(prefix, source), VrfPolicyDir::Export);
            let policed = |path: &Exported<'a>| {
                let attr = if exporter.policies.is_bound(at) {
                    let route = PolicyRoute {
                        source_vrf: None,
                        attr: path.attr.clone().into_owned(),
                        weight: path.weight,
                        tag: path.tag,
                        rpki: path.rpki,
                    };
                    Cow::Owned(exporter.policies.apply(at, prefix, route)?.attr)
                } else {
                    path.attr.clone()
                };
                Some(Sent {
                    attr,
                    via_ibgp: path.via_ibgp,
                    other: None,
                })
            };
            let other = path.as_ref().and_then(|path| path.other.as_deref());
            let other = other.and_then(policed);
            out.push(match path.as_ref().and_then(policed) {
                Some(mut sent) => {
                    sent.other = other.map(Box::new);
                    (side, Some(sent))
                }
                // A local import that is denied is as good as none.
                None if other.is_some() => (ExportTo::Evpn, other),
                None => (side, None),
            });
        }
    }
    out
}

/// Export `prefix` into the VPN and EVPN tables, or withdraw it, after this
/// VRF's candidates for it changed: `selected` is the new best-path result
/// and `candidates` every row, imported ones included. See [`vrf_exports`]
/// for what is exported.
pub fn vrf_export_best_v4(
    exporter: &VrfExporter,
    prefix: ipnet::Ipv4Net,
    selected: &[BgpRib],
    candidates: &[BgpRib],
) {
    vrf_export_to_v4(exporter, ExportTo::Both, prefix, selected, candidates);
}

/// IPv6 twin of [`vrf_export_best_v4`].
pub fn vrf_export_best_v6(
    exporter: &VrfExporter,
    prefix: ipnet::Ipv6Net,
    selected: &[BgpRib],
    candidates: &[BgpRib],
) {
    vrf_export_to_v6(exporter, ExportTo::Both, prefix, selected, candidates);
}

/// [`vrf_export_best_v4`] to the tables of `only`.
fn vrf_export_to_v4(
    exporter: &VrfExporter,
    only: ExportTo,
    prefix: ipnet::Ipv4Net,
    selected: &[BgpRib],
    candidates: &[BgpRib],
) {
    for (to, sent) in vrf_exports_policed(exporter, only, prefix, selected, candidates) {
        match sent {
            Some(sent) if to == ExportTo::LocalEvpn => {
                vrf_emit_local_type5(exporter, prefix.into(), sent)
            }
            Some(sent) => vrf_emit_export(exporter, prefix, &sent.attr, to, sent.via_ibgp),
            None => vrf_emit_withdraw(exporter, prefix, to),
        }
    }
}

/// IPv6 twin of [`vrf_export_to_v4`].
fn vrf_export_to_v6(
    exporter: &VrfExporter,
    only: ExportTo,
    prefix: ipnet::Ipv6Net,
    selected: &[BgpRib],
    candidates: &[BgpRib],
) {
    for (to, sent) in vrf_exports_policed(exporter, only, prefix, selected, candidates) {
        match sent {
            Some(sent) if to == ExportTo::LocalEvpn => {
                vrf_emit_local_type5(exporter, prefix.into(), sent)
            }
            Some(sent) => vrf_emit_export_v6(exporter, prefix, &sent.attr, to, sent.via_ibgp),
            None => vrf_emit_withdraw_v6(exporter, prefix, to),
        }
    }
}

/// Inverse of [`VrfExporter`] — references the global Bgp state
/// the shared `route_ipv4_update` path needs to fan a VPNv4
/// route out to every importing VRF task.
///
/// Carries `rib_known_vrfs` (for the RT intersection check) and
/// `vrf_registry` (for the per-VRF inbound senders). Both are
/// borrowed from the global `Bgp` for the span of one
/// `process_msg` call.
pub struct VrfImportDispatcher<'a> {
    pub rib_known_vrfs: &'a std::collections::BTreeMap<String, super::super::inst::RibKnownVrf>,
    pub vrf_registry: &'a std::collections::BTreeMap<String, super::spawn::BgpVrfHandle>,
}

/// Mirror a MUP (SAFI 85) best-path — or its withdrawal — into the
/// per-VRF tasks so `show bgp vrf <name> mup` reflects it. A route reaches
/// a VRF two ways, mirroring VPNv4/v6:
///   * **RT import** — every VRF whose `mup_import_rts` intersects the
///     route's RT extcomms (cross-VRF import + peer-learned routes).
///   * **RD origin** — when `origin_vrf` is `Some`, the VRF that locally
///     originated the route (its `rd` equals the route's RD) always
///     receives it, *regardless of route-targets*, because the route is
///     conceptually born in that VRF (an N6/N3 ST route, or a per-VRF
///     DSD/ISD segment route). The receive path passes `None` — a
///     peer-learned route has no local originating VRF — so it keys purely
///     on RTs; the originate path passes the RD-matched VRF name.
///
/// The per-VRF MUP RIB is authoritative for its own imported set (it owns
/// best-path selection); the global `Bgp` Loc-RIB stays the authoritative
/// advertiser. On withdrawal (`best` is `None`) the route's RTs are no
/// longer available, so `BgpVrfMsg::MupWithdraw` is flooded to every VRF —
/// the per-VRF removal is idempotent, so a VRF that never held the prefix
/// simply ignores it (this covers the RD-origin VRF too).
pub fn dispatch_mup(
    dispatcher: &VrfImportDispatcher<'_>,
    rd: bgp_packet::RouteDistinguisher,
    prefix: &bgp_packet::MupPrefix,
    best: Option<&super::super::route::BgpRib>,
    origin_vrf: Option<&str>,
    transport: &[crate::rib::nht::ResolvedNexthop],
    endpoint_transport: &[crate::rib::nht::ResolvedNexthop],
) {
    match best {
        Some(rib) => {
            let targets = super::super::inst::mup_dispatch_targets(
                dispatcher.rib_known_vrfs,
                &rib.attr.ecom,
                origin_vrf,
            );
            for vrf_name in targets {
                let Some(handle) = dispatcher.vrf_registry.get(&vrf_name) else {
                    continue;
                };
                let _ = handle.inbox.send(BgpVrfMsg::MupUpdate {
                    rd,
                    prefix: prefix.clone(),
                    rib: rib.clone(),
                    transport: transport.to_vec(),
                    endpoint_transport: endpoint_transport.to_vec(),
                });
            }
        }
        None => {
            for handle in dispatcher.vrf_registry.values() {
                let _ = handle.inbox.send(BgpVrfMsg::MupWithdraw {
                    rd,
                    prefix: prefix.clone(),
                });
            }
        }
    }
}

/// The (VRF, direction) pairs a PFCP session should originate ST routes in:
/// every `afi-safi mup route {st1|st2}` binding whose `network-instance`
/// matches the session's Network Instance, paired with its direction
/// (st1 = Encapsulation / st2 = Decapsulation) and st2 Direct-segment
/// ext-comm. This is the dual-ST fan-out, in either topology: one NI bound
/// by an st1 and an st2 VRF yields one target each, and one VRF binding
/// BOTH directions (single-N6 UPF, issue #1947) yields two targets under
/// the same VRF name. Pure (no I/O) so the correlation is unit testable;
/// [`dispatch_mup_session`] groups the targets per VRF into `MupOriginate`.
pub fn mup_session_targets(
    vrfs: &std::collections::BTreeMap<String, super::super::vrf_config::BgpVrfConfig>,
    session: &crate::mup_c::session::MupSession,
) -> Vec<(
    String,
    super::super::vrf_config::MupSrv6Direction,
    Option<bgp_packet::RouteDistinguisher>,
)> {
    let Some(ni) = session.network_instance.as_deref() else {
        return Vec::new();
    };
    vrfs.iter()
        .flat_map(|(name, cfg)| {
            cfg.mobile_uplane
                .routes
                .iter()
                .filter(|(_, binding)| binding.network_instance.as_deref() == Some(ni))
                .map(|(direction, binding)| (name.clone(), *direction, binding.mup_ext_comm))
        })
        .collect()
}

/// VRF-first MUP session dispatch: send each VRF that [`mup_session_targets`]
/// matches a `MupOriginate` with its resolved direction + st2 Direct-segment
/// ext-comm. The per-VRF task builds the RD-free ST NLRI and exports it back
/// via `MupExport`; the global export handler stamps the RD / export-RTs /
/// controller next-hop. One session can fan out to several VRFs (an st1 and an
/// st2 VRF sharing the NI). Replaces the old global `build_mup_origination` +
/// `originate_mup_route`.
/// The 6-octet Direct-segment id carried by a MUP Extended Community
/// (transitive type 0x0c, sub-type 0x00), if present — the id an ST2
/// route resolves to a DSD by. Mirrors the same-named helper in `show.rs`.
fn mup_direct_segment_id(attr: &bgp_packet::BgpAttr) -> Option<[u8; 6]> {
    attr.ecom
        .as_ref()?
        .0
        .iter()
        .find(|v| v.high_type == 0x0c && v.low_type == 0x00)
        .map(|v| v.val)
}

/// A single IP address as a host prefix (`/32` for IPv4, `/128` for IPv6).
fn host_net(addr: std::net::IpAddr) -> ipnet::IpNet {
    match addr {
        std::net::IpAddr::V4(a) => ipnet::IpNet::V4(ipnet::Ipv4Net::new(a, 32).unwrap()),
        std::net::IpAddr::V6(a) => ipnet::IpNet::V6(ipnet::Ipv6Net::new(a, 128).unwrap()),
    }
}

pub fn dispatch_mup_session(
    vrfs: &std::collections::BTreeMap<String, super::super::vrf_config::BgpVrfConfig>,
    vrf_registry: &std::collections::BTreeMap<String, super::spawn::BgpVrfHandle>,
    session: &crate::mup_c::session::MupSession,
) {
    // Group the per-direction targets by VRF so each matched VRF receives
    // ONE `MupOriginate` carrying its full desired direction set — the
    // per-VRF handler reconciles prior exports against exactly that set, so
    // a dual-direction VRF (issue #1947) must not see its directions as two
    // competing messages.
    let mut grouped: std::collections::BTreeMap<
        String,
        Vec<(
            super::super::vrf_config::MupSrv6Direction,
            Option<bgp_packet::RouteDistinguisher>,
        )>,
    > = std::collections::BTreeMap::new();
    for (name, direction, ext_comm) in mup_session_targets(vrfs, session) {
        grouped.entry(name).or_default().push((direction, ext_comm));
    }
    for (name, bindings) in grouped {
        let Some(handle) = vrf_registry.get(&name) else {
            continue;
        };
        let _ = handle.inbox.send(BgpVrfMsg::MupOriginate {
            session: session.clone(),
            bindings,
        });
    }
}

/// Withdraw the ST routes a PFCP session originated across all VRFs (Session
/// Deletion / association teardown). Broadcasts `MupWithdrawOriginate`; the
/// per-VRF removal is idempotent for a VRF that never originated for `seid`.
pub fn withdraw_mup_session(
    vrf_registry: &std::collections::BTreeMap<String, super::spawn::BgpVrfHandle>,
    seid: u64,
) {
    for handle in vrf_registry.values() {
        let _ = handle.inbox.send(BgpVrfMsg::MupWithdrawOriginate { seid });
    }
}

/// Tell one VRF task to originate (or refresh) its MUP Segment Discovery route
/// with the resolved config (VRF-first segment origination). The global gated
/// on the SID/locator/kernel-VRF/RD being ready; the VRF builds the RD-free
/// NLRI and exports it back via `MupExport`. No-op if the VRF task is gone.
pub fn dispatch_mup_segment(
    vrf_registry: &std::collections::BTreeMap<String, super::spawn::BgpVrfHandle>,
    vrf: &str,
    mode: super::super::vrf_config::MupSegmentMode,
    ext_comm: Option<bgp_packet::RouteDistinguisher>,
    interwork_prefix: Option<ipnet::IpNet>,
) {
    if let Some(handle) = vrf_registry.get(vrf) {
        let _ = handle.inbox.send(BgpVrfMsg::MupSegmentOriginate {
            mode,
            ext_comm,
            interwork_prefix,
        });
    }
}

/// Tell one VRF task to withdraw its MUP Segment Discovery route (a SID /
/// locator / kernel-VRF / config precondition dropped). No-op if the VRF task
/// is gone.
pub fn withdraw_mup_segment(
    vrf_registry: &std::collections::BTreeMap<String, super::spawn::BgpVrfHandle>,
    vrf: &str,
) {
    if let Some(handle) = vrf_registry.get(vrf) {
        let _ = handle.inbox.send(BgpVrfMsg::MupSegmentWithdraw);
    }
}

/// Per-rtype `remote_id` discriminator for redistribute-originated VRF
/// rows (matches the global `Bgp::redist_remote_id`), so connected /
/// static / IGP sources — and a `network` row at id 0 — coexist for
/// one prefix in the per-VRF shard without overwriting one another.
/// First synthetic `remote_id` for imported rows ([`BgpVrf::import_slots`]).
/// Everything below is reserved: 0 is the legacy shared-import id (and the
/// unknown-rtype redistribute fallback), 1..=6 are the per-rtype
/// redistribute identities of [`redist_remote_id`] — all under the same
/// `ORIGINATED_PEER` ident.
pub(in crate::bgp) const IMPORT_ID_BASE: u32 = 16;

/// Synthetic IDs with the high bit set belong to explicit local imports.
pub(super) const LOCAL_ID_BASE: u32 = 1 << 31;

/// The candidate id of origin-RD slot `slot`'s `source` import: two ids per
/// slot, EVPN then VPN (see [`BgpVrf::import_id`]).
fn import_id_of(slot: u32, source: ImportSource) -> u32 {
    let offset = match source {
        ImportSource::Evpn => 0,
        ImportSource::Vpn => 1,
    };
    assert!(slot < (LOCAL_ID_BASE - IMPORT_ID_BASE) / 2);
    IMPORT_ID_BASE + slot * 2 + offset
}

/// The table the import with candidate id `id` came from: the inverse of
/// [`import_id_of`].
fn import_source_of(id: u32) -> Option<ImportSource> {
    if id >= LOCAL_ID_BASE {
        None
    } else if (id - IMPORT_ID_BASE).is_multiple_of(2) {
        Some(ImportSource::Evpn)
    } else {
        Some(ImportSource::Vpn)
    }
}

pub(in crate::bgp) fn redist_remote_id(rtype: crate::rib::RibType) -> u32 {
    match rtype {
        crate::rib::RibType::Connected => 1,
        crate::rib::RibType::Static => 2,
        crate::rib::RibType::Ospf => 3,
        crate::rib::RibType::Isis => 4,
        crate::rib::RibType::Kernel => 5,
        crate::rib::RibType::Dhcp => 6,
        _ => 0,
    }
}

/// Map a configured redistribute source to the RIB route type the
/// subscription filters on.
pub(super) fn redist_source_rtype(source: BgpRedistSource) -> crate::rib::RibType {
    match source {
        BgpRedistSource::Kernel => crate::rib::RibType::Kernel,
        BgpRedistSource::Connected => crate::rib::RibType::Connected,
        BgpRedistSource::Static => crate::rib::RibType::Static,
        BgpRedistSource::Isis => crate::rib::RibType::Isis,
        BgpRedistSource::Ospf => crate::rib::RibType::Ospf,
        BgpRedistSource::Dhcp => crate::rib::RibType::Dhcp,
    }
}

/// A MED edit has separate effects on the installed paths, the paths
/// sent to CEs and the own path exported behind an imported winner.
struct MedChange {
    selected: Vec<BgpRib>,
    export: Option<ExportTo>,
    fib: bool,
    ce: bool,
}

fn med_change<P: prefix_trie::Prefix + Copy>(
    table: &mut LocalRibTable<P>,
    prefix: P,
    previous: MedPolicy,
    exporter: &VrfExporter,
) -> Option<MedChange> {
    let current = table.med_policy();
    // The publication excludes siblings and may move independently.
    table.6.record(prefix);
    let winner = table.1.get(&prefix)?;
    let key = |r: &BgpRib| (r.ident, r.remote_id);
    let old = key(winner);
    let paths = table.candidates(prefix);
    let export = if winner.vrf_imported {
        let (vpn, evpn) = relay_sides(exporter, winner);
        let own = best_own::<P>(paths, previous) != best_own::<P>(paths, current);
        let moved = |relayed, table| {
            let beside = |med| best_export::<P>(exporter, table, paths, med);
            // See `vrf_exports`.
            if winner.local_import.is_some() {
                beside(previous) != beside(current)
            } else if relayed {
                not_for_ibgp(exporter, winner, table) && beside(previous) != beside(current)
            } else {
                own
            }
        };
        match (
            moved(vpn, ImportSource::Vpn),
            moved(evpn, ImportSource::Evpn),
        ) {
            (true, true) => Some(ExportTo::Both),
            (true, false) => Some(ExportTo::Vpn),
            (false, true) => Some(ExportTo::Evpn),
            (false, false) => None,
        }
    } else {
        None
    };
    if !table.winner_would_change(prefix, current) {
        return export.map(|to| MedChange {
            selected: vec![winner.clone()],
            export: Some(to),
            fib: false,
            ce: false,
        });
    }
    // With multipath enabled winner_would_change is conservative.
    let legs: std::collections::BTreeSet<_> =
        paths.iter().filter(|r| r.multipath).map(key).collect();
    let selected = table.select_best_path(prefix);
    let ce = selected.first().map(key) != Some(old);
    let fib = ce
        || selected
            .iter()
            .skip(1)
            .map(key)
            .collect::<std::collections::BTreeSet<_>>()
            != legs;
    let export = if ce { Some(ExportTo::Both) } else { export };
    (fib || export.is_some()).then_some(MedChange {
        selected,
        export,
        fib,
        ce,
    })
}

impl BgpVrf {
    /// Build a `BgpVrf` and the matching inbound sender. The
    /// caller (`spawn_bgp_vrf`) keeps the `BgpVrfInbox`, hands the
    /// `BgpVrf` to [`serve_vrf`], and stashes the inbox in a
    /// per-VRF registry so cross-task messages can locate this
    /// task.
    pub fn new(
        name: String,
        ctx: ProtoContext,
        router_id: Ipv4Addr,
        asn: u32,
        label: u32,
        global_tx: UnboundedSender<BgpGlobalMsg>,
        rib_rx: UnboundedReceiver<super::super::super::rib::api::RibRx>,
    ) -> (Self, BgpVrfInbox) {
        let (inbox_tx, global_rx) = BgpVrfInbox::channel();
        let (tx, rx) = mpsc::channel(8192);
        // Liveness-timer traffic is tiny (a few events per peer per
        // keepalive interval); 1024 absorbs any realistic burst.
        let (ptx, prx) = mpsc::channel(1024);
        let policy_chan = crate::policy::PolicyRxChannel::new();
        let (bfd_notifier, bfd_event_rx) = mpsc::unbounded_channel();
        let (accept_tx, accept_rx) = mpsc::unbounded_channel();
        // A context that is not bound to a VRF device is the one a task
        // is given while its kernel VRF does not exist.
        let no_vrf = !ctx.is_vrf_bound();
        let local_rib = LocalRib {
            vrf_nexthops: Some(super::nht::VrfNexthops::new(
                format!("bgp:vrf:{name}"),
                ctx.vrf_id(),
            )),
            ..Default::default()
        };
        let mut shard = BgpShard::default();
        let med = MedPolicy::current();
        shard.v4.set_vrf_med(med);
        shard.v6.set_vrf_med(med);
        let vrf = Self {
            name,
            ctx,
            peers: PeerMap::new(),
            local_rib,
            shard,
            // Default all-off; `spawn_bgp_vrf` seeds it from the
            // instance config and `BgpVrfMsg::Tracing` refreshes it.
            tracing: Default::default(),
            router_id,
            // Default unset; `spawn_bgp_vrf` sets it from the VRF config.
            rd: None,
            // Default End.DT46; `spawn_bgp_vrf` sets it from the VRF config.
            dataplane: super::super::vrf_config::MupDataplane::default(),
            cm: ConfigChannel::new(),
            show: ShowChannel::new(),
            global_tx,
            global_rx,
            rib_rx,
            tx,
            rx,
            pending_stops: std::collections::BTreeSet::new(),
            no_vrf,
            // A placeholder: `spawn_bgp_vrf` says how the VRF is named.
            snmp: None,
            bmp: crate::bgp::bmp::Bmp::of_a_vrf("", None),
            ptx,
            prx,
            asn,
            label,
            // Default none; `spawn_bgp_vrf` sets it from the VRF config.
            reexport: Reexport::default(),
            domains: None,
            policies: Default::default(),
            attr_store: BgpAttrStore::new(),
            update_groups: super::super::update_group::empty_map(),
            interface_addrs: InterfaceAddrs::new(),
            source_interfaces: Default::default(),
            local: Default::default(),
            import_slots: std::collections::BTreeMap::new(),
            import_transport_v4: std::collections::BTreeMap::new(),
            import_transport_v6: std::collections::BTreeMap::new(),
            color_policy: Default::default(),
            flex_algo_srv6_routes: Default::default(),
            // `rpki_attach` puts a subscribed channel in its place.
            rpki_rx: mpsc::unbounded_channel().1,
            policy_tx: None,
            policy_rx: policy_chan.rx,
            policy_reply_tx: policy_chan.tx,
            bfd_client_tx: None,
            bfd_event_rx,
            bfd_notifier,
            key_chains: std::collections::BTreeMap::new(),
            accept_tx,
            accept_rx,
            listen_fd_v4: None,
            listen_fd_v6: None,
            listen_tasks: Vec::new(),
            mup_originated: std::collections::BTreeMap::new(),
            mup_segment_prefix: None,
            mup_st1_isd_installed: std::collections::BTreeMap::new(),
            mup_segment_transport: std::collections::BTreeMap::new(),
            mup_st2_dsd_installed: std::collections::BTreeMap::new(),
            mup_gtp_pdr_installed: std::collections::BTreeMap::new(),
            mup_segment_catalog: Default::default(),
            mup_endpoint_transport: std::collections::BTreeMap::new(),
            mup_gtp_encap_installed: std::collections::BTreeMap::new(),
            mup_gtp_srgw_default: (None, None),
        };
        (vrf, inbox_tx)
    }

    /// Withdraw every controller ST route this VRF exported for `seid`: emit a
    /// `WithdrawMupExport` for each tracked RD-free prefix so the global
    /// SAFI-85 RIB removes it and re-runs best-path. No-op when nothing was
    /// originated for the session.
    fn withdraw_mup_originate(&mut self, seid: u64) {
        let Some(prefixes) = self.mup_originated.remove(&seid) else {
            return;
        };
        for prefix in prefixes {
            let _ = self.global_tx.send(BgpGlobalMsg::WithdrawMupExport {
                vrf: self.name.clone(),
                prefix,
            });
        }
    }

    /// Reconcile ST1→ISD encap FIB entries for this VRF. A selected ST1
    /// whose GTP endpoint (gNB) address is covered (longest-match) by an
    /// imported ISD's prefix (the gNB N3 network) has its **UE prefix**
    /// steered into that ISD's End.DT46 SID: install a resolved-underlay seg6
    /// H.Encaps route for the UE prefix (`dst = UE prefix, via <underlay
    /// egress> encap seg6 segs [SID]`) into this VRF's table, so downlink
    /// traffic to the UE is encapsulated toward the gNB's segment. The lookup
    /// *key* is the endpoint (draft §3.3.9); the FIB *destination* is the UE
    /// prefix (the Prefix field, §3.1.3). The ISD is remote (received from
    /// the access-side PE), so the encap resolves through the global-supplied
    /// `mup_segment_transport`; an unresolved ISD next-hop yields no install.
    /// Diff-gated against `mup_st1_isd_installed`. Mirrors the show-side
    /// resolution in `render_mup_table`; the ST2→DSD reconcile is the uplink
    /// twin (dst = the ST2 endpoint, matched by Direct-segment id).
    fn reconcile_mup_st1_isd(&mut self) {
        self.reconcile_mup_st1_isd_filtered(&|_| true);
    }

    /// [`Self::reconcile_mup_st1_isd`] with an `allow` filter over UE
    /// prefixes: the `dataplane gtp` SRGW composite passes exactly the
    /// remote-steered set (local GTP handles the rest), the `end-dt46`
    /// dataplane passes everything. A previously-installed entry the filter
    /// no longer allows is withdrawn by the ordinary stale sweep.
    fn reconcile_mup_st1_isd_filtered(&mut self, allow: &dyn Fn(&ipnet::IpNet) -> bool) {
        use std::net::Ipv6Addr;
        type Transport = Vec<crate::rib::nht::ResolvedNexthop>;
        // Index imported ISDs by their advertised prefix → (service SIDs,
        // transport). Only an ISD with at least one SID and a resolved
        // underlay transport qualifies. All SIDs are kept (an ISD may split
        // End.DT4 + End.DT6 instead of one End.DT46); the per-ST1 pick
        // below matches the UE prefix's family.
        let mut isd_index: Vec<(ipnet::IpNet, Vec<(Ipv6Addr, u16)>, Transport)> = Vec::new();
        for (rd, table) in self.local_rib.mup.iter() {
            for (prefix, rib) in table.selected.iter() {
                let bgp_packet::MupPrefix::Isd { prefix: isd_prefix } = prefix else {
                    continue;
                };
                let sids: Vec<_> = rib.attr.srv6_l3_sids().collect();
                if sids.is_empty() {
                    continue;
                }
                let Some(transport) = self.mup_segment_transport.get(&(*rd, prefix.clone())) else {
                    continue;
                };
                if transport.is_empty() {
                    continue;
                }
                isd_index.push((*isd_prefix, sids, transport.clone()));
            }
        }
        // Desired: each selected ST1 UE prefix → the most-specific covering
        // ISD's (SID, transport).
        let mut desired: std::collections::BTreeMap<ipnet::IpNet, (Ipv6Addr, Transport)> =
            std::collections::BTreeMap::new();
        if !isd_index.is_empty() {
            for (prefix, rib) in self.local_rib.mup.values().flat_map(|t| t.selected.iter()) {
                // Resolve on the ST1 GTP endpoint (gNB) — the ISD advertises
                // the gNB N3 network, so the endpoint is what falls inside it
                // (draft §3.3.9; also handles a mixed-AFI IPv6-UE /
                // IPv4-endpoint route) — but install the *UE prefix* as the
                // FIB destination (§3.1.3): downlink traffic to the UE is
                // steered toward the gNB's segment. The endpoint is off the
                // ST1 route key (§3.2.1), so read it from the path. The SID
                // must be able to decap the UE family (End.DT4 for a v4 UE /
                // End.DT6 for v6 / End.DT46 for either) — an ISD without a
                // compatible SID is skipped, letting a less-specific covering
                // ISD with one win rather than installing a blackhole.
                if let bgp_packet::MupPrefix::T1st { prefix: ue } = prefix
                    && let Some(st1) = &rib.mup_st1
                    && let Some((sid, transport)) = isd_index
                        .iter()
                        .filter(|(p, _, _)| p.contains(&st1.endpoint))
                        .filter_map(|(p, sids, transport)| {
                            bgp_packet::srv6_l3_sid_for_dest(
                                sids,
                                matches!(ue, ipnet::IpNet::V4(_)),
                            )
                            .map(|(sid, _behavior)| (p, sid, transport))
                        })
                        .max_by_key(|(p, _, _)| p.prefix_len())
                        .map(|(_p, sid, transport)| (sid, transport))
                    && allow(ue)
                {
                    desired.insert(*ue, (sid, transport.clone()));
                }
            }
        }
        // Withdraw entries no longer desired (or whose SID changed).
        let stale: Vec<ipnet::IpNet> = self
            .mup_st1_isd_installed
            .iter()
            .filter(|(ue, sid)| desired.get(*ue).map(|(s, _)| s) != Some(*sid))
            .map(|(ue, _)| *ue)
            .collect();
        for ue in stale {
            self.mup_encap_withdraw(ue);
            self.mup_st1_isd_installed.remove(&ue);
        }
        // Install new / changed entries.
        for (ue, (sid, transport)) in &desired {
            if self.mup_st1_isd_installed.get(ue) == Some(sid) {
                continue;
            }
            self.mup_encap_install(*ue, *sid, transport);
            self.mup_st1_isd_installed.insert(*ue, *sid);
        }
    }

    /// Withdraw a previously-installed ST1→ISD encap entry. The RIB dels
    /// the kernel route using its own stored nexthop, so a valueless stub
    /// (like `fib_install_v4`'s withdraw) is enough to trigger it.
    /// Withdraw a previously-installed MUP encap entry (ST1→ISD or
    /// ST2→DSD). The RIB dels the kernel route using its own stored
    /// nexthop, so a valueless stub (like `fib_install_v4`'s withdraw) is
    /// enough to trigger it.
    fn mup_encap_withdraw(&self, dst: ipnet::IpNet) {
        let mut stub = crate::rib::entry::RibEntry::new(crate::rib::RibType::Bgp);
        stub.valid = false;
        match dst {
            ipnet::IpNet::V4(prefix) => {
                let _ = self
                    .ctx
                    .rib
                    .send(crate::rib::Message::Ipv4Del { prefix, rib: stub });
            }
            ipnet::IpNet::V6(prefix) => {
                let _ = self
                    .ctx
                    .rib
                    .send(crate::rib::Message::Ipv6Del { prefix, rib: stub });
            }
        }
    }

    /// Reconcile ST2→DSD encap FIB entries for this VRF. A selected ST2
    /// whose Direct-segment id (MUP Extended Community) matches an imported
    /// DSD is steered into that DSD's End.DT46 SID: install a resolved-
    /// underlay seg6 H.Encaps route for the ST2 endpoint (`dst = endpoint
    /// /32|/128, via <underlay egress> encap seg6 segs [SID]`) into this
    /// VRF's table. The DSD is remote, so the encap resolves through the
    /// global-supplied `mup_segment_transport`; an unresolved DSD next-hop
    /// yields no install. Diff-gated against `mup_st2_dsd_installed`. The
    /// prefix-containment twin is `reconcile_mup_st1_isd`; both mirror the
    /// show-side resolution in `render_mup_table`.
    fn reconcile_mup_st2_dsd(&mut self) {
        use std::net::Ipv6Addr;
        type Transport = Vec<crate::rib::nht::ResolvedNexthop>;
        // Index imported DSDs by Direct-segment id → (service SIDs,
        // transport). Only a DSD with at least one SID and a resolved
        // underlay transport qualifies. All SIDs are kept (a DSD may split
        // End.DT4 + End.DT6 instead of one End.DT46); the per-ST2 pick
        // below matches the endpoint's family.
        let mut dsd_index: std::collections::BTreeMap<[u8; 6], (Vec<(Ipv6Addr, u16)>, Transport)> =
            std::collections::BTreeMap::new();
        for (rd, table) in self.local_rib.mup.iter() {
            for (prefix, rib) in table.selected.iter() {
                if !matches!(prefix, bgp_packet::MupPrefix::Dsd { .. }) {
                    continue;
                }
                let Some(seg) = mup_direct_segment_id(&rib.attr) else {
                    continue;
                };
                let sids: Vec<_> = rib.attr.srv6_l3_sids().collect();
                if sids.is_empty() {
                    continue;
                }
                let Some(transport) = self.mup_segment_transport.get(&(*rd, prefix.clone())) else {
                    continue;
                };
                if transport.is_empty() {
                    continue;
                }
                dsd_index.insert(seg, (sids, transport.clone()));
            }
        }
        // Desired: each selected ST2 whose Direct-segment id matches a DSD →
        // the ST2 endpoint host prefix → (SID, transport). The SID must be
        // able to decap the endpoint's family (the installed FIB
        // destination); a DSD without a compatible SID yields no install.
        let mut desired: std::collections::BTreeMap<ipnet::IpNet, (Ipv6Addr, Transport)> =
            std::collections::BTreeMap::new();
        if !dsd_index.is_empty() {
            for table in self.local_rib.mup.values() {
                for (prefix, rib) in table.selected.iter() {
                    if let bgp_packet::MupPrefix::T2st { endpoint, .. } = prefix
                        && let Some(seg) = mup_direct_segment_id(&rib.attr)
                        && let Some((sids, transport)) = dsd_index.get(&seg)
                        && let Some((sid, _behavior)) =
                            bgp_packet::srv6_l3_sid_for_dest(sids, endpoint.is_ipv4())
                    {
                        desired.insert(host_net(*endpoint), (sid, transport.clone()));
                    }
                }
            }
        }
        // Withdraw entries no longer desired (or whose SID changed).
        let stale: Vec<ipnet::IpNet> = self
            .mup_st2_dsd_installed
            .iter()
            .filter(|(ep, sid)| desired.get(*ep).map(|(s, _)| s) != Some(*sid))
            .map(|(ep, _)| *ep)
            .collect();
        for ep in stale {
            self.mup_encap_withdraw(ep);
            self.mup_st2_dsd_installed.remove(&ep);
        }
        // Install new / changed entries.
        for (ep, (sid, transport)) in &desired {
            if self.mup_st2_dsd_installed.get(ep) == Some(sid) {
                continue;
            }
            self.mup_encap_install(*ep, *sid, transport);
            self.mup_st2_dsd_installed.insert(*ep, *sid);
        }
    }

    /// Program the real GTP-U datapath for a `dataplane gtp` VRF via cradle:
    /// the ST2 uplink decap (`H.M.GTP4.D`) and the ST1 downlink encap
    /// (`GTP4.E`). Runs in place of the End.DT46 reconcilers when the VRF's
    /// `dataplane` is `gtp`.
    fn reconcile_mup_gtp(&mut self) {
        self.reconcile_mup_gtp_uplink();
        // The SRGW composite, downlink: an ST1 whose gNB endpoint is covered
        // by a REMOTE interwork segment (a received ISD with a usable SID
        // and resolved transport) — and not by this node's own catalog —
        // steers via SRv6 H.Encaps toward that segment instead of local GTP
        // encap; the segment owner performs the GTP conversion. Local
        // segments win: this node IS the interwork there.
        let remote = self.mup_remote_isd_st1_ues();
        self.reconcile_mup_gtp_downlink_excluding(&remote);
        self.reconcile_mup_st1_isd_filtered(&|ue| remote.contains(ue));
        // The SRGW composite, uplink: ST2s resolving to a REMOTE direct
        // segment get default H.Encaps routes in this table, so decapped
        // traffic rides SRv6 to the anchor.
        self.reconcile_mup_gtp_srgw_uplink();
    }

    /// UE prefixes of selected ST1s the SRGW composite steers via SRv6: the
    /// gNB endpoint is covered by an ISD in this VRF's RIB carrying a SID
    /// able to decap the UE's family plus a resolved underlay transport, and
    /// NOT by this node's own interwork catalog (a locally-owned segment
    /// performs the GTP conversion here — including the ISD this node
    /// originates itself, whose prefix the catalog carries).
    fn mup_remote_isd_st1_ues(&self) -> std::collections::BTreeSet<ipnet::IpNet> {
        use std::net::Ipv6Addr;
        let mut out = std::collections::BTreeSet::new();
        let mut isds: Vec<(ipnet::IpNet, Vec<(Ipv6Addr, u16)>)> = Vec::new();
        for (rd, table) in self.local_rib.mup.iter() {
            for (prefix, rib) in table.selected.iter() {
                if let bgp_packet::MupPrefix::Isd { prefix: p } = prefix {
                    let sids: Vec<_> = rib.attr.srv6_l3_sids().collect();
                    if sids.is_empty() {
                        continue;
                    }
                    let Some(t) = self.mup_segment_transport.get(&(*rd, prefix.clone())) else {
                        continue;
                    };
                    if t.is_empty() {
                        continue;
                    }
                    isds.push((*p, sids));
                }
            }
        }
        if isds.is_empty() {
            return out;
        }
        for table in self.local_rib.mup.values() {
            for (prefix, rib) in table.selected.iter() {
                if let bgp_packet::MupPrefix::T1st { prefix: ue } = prefix
                    && let Some(st1) = &rib.mup_st1
                {
                    if self
                        .mup_segment_catalog
                        .interwork
                        .iter()
                        .any(|e| e.prefix.is_some_and(|p| p.contains(&st1.endpoint)))
                    {
                        continue;
                    }
                    if isds.iter().any(|(p, sids)| {
                        p.contains(&st1.endpoint)
                            && bgp_packet::srv6_l3_sid_for_dest(
                                sids,
                                matches!(ue, ipnet::IpNet::V4(_)),
                            )
                            .is_some()
                    }) {
                        out.insert(*ue);
                    }
                }
            }
        }
        out
    }

    /// SRGW composite, uplink: this VRF's selected ST2s resolve (by
    /// Direct-segment id) to a REMOTE direct segment — a DSD in this VRF's
    /// RIB with usable SIDs and resolved transport, and no matching segment
    /// in the local catalog. The decap PDR already lands the inner packet in
    /// this VRF's table; install default v4+v6 H.Encaps routes toward the
    /// DSD's SID so every decapped packet rides SRv6 to the anchor
    /// (draft §3.3.12 on the SRGW). Diff-gated per family on the resolved
    /// SID in `mup_gtp_srgw_default`.
    fn reconcile_mup_gtp_srgw_uplink(&mut self) {
        use std::net::Ipv6Addr;
        type Transport = Vec<crate::rib::nht::ResolvedNexthop>;
        let mut dsd_index: std::collections::BTreeMap<[u8; 6], (Vec<(Ipv6Addr, u16)>, Transport)> =
            std::collections::BTreeMap::new();
        for (rd, table) in self.local_rib.mup.iter() {
            for (prefix, rib) in table.selected.iter() {
                if !matches!(prefix, bgp_packet::MupPrefix::Dsd { .. }) {
                    continue;
                }
                let Some(seg) = mup_direct_segment_id(&rib.attr) else {
                    continue;
                };
                let sids: Vec<_> = rib.attr.srv6_l3_sids().collect();
                if sids.is_empty() {
                    continue;
                }
                let Some(t) = self.mup_segment_transport.get(&(*rd, prefix.clone())) else {
                    continue;
                };
                if t.is_empty() {
                    continue;
                }
                dsd_index.insert(seg, (sids, t.clone()));
            }
        }
        // Desired: the first selected ST2 whose Direct-segment id matches a
        // remote DSD and is NOT claimed by a local direct segment.
        let mut want: Option<(Vec<(Ipv6Addr, u16)>, Transport)> = None;
        'outer: for table in self.local_rib.mup.values() {
            for (prefix, rib) in table.selected.iter() {
                if !matches!(prefix, bgp_packet::MupPrefix::T2st { .. }) {
                    continue;
                }
                let Some(seg) = mup_direct_segment_id(&rib.attr) else {
                    continue;
                };
                if self.mup_segment_catalog.direct_table(&seg).is_some() {
                    continue;
                }
                if let Some(entry) = dsd_index.get(&seg) {
                    want = Some(entry.clone());
                    break 'outer;
                }
            }
        }
        let v4_default: ipnet::IpNet = ipnet::IpNet::V4("0.0.0.0/0".parse().unwrap());
        let v6_default: ipnet::IpNet = ipnet::IpNet::V6("::/0".parse().unwrap());
        let desired = want
            .map(|(sids, transport)| {
                (
                    bgp_packet::srv6_l3_sid_for_dest(&sids, true)
                        .map(|(s, _)| (s, transport.clone())),
                    bgp_packet::srv6_l3_sid_for_dest(&sids, false).map(|(s, _)| (s, transport)),
                )
            })
            .unwrap_or((None, None));
        let (want_v4, want_v6) = desired;
        let (have_v4, have_v6) = self.mup_gtp_srgw_default;
        if have_v4 != want_v4.as_ref().map(|(s, _)| *s) {
            if have_v4.is_some() {
                self.mup_encap_withdraw(v4_default);
            }
            if let Some((sid, transport)) = &want_v4 {
                self.mup_encap_install(v4_default, *sid, transport);
            }
            self.mup_gtp_srgw_default.0 = want_v4.map(|(s, _)| s);
        }
        if have_v6 != want_v6.as_ref().map(|(s, _)| *s) {
            if have_v6.is_some() {
                self.mup_encap_withdraw(v6_default);
            }
            if let Some((sid, transport)) = &want_v6 {
                self.mup_encap_install(v6_default, *sid, transport);
            }
            self.mup_gtp_srgw_default.1 = want_v6.map(|(s, _)| s);
        }
    }

    /// Install GTP-U decap PDRs for a `dataplane gtp` VRF — the ST2 uplink
    /// (`H.M.GTP4.D`). Each selected Type-2 ST route's `(endpoint, TEID)`
    /// becomes a cradle PDR, resolved against the segment catalog
    /// (docs/design/bgp-mup-gtp-segment-resolution-plan.md §3.2/§3.3):
    ///
    ///   * **match context** — when THIS VRF declares a `segment interwork`,
    ///     the PDR is scoped to that segment's GTP-side context: its
    ///     `lookup-network-instance` VRF's table when named (the
    ///     split/GTP-gateway shape), else this VRF's own (GTP-U terminates
    ///     on its ports); otherwise VRF 0 (N3 in the global table — the
    ///     single-N6 shape).
    ///   * **decap target** — the direct segment whose Direct-segment id
    ///     matches the ST2's MUP Extended Community (the DSD correlation,
    ///     draft §3.3.12), else this VRF's own table.
    ///
    /// Cradle-only (the kernel has no GTP action), diff-gated against
    /// `mup_gtp_pdr_installed`.
    fn reconcile_mup_gtp_uplink(&mut self) {
        use std::net::IpAddr;
        let own_table = self.ctx.vrf_id();
        let match_vrf = self
            .mup_segment_catalog
            .gtp_context_of(&self.name)
            .unwrap_or(0);
        // Desired PDRs: each selected ST2 with a non-zero TEID, mapped to its
        // resolved inner-lookup table. The endpoint's family picks the outer
        // (v4 → `GTP_PDR`, v6 → `GTP_PDR6`) at the cradle seam.
        let mut desired: std::collections::BTreeMap<(u32, IpAddr, u32), u32> =
            std::collections::BTreeMap::new();
        for table in self.local_rib.mup.values() {
            for (prefix, rib) in table.selected.iter() {
                if let bgp_packet::MupPrefix::T2st { endpoint, teid } = prefix
                    && *teid != 0
                {
                    let inner = mup_direct_segment_id(&rib.attr)
                        .and_then(|seg| self.mup_segment_catalog.direct_table(&seg))
                        .unwrap_or(own_table);
                    desired.insert((match_vrf, *endpoint, *teid), inner);
                }
            }
        }
        // Withdraw PDRs whose key is no longer desired (a catalog change
        // re-keys the match context, so the old-context entry must go). An
        // inner-table change alone re-installs in place below — the cradle
        // map insert overwrites.
        let stale: Vec<(u32, IpAddr, u32)> = self
            .mup_gtp_pdr_installed
            .keys()
            .filter(|k| !desired.contains_key(*k))
            .copied()
            .collect();
        for (mv, dst, teid) in stale {
            let _ = self.ctx.rib.send(crate::rib::Message::CradleGtpPdrDel {
                dst,
                teid,
                match_vrf: mv,
            });
            self.mup_gtp_pdr_installed.remove(&(mv, dst, teid));
        }
        // Install new / retargeted PDRs.
        for ((mv, dst, teid), inner) in &desired {
            if self.mup_gtp_pdr_installed.get(&(*mv, *dst, *teid)) == Some(inner) {
                continue;
            }
            let _ = self.ctx.rib.send(crate::rib::Message::CradleGtpPdrAdd {
                dst: *dst,
                teid: *teid,
                table_id: *inner,
                match_vrf: *mv,
            });
            self.mup_gtp_pdr_installed
                .insert((*mv, *dst, *teid), *inner);
        }
    }

    /// Install GTP-U encap routes for a `dataplane gtp` VRF — the ST1 downlink
    /// (`GTP4.E` / `GTP6.E`, by the tunnel's family). Each selected Type-1 ST
    /// route with a non-zero TEID, a GTP endpoint (gNB) and a same-family
    /// source becomes a cradle GTP encap route: traffic to the UE prefix (v4
    /// or v6) in this VRF's table is wrapped in an outer IPv4/IPv6 +
    /// UDP(2152) + GTP-U(TEID) header toward the endpoint (sourced from the
    /// ST1 source), forwarded over the endpoint's resolved underlay
    /// (`mup_endpoint_transport`, register-then-gate on the global NHT). An
    /// unresolved endpoint, a missing source or a family-mismatched
    /// endpoint/source pair yields no install. Cradle-only, diff-gated
    /// against `mup_gtp_encap_installed`. The ST1 endpoint is the lookup key;
    /// the UE prefix is the FIB destination (draft §3.1.3 / §3.3.9) — the
    /// same key/destination split as `reconcile_mup_st1_isd`, but a real GTP
    /// tunnel instead of the End.DT46 stand-in.
    fn reconcile_mup_gtp_downlink_excluding(
        &mut self,
        skip: &std::collections::BTreeSet<ipnet::IpNet>,
    ) {
        let table_id = self.ctx.vrf_id();
        // Desired encaps: each selected ST1 whose GTP endpoint has resolved
        // to an underlay next-hop → the cradle encap key. `skip` holds the
        // UE prefixes the SRGW composite steers via SRv6 instead — a
        // previously GTP-installed entry that moves there is withdrawn by
        // the stale sweep.
        let mut desired: std::collections::BTreeMap<ipnet::IpNet, MupGtpEncapKey> =
            std::collections::BTreeMap::new();
        for (rd, table) in self.local_rib.mup.iter() {
            for (prefix, rib) in table.selected.iter() {
                let bgp_packet::MupPrefix::T1st { prefix: ue } = prefix else {
                    continue;
                };
                if skip.contains(ue) {
                    continue;
                }
                let Some(st1) = &rib.mup_st1 else {
                    continue;
                };
                let endpoint = st1.endpoint;
                let Some(src) = st1.source else {
                    continue;
                };
                // The outer header has ONE family — both tunnel ends must
                // share it (the codec permits mixed, e.g. a v6 UE behind a
                // v4 tunnel, but not a mixed outer).
                if endpoint.is_ipv4() != src.is_ipv4() {
                    continue;
                }
                if st1.teid == 0 {
                    continue;
                }
                // The gNB endpoint must have resolved to an underlay egress
                // (register-then-gate); take the first (primary) next-hop.
                let Some(nh) = self
                    .mup_endpoint_transport
                    .get(&(*rd, prefix.clone()))
                    .and_then(|t| t.first())
                else {
                    continue;
                };
                let gw = (!nh.addr.is_unspecified()).then_some(nh.addr);
                desired.insert(*ue, (src, endpoint, st1.teid, gw, nh.ifindex));
            }
        }
        // Withdraw encaps no longer desired (or whose key changed).
        let stale: Vec<ipnet::IpNet> = self
            .mup_gtp_encap_installed
            .iter()
            .filter(|(ue, key)| desired.get(*ue) != Some(*key))
            .map(|(ue, _)| *ue)
            .collect();
        for ue in stale {
            let _ = self.ctx.rib.send(crate::rib::Message::CradleGtpEncapDel {
                prefix: ue,
                table_id,
            });
            self.mup_gtp_encap_installed.remove(&ue);
        }
        // Install new / changed encaps.
        for (ue, key) in &desired {
            if self.mup_gtp_encap_installed.get(ue) == Some(key) {
                continue;
            }
            let (gtp_src, gtp_dst, teid, gw, oif) = *key;
            let _ = self.ctx.rib.send(crate::rib::Message::CradleGtpEncapAdd {
                prefix: *ue,
                table_id,
                gtp_src,
                gtp_dst,
                teid,
                gw,
                oif,
            });
            self.mup_gtp_encap_installed.insert(*ue, *key);
        }
    }

    /// Build + send the resolved-underlay seg6 H.Encaps RibEntry for one MUP
    /// encap binding (ST2→DSD endpoint or ST1→ISD UE prefix) into this VRF's
    /// table. The remote segment's End.DT46 SID rides an `H.Encaps` toward
    /// the resolved underlay egress(es) — the SRv6-L3VPN dataplane shape
    /// ([`build_srv6_vpn_fib_entry`]). A no-op when the transport doesn't
    /// resolve to any egress.
    fn mup_encap_install(
        &self,
        dst: ipnet::IpNet,
        sid: std::net::Ipv6Addr,
        transport: &[crate::rib::nht::ResolvedNexthop],
    ) {
        let Some(entry) = super::super::route::build_srv6_vpn_fib_entry(sid, transport) else {
            return;
        };
        match dst {
            ipnet::IpNet::V4(prefix) => {
                let _ = self
                    .ctx
                    .rib
                    .send(crate::rib::Message::Ipv4Add { prefix, rib: entry });
            }
            ipnet::IpNet::V6(prefix) => {
                let _ = self
                    .ctx
                    .rib
                    .send(crate::rib::Message::Ipv6Add { prefix, rib: entry });
            }
        }
    }

    /// Drive the per-VRF task. The loop exits cleanly when the
    /// Apply a resolution the policy actor pushed back for one of this
    /// VRF's peers.
    ///
    /// The mirror of `Bgp::process_policy_msg`, minus one thing the
    /// global task does:
    ///
    ///   * `shard_replace_in_policy` — per-VRF tasks don't drive the
    ///     shard pool; their ingest is synchronous, so the soft-in
    ///     replay reads the retained Adj-RIB-In directly.
    ///
    /// The soft-in / soft-out replay is applied via
    /// [`Self::soft_reapply_peer`], which reuses the global replay
    /// engines (`route_soft_in_peer` / `route_soft_out_peer`) so an
    /// operator editing a per-VRF neighbor's inbound/outbound policy or
    /// prefix-set on an already-established CE session sees it take
    /// effect without bouncing the session. For the common case —
    /// bindings registered by `materialize_peers` at spawn — the
    /// resolution still arrives before the session establishes, so the
    /// replay is a cheap no-op (nothing stored to re-evaluate yet).
    ///
    /// An unresolved name is *not* special-cased here: the actor always
    /// answers, sending `None` when the name is undefined, and a
    /// bound-but-unresolved set is deny-all by construction in the
    /// filter path. Clearing the slot on `None` is what makes a rebind
    /// to an undefined name fail closed rather than silently keep the
    /// previous set.
    pub fn process_policy_msg(&mut self, msg: crate::policy::PolicyRx) {
        use super::super::policy::InOut;
        use crate::policy::{PolicyRx, PolicyType};
        match msg {
            PolicyRx::PrefixSet {
                name: _,
                ident,
                policy_type,
                prefix_set,
            } => {
                let (peer_idx, afi_opt) = super::super::config::peer_policy_ident_decode(ident);
                let Some(afi) = afi_opt else {
                    // The peer-wide slot is only populated by a
                    // neighbor-group, which per-VRF peers resolve
                    // eagerly rather than registering for.
                    return;
                };
                let Some(peer) = self.peers.get_mut_by_idx(peer_idx) else {
                    return;
                };
                let direction = match policy_type {
                    PolicyType::PrefixSetIn => InOut::Input,
                    PolicyType::PrefixSetOut => InOut::Output,
                    _ => return,
                };
                peer.prefix_set_slot(afi, direction).prefix_set = prefix_set;
                self.soft_reapply_peer(peer_idx, direction);
            }
            PolicyRx::PolicyList {
                name,
                ident,
                policy_type,
                policy_list,
            } => {
                // A policy of the VRF itself: `ident` is no neighbor's.
                if let Some(at) = VrfPolicyUse::of_watch(ident, policy_type) {
                    if Arc::make_mut(&mut self.policies).resolve(at, &name, policy_list) {
                        self.policy_changed(at);
                    }
                    return;
                }
                let (peer_idx, afi_opt) = super::super::config::peer_policy_ident_decode(ident);
                let Some(afi) = afi_opt else {
                    return;
                };
                let Some(peer) = self.peers.get_mut_by_idx(peer_idx) else {
                    return;
                };
                let direction = match policy_type {
                    PolicyType::PolicyListIn => InOut::Input,
                    PolicyType::PolicyListOut => InOut::Output,
                    _ => return,
                };
                peer.policy_list_slot(afi, direction).policy_list = policy_list;
                self.soft_reapply_peer(peer_idx, direction);
            }
            PolicyRx::KeyChain {
                name, key_chain, ..
            } => {
                // A CE peer's TCP-AO key-chain resolved (or changed). Store
                // the snapshot by name, then re-resolve every peer that
                // references it. The ident in the reply is only for the
                // actor's unregister matching; resolution is by name, like
                // the global `apply_ao_refresh_all`.
                if let Some(kc) = key_chain {
                    self.key_chains.insert(name, kc);
                } else {
                    self.key_chains.remove(&name);
                }
                self.resolve_ao_keys();
            }
        }
    }

    /// Bind `names` as the VRF's import and export policies, in place of
    /// those bound. The answers of the policy actor follow, and have the
    /// routes run through the new policies.
    pub fn set_policies(&mut self, names: &VrfPolicyNames) {
        let (gone, new) = Arc::make_mut(&mut self.policies).bind(names);
        let watches = |names: &VrfPolicyNames| -> Vec<_> {
            names
                .iter()
                .map(|(at, name)| {
                    let (ident, policy_type) = at.watch();
                    (name.clone(), ident, policy_type)
                })
                .collect()
        };
        self.unregister_policy_watches(&watches(&gone));
        if let Some(policy_tx) = &self.policy_tx {
            for (name, ident, policy_type) in watches(&new) {
                let _ = policy_tx.send(crate::policy::Message::Register {
                    proto: self.policy_proto(),
                    name,
                    ident,
                    policy_type,
                });
            }
        }
        for at in gone.into_keys().filter(|at| !names.contains_key(at)) {
            self.policy_changed(at);
        }
    }

    /// The VRF joins `domains` now: the routes it exports are sent once
    /// more, with another D-PATH, and those that are looped now are not.
    pub fn set_domains(&mut self, domains: Option<Domains>) {
        self.domains = domains;
        for table in [
            VrfPolicyTable::Ipv4,
            VrfPolicyTable::Ipv6,
            VrfPolicyTable::Evpn,
        ] {
            self.reexport_table(table, |_| true);
        }
    }

    /// The policy at `at` is another one, or none: run the routes it is for
    /// through it. Those the VRF exports are its own; those it imports the
    /// default instance sends once more.
    fn policy_changed(&mut self, at: VrfPolicyUse) {
        if at.dir == VrfPolicyDir::Import {
            let _ = self.global_tx.send(BgpGlobalMsg::Reimport {
                vrf: self.name.clone(),
                table: at.table,
            });
            return;
        }
        self.reexport_table(at.table, |_| true);
    }

    /// Export the routes to the prefixes `within` holds for once more, to
    /// `table` alone.
    fn reexport_table(&self, table: VrfPolicyTable, within: impl Fn(&ipnet::IpNet) -> bool) {
        let only = match table {
            VrfPolicyTable::Evpn => ExportTo::Evpn,
            _ => ExportTo::Vpn,
        };
        let exporter = self.exporter();
        if table != VrfPolicyTable::Ipv6 {
            for (prefix, winner) in self.shard.v4.1.iter() {
                if !within(&prefix.into()) {
                    continue;
                }
                let candidates = self.shard.v4.candidates(prefix);
                let selected = std::slice::from_ref(winner);
                vrf_export_to_v4(&exporter, only, prefix, selected, candidates);
            }
        }
        if table != VrfPolicyTable::Ipv4 {
            for (prefix, winner) in self.shard.v6.1.iter() {
                if !within(&prefix.into()) {
                    continue;
                }
                let candidates = self.shard.v6.candidates(prefix);
                let selected = std::slice::from_ref(winner);
                vrf_export_to_v6(&exporter, only, prefix, selected, candidates);
            }
        }
    }

    /// An imported route through the import policy for its table. `None`
    /// when it is denied.
    fn import_policy(
        &self,
        source: ImportSource,
        prefix: ipnet::IpNet,
        attr: bgp_packet::BgpAttr,
    ) -> Option<super::super::route::PolicyDecision> {
        let at = VrfPolicyUse::new(VrfPolicyTable::of(prefix, source), VrfPolicyDir::Import);
        let route = PolicyRoute {
            source_vrf: None,
            attr,
            weight: 0,
            tag: 0,
            // An imported route is not validated.
            rpki: crate::rpki::Validity::default(),
        };
        self.policies.apply(at, prefix, route)
    }

    /// Re-resolve `resolved_ao_key` for every CE peer from the current
    /// key-chain snapshot, and do what the change asks of its session
    /// (`auth::adopt_key`): the per-VRF twin of the global
    /// `apply_ao_refresh_all`.
    fn resolve_ao_keys(&mut self) {
        use super::super::auth::{AoAdopted, adopt_key};
        for ident in self.peers.idents() {
            let Some(peer) = self.peers.get_mut_by_idx(ident) else {
                continue;
            };
            let resolved = peer
                .config
                .transport
                .ao_config
                .as_ref()
                .and_then(|ao| ao.keys(&self.key_chains, chrono::Utc::now()));
            match adopt_key(peer, resolved) {
                AoAdopted::Nothing => {}
                AoAdopted::Start => {
                    let _ = self
                        .tx
                        .try_send(Message::Event(ident, super::super::peer::Event::Start));
                }
                AoAdopted::Reset => self.stop_peer(ident),
            }
        }
        // Push the newly-resolved keys onto the VRF listener so a
        // CE-initiated SYN authenticates passively too.
        self.refresh_listener_ao();
    }

    /// Re-apply the current inbound/outbound filter to an already-
    /// established per-VRF peer without bouncing the session, reusing
    /// the global replay engines. This is the per-VRF counterpart of
    /// `Bgp::process_policy_msg`'s soft-in / soft-out dispatch
    /// (`apply_soft_in_peer` / `apply_soft_out_peer`).
    ///
    /// The engines (`route_soft_in_peer` / `route_soft_out_peer`) take
    /// `&mut BgpTop` + `&mut PeerMap` rather than `&mut Bgp`, so the
    /// only work here is assembling the VRF's `BgpTop` — mirroring the
    /// import fan-out builder (`vrf_export: None`) — and threading
    /// `self.peers` separately to keep the borrow split legal.
    ///
    /// Per-VRF ingest is synchronous, so `route_soft_in_peer` gets
    /// `None` for the shard pool and drives its synchronous branch off
    /// the retained `self.shard.adj_in(ident)`. `shard_replace_in_policy`
    /// is intentionally not needed here.
    ///
    /// The engines internally re-evaluate each negotiated family
    /// (v4 unicast / MPLS-VPN, etc.) off the peer's `mp`, so a single
    /// call per direction suffices.
    fn soft_reapply_peer(&mut self, peer_idx: usize, direction: super::super::policy::InOut) {
        use super::super::policy::InOut;
        // Refresh the cached outbound-policy snapshot UNCONDITIONALLY for the
        // output direction — even before the session establishes. `sync_ctx()`
        // reads this snapshot at first advertise and nothing rebuilds it at
        // establishment, so a resolution that lands pre-establishment must
        // still update it. Mirrors the global `process_policy_msg`, which calls
        // `rebuild_out_policy` before the established-gated replay.
        if direction == InOut::Output
            && let Some(peer) = self.peers.get_mut_by_idx(peer_idx)
        {
            peer.rebuild_out_policy();
        }
        // Push the resolved INBOUND policy to the shard UNCONDITIONALLY (even
        // pre-establishment). The live ingest path
        // (`route_ipv4_update_batch` with `shards: None`) filters received v4
        // unicast THROUGH the shard's `in_policy` and consults nothing else,
        // so a route arriving right after the OPEN must already see the
        // snapshot — the established-gated replay below only fixes up routes
        // already in Adj-RIB-In.
        if direction == InOut::Input {
            self.refresh_shard_in_policy(peer_idx);
        }
        // The replay itself is established-only, mirroring the global wrappers:
        // a peer that never came up has nothing stored to re-evaluate.
        let Some(peer) = self.peers.get_by_idx(peer_idx) else {
            return;
        };
        if !peer.state.is_established() {
            return;
        }
        // Soft-in replays CE-learned routes, which must re-export to VPNv4:
        // `route_soft_in_peer_v4`'s deny branch calls `route_ipv4_withdraw`,
        // whose `vrf_emit_withdraw` fires only when `vrf_export` is `Some`.
        // Mirror the FSM `process_msg` path (a real `VrfExporter`) rather than
        // the import fan-out's `None`. Soft-out only re-advertises to CE peers
        // (never touches the Loc-RIB / VPNv4 export), so it keeps `None`.
        let exporter = self.exporter();
        let vrf_export = match direction {
            InOut::Input => Some(&exporter),
            InOut::Output => None,
        };
        let mut top = super::super::peer::BgpTop {
            router_id: &self.router_id,
            srv6_ipv6_export: None,
            local_rib: &mut self.local_rib,
            shard: &mut self.shard,
            tx: &self.tx,
            rib_client: &self.ctx.rib,
            attr_store: &mut self.attr_store,
            update_groups: &mut self.update_groups,
            interface_addrs: &self.interface_addrs,
            vrf_export,
            color_policy: Some(&self.color_policy),
            flex_algo_routes: None,
            flex_algo_srv6_routes: Some(&self.flex_algo_srv6_routes),
            vrf_import: None,
            nexthop_cache: None,
            vrf_transport_v4: Some(&self.import_transport_v4),
            vrf_transport_v6: Some(&self.import_transport_v6),
            as_sets_withdraw: true,
        };
        match direction {
            InOut::Input => {
                // No shard pool: `None` drives the synchronous replay
                // that reads the retained per-VRF Adj-RIB-In.
                super::super::route::route_soft_in_peer(peer_idx, &mut top, &mut self.peers, None);
            }
            InOut::Output => {
                super::super::route::route_soft_out_peer(peer_idx, &mut top, &mut self.peers);
            }
        }
    }

    /// Push peer `ident`'s effective IPv4-unicast inbound policy snapshot to
    /// this VRF's shard. The per-VRF twin of `Bgp::shard_replace_in_policy`'s
    /// N=1 (synchronous shard) branch: the live ingest path
    /// (`route_ipv4_update_batch` with `shards: None`) filters received v4
    /// unicast THROUGH the shard's `in_policy`, so without this a per-VRF
    /// neighbor's inbound `prefix-set` / `policy` binding is silently ignored
    /// on receive. (Soft-reconfig replays off the retained Adj-RIB-In
    /// directly, so it needs no shard snapshot — but the first receive does.)
    /// The shard only policy-filters IPv4 unicast ingress, so only that
    /// family's effective binding (per-AFI, else the legacy fallback) is
    /// snapshotted.
    pub(super) fn refresh_shard_in_policy(&mut self, ident: usize) {
        use super::super::policy::InOut;
        use bgp_packet::{Afi, AfiSafi, Safi};
        let Some(peer) = self.peers.get_by_idx(ident) else {
            return;
        };
        let v4u = AfiSafi::new(Afi::Ip, Safi::Unicast);
        let snap = std::sync::Arc::new(super::super::shard::InPolicy {
            prefix_set: peer.prefix_set_at(v4u, InOut::Input).clone(),
            policy_list: peer.policy_list_at(v4u, InOut::Input).clone(),
        });
        self.shard.set_in_policy(ident, Some(snap));
    }

    /// The `proto` string this VRF uses with the policy actor.
    ///
    /// Per-VRF rather than the global `"bgp"` because the actor routes
    /// replies by proto and `peer_policy_ident` encodes an index into
    /// the owning task's `PeerMap` — see [`Self::policy_rx`].
    pub fn policy_proto(&self) -> String {
        format!("bgp-vrf:{}", self.name)
    }

    /// The BFD client id this VRF uses. Per-VRF so two VRFs with
    /// overlapping CE addresses subscribe as distinct clients (the BFD
    /// `subscribers` map keys on `(SessionKey, ClientId)`).
    pub fn bfd_client(&self) -> String {
        format!("bfd-vrf:{}", self.name)
    }

    /// Stash the BFD client sender at spawn so `materialize_peers` can
    /// bring up CE sessions.
    pub fn set_bfd_client(
        &mut self,
        bfd_client_tx: Option<UnboundedSender<crate::bfd::inst::ClientReq>>,
    ) {
        self.bfd_client_tx = bfd_client_tx;
    }

    /// The session of `ident` has come up, if it has: keep the local
    /// address of its connection ([`Peer::keep_session_local_addr`])
    /// and put the BFD session where the BGP session is.
    ///
    /// It is what gives a CE on no connected network of the VRF an
    /// interface: its loopback, say, reached by a static route. No
    /// subnet covers such an address, but the connection to it has its
    /// local address on the link it runs over, and that names the
    /// interface. Until the session is up there is nothing to read it
    /// from, and the BFD session is on no interface, which in a VRF
    /// cannot send ([`Self::bfd_reconcile`]). As for the default
    /// instance (`Bgp::process_msg`).
    ///
    /// A local address on an interface no neighbor can be on names
    /// nothing here either: a session sourced from a loopback of the
    /// VRF leaves the BFD session of an off-subnet CE where it was.
    fn session_established(&mut self, ident: usize) {
        let Some(peer) = self.peers.get_mut_by_idx(ident) else {
            return;
        };
        if !peer.state.is_established() {
            return;
        }
        peer.keep_session_local_addr();
        self.bfd_reconcile(ident);
    }

    /// Reconcile the BFD session for one CE peer, single-hop only.
    ///
    /// A trimmed per-VRF counterpart of the global `bfd_apply_ident`.
    /// The differences, all forced by the single-hop scope:
    ///   * `multihop` is always false — the config path refuses the
    ///     `bfd multihop` leaf, and an inferred-multihop (iBGP) CE runs
    ///     single-hop rather than a session that can't egress the VRF;
    ///   * `min_ttl` is 255 (GTSM), never the multihop value;
    ///   * the interface comes from this VRF's own interfaces
    ///     ([`Self::source_interfaces`]): the one the CE's address is
    ///     connected on, or the one the BGP session to it is sourced
    ///     from ([`Self::session_established`]).
    ///
    /// The interface is what makes the session work at all in a VRF.
    /// BFD sends from one socket that is in no VRF, so a packet with no
    /// interface named is routed by the default table, where the CE is
    /// not. Named, it leaves on that interface, through the VRF's own
    /// table. It also tells two VRFs apart that use one subnet: the CEs
    /// have one address, and a session each on its own interface.
    ///
    /// There is no per-VRF `router bgp { bfd {} }` default, so the
    /// per-neighbor config resolves over `PeerBfdConfig::default()`.
    ///
    /// Nothing is sent when the session and its parameters are the ones
    /// asked for last, so this is run for every neighbor after each
    /// link or address event ([`Self::process_rib_msg`]), and for a
    /// neighbor whose session has come up.
    pub fn bfd_reconcile(&mut self, ident: usize) {
        use crate::bfd::inst::ClientReq;
        use crate::bfd::session::{EchoMode, SessionKey, SessionParams};
        let Some(bfd_client_tx) = self.bfd_client_tx.clone() else {
            return;
        };
        let Some(peer) = self.peers.get_by_idx(ident) else {
            return;
        };
        let addr = peer.address;
        let eff = peer
            .config
            .bfd
            .resolve(&crate::bgp::peer::PeerBfdConfig::default());
        // No session while an `update-source <interface>` has given no
        // address: the wildcard local below would send the control
        // packets from whatever the kernel picks. As for the default
        // instance (`config::bfd_apply_ident`).
        //
        // None either without the VRF ([`Self::no_vrf`]): the instance
        // runs no session then and holds nothing, and BFD, whose socket
        // is in no VRF, would run this one over the default table.
        let enable = eff.enable && !peer.update_source_pending() && !self.no_vrf;
        let local = peer.config.transport.update_source.unwrap_or(match addr {
            std::net::IpAddr::V4(_) => std::net::Ipv4Addr::UNSPECIFIED.into(),
            std::net::IpAddr::V6(_) => std::net::Ipv6Addr::UNSPECIFIED.into(),
        });
        // The interface the CE is on: the scope of a link-local CE, else
        // the interface the last established session was sourced from,
        // else the interface of the connected network the CE's address
        // is in (`Peer::resolve_session_ifindex`, as for the default
        // instance). None is known before the RIB has reported that
        // interface's address, nor, for a CE on no connected network,
        // before its session has come up: the session is asked for all
        // the same, with no interface, and is moved there when the
        // interface is known.
        let ifindex = peer
            .resolve_session_ifindex(self.source_interfaces.subnets())
            .unwrap_or(0);
        let key = SessionKey {
            local,
            remote: addr,
            ifindex,
            multihop: false,
        };
        let (echo_mode, echo_rx_us, echo_tx_us) = match eff.echo_mode {
            Some(mode) => (
                mode,
                eff.echo_receive_ms.saturating_mul(1000),
                eff.echo_transmit_ms.saturating_mul(1000),
            ),
            None => (EchoMode::Off, 0, 0),
        };
        let params = SessionParams {
            dst_port: crate::bfd::socket::BFD_SINGLE_HOP_PORT,
            min_ttl: 255,
            echo_mode,
            required_min_echo_rx_us: echo_rx_us,
            echo_transmit_us: echo_tx_us,
            detect_offload: eff.detect_offload,
            ..SessionParams::default()
        };

        let current = peer.bfd_session_key;
        let want = enable.then_some(key);
        let want_params = enable.then_some(params);
        if want == current && want_params == peer.bfd_session_params {
            return; // Already what was asked for.
        }
        let client = self.bfd_client();
        match current {
            // A key change under a session we hold is one request: BFD
            // moves the session in place when only the interface differs
            // (the neighbor then sees nothing), and replaces it otherwise.
            Some(old) if enable && old != key => {
                let _ = bfd_client_tx.send(ClientReq::Rekey {
                    client,
                    old,
                    new: key,
                    params,
                    notifier: self.bfd_notifier.clone(),
                });
            }
            _ => {
                // A params change subscribes again (BFD takes a second
                // Subscribe on the same key as new parameters for the
                // session it has); a disable unsubscribes.
                if let Some(old) = current
                    && want != current
                {
                    let _ = bfd_client_tx.send(ClientReq::Unsubscribe {
                        client: client.clone(),
                        key: old,
                    });
                }
                if enable {
                    let _ = bfd_client_tx.send(ClientReq::Subscribe {
                        client,
                        key,
                        params,
                        notifier: self.bfd_notifier.clone(),
                    });
                }
            }
        }
        if let Some(peer) = self.peers.get_mut_by_idx(ident) {
            peer.bfd_session_key = want;
            peer.bfd_session_params = want_params;
        }
    }

    /// Handle a BFD state change for one of this VRF's CE sessions.
    /// Mirrors the global `Bgp::process_bfd_event`: on a transition to
    /// Down, tear the BGP session down (RFC 5882 §5).
    pub fn process_bfd_event(&mut self, event: crate::bfd::inst::BfdEvent) {
        let crate::bfd::inst::BfdEvent::StateChange { key, change } = event;
        if change.from == change.to || change.to != bfd_packet::State::Down {
            return;
        }
        let Some(peer) = self.peers.get_mut(&key.remote) else {
            return;
        };
        let peer_idx = peer.ident;
        peer.down_reason = Some(super::super::peer::PeerDownReason::BfdDown);
        self.stop_peer(peer_idx);
    }

    /// Subscribe this VRF's reply channel with the policy actor and
    /// remember the sender so peers can register their bindings.
    ///
    /// Called by `spawn_bgp_vrf`. A respawn re-subscribes under the same
    /// proto key, which the actor treats as a replace — the stale
    /// channel from the previous incarnation is simply overwritten.
    pub fn subscribe_policy(&mut self, policy_tx: UnboundedSender<crate::policy::Message>) {
        let _ = policy_tx.send(crate::policy::Message::Subscribe {
            proto: self.policy_proto(),
            tx: self.policy_reply_tx.clone(),
        });
        self.policy_tx = Some(policy_tx);
    }

    /// The name this VRF's task subscribes to the RPKI task under: the
    /// one it has with the policy task. The default instance is `bgp`.
    /// A respawn subscribes under it again and takes the old task's
    /// place.
    pub fn rpki_subscriber(&self) -> String {
        format!("bgp-vrf:{}", self.name)
    }

    /// Read the daemon's validation database from now on, and subscribe
    /// to its changes: the routes this VRF's neighbors send are given
    /// their origin validation state like those of the default instance,
    /// against the same VRPs. Whether an AS may originate a prefix does
    /// not depend on the table the route was learned in.
    ///
    /// Called by `spawn_bgp_vrf` before any neighbor exists. The RPKI
    /// task answers the subscription with
    /// [`RpkiRx::ChangedAll`](crate::rpki::RpkiRx). When this task ends,
    /// the channel closes and the RPKI task forgets the subscriber at
    /// its next change.
    pub fn rpki_attach(&mut self, handle: crate::rpki::Handle) {
        self.shard.rpki = super::super::rpki::RpkiView::new(handle.db, self.asn);
        self.peers.rpki_attach(self.shard.rpki.clone());
        let (tx, rx) = mpsc::unbounded_channel();
        let _ = handle.tx.send(crate::rpki::Message::Subscribe {
            who: self.rpki_subscriber(),
            tx,
        });
        self.rpki_rx = rx;
    }

    /// VRPs changed: look again at the routes this VRF's neighbors sent
    /// that they cover
    /// ([`route_rpki_changed`](super::super::route::route_rpki_changed)).
    /// A route whose state changed and that a policy tells apart goes
    /// through the receive path again, with what that does in a VRF:
    /// the VRF's table, and the export of its best path to the VPN
    /// tables.
    pub(crate) fn process_rpki_msg(&mut self, msg: crate::rpki::RpkiRx) {
        let exporter = self.exporter();
        let mut top = super::super::peer::BgpTop {
            router_id: &self.router_id,
            srv6_ipv6_export: None,
            local_rib: &mut self.local_rib,
            shard: &mut self.shard,
            tx: &self.tx,
            rib_client: &self.ctx.rib,
            attr_store: &mut self.attr_store,
            update_groups: &mut self.update_groups,
            interface_addrs: &self.interface_addrs,
            vrf_export: Some(&exporter),
            color_policy: Some(&self.color_policy),
            flex_algo_routes: None,
            flex_algo_srv6_routes: Some(&self.flex_algo_srv6_routes),
            vrf_import: None,
            nexthop_cache: None,
            vrf_transport_v4: Some(&self.import_transport_v4),
            vrf_transport_v6: Some(&self.import_transport_v6),
            as_sets_withdraw: true,
        };
        // A VRF's tables are its own task's: no pool.
        super::super::route::route_rpki_changed(&mut top, &mut self.peers, None, msg.clone());
        self.export_policies_rpki_changed(&msg);
    }

    /// The routes that an export policy may take otherwise now, for their
    /// validation state is another one, are exported once more. What the
    /// VRF imports is not validated.
    fn export_policies_rpki_changed(&self, msg: &crate::rpki::RpkiRx) {
        use crate::rpki::RpkiRx;
        let reads = match msg {
            RpkiRx::Changed { .. } | RpkiRx::ChangedAll => crate::policy::PolicyList::uses_rpki,
            RpkiRx::AspaChanged { .. } | RpkiRx::AspaChangedAll => {
                crate::policy::PolicyList::uses_aspa
            }
        };
        for table in self.policies.exports_reading(reads) {
            self.reexport_table(table, |prefix| match (msg, prefix) {
                (RpkiRx::Changed { v4, .. }, ipnet::IpNet::V4(p)) => {
                    v4.iter().any(|within| within.contains(p))
                }
                (RpkiRx::Changed { v6, .. }, ipnet::IpNet::V6(p)) => {
                    v6.iter().any(|within| within.contains(p))
                }
                _ => true,
            });
        }
    }

    /// global task sends [`BgpVrfMsg::Shutdown`] or when the
    /// inbound channel is closed (i.e. every sender — the global
    /// task plus any per-peer holds — has dropped).
    /// Open this VRF's own passive listener sockets, spawn an accept loop
    /// per family, and install the passive-side auth keys any peer
    /// already carries. Called once at the top of `event_loop`.
    ///
    /// Only when the ctx is VRF-bound (`SO_BINDTODEVICE`): a
    /// device-unbound listener on the BGP port would join the global
    /// listener's REUSEPORT group and steal default-VRF connections. A
    /// placeholder-ctx spawn skips it; the kernel-ctx respawn opens it.
    ///
    /// The listener is created here (not in a sub-task) so the fd stays
    /// on `self` for the MD5/AO installs — the reason the per-VRF listener
    /// exists. Each `TcpListener` is then handed to a spawned accept loop
    /// that feeds `BgpVrfMsg::Accept` back to this task.
    async fn open_listeners(&mut self) {
        use std::net::SocketAddr;
        use std::os::fd::AsRawFd;
        if !self.ctx.is_vrf_bound() {
            return;
        }
        let v4: SocketAddr = "0.0.0.0:179".parse().unwrap();
        let v6: SocketAddr = "[::]:179".parse().unwrap();
        match self.ctx.tcp_listen(v4).await {
            Ok(listener) => {
                self.listen_fd_v4 = Some(listener.as_raw_fd());
                self.listen_tasks.push(spawn_accept_loop(
                    listener,
                    self.accept_tx.clone(),
                    self.name.clone(),
                ));
            }
            Err(e) => {
                tracing::warn!(vrf = %self.name, error = %e, "bgp vrf: v4 listener open failed")
            }
        }
        match self.ctx.tcp_listen_v6_only(v6).await {
            Ok(listener) => {
                self.listen_fd_v6 = Some(listener.as_raw_fd());
                self.listen_tasks.push(spawn_accept_loop(
                    listener,
                    self.accept_tx.clone(),
                    self.name.clone(),
                ));
            }
            Err(e) => {
                tracing::warn!(vrf = %self.name, error = %e, "bgp vrf: v6 listener open failed")
            }
        }
        // Install listener keys for peers materialised before the
        // listener existed (the common case: materialize_peers runs at
        // spawn, this runs at event-loop start).
        self.refresh_listener_md5();
        // A key recorded as installed was on a previous listener.
        for ident in self.peers.idents() {
            if let Some(peer) = self.peers.get_mut_by_idx(ident) {
                peer.last_ao_installed = None;
            }
        }
        self.refresh_listener_ao();
    }

    /// Reconcile the passive-side TCP-MD5 key on this VRF's listener for
    /// every peer, from `config.transport.md5_password`. The active-side
    /// key is applied by the connect path; this is what lets a
    /// CE-initiated SYN authenticate against the VRF listener.
    pub fn refresh_listener_md5(&mut self) {
        for ident in self.peers.idents() {
            let Some(peer) = self.peers.get_by_idx(ident) else {
                continue;
            };
            let addr = peer.address;
            if addr.is_unspecified() {
                continue;
            }
            let fd = match addr {
                std::net::IpAddr::V4(_) => self.listen_fd_v4,
                std::net::IpAddr::V6(_) => self.listen_fd_v6,
            };
            let Some(fd) = fd else { continue };
            // Empty key removes the entry; a set key installs it.
            let key = peer
                .config
                .transport
                .md5_password
                .clone()
                .unwrap_or_default();
            if let Err(e) = super::super::auth::set_tcp_md5_key(fd, addr, key.as_bytes())
                // A neighbor without a password has no key here to
                // remove, and this runs for every neighbor each time
                // the listener is opened or a neighbor changes: the
                // kernel's "no such key" is not worth a line then, as
                // on the default instance's listener
                // (`md5_set_on_listener`).
                && !super::super::auth::md5_nothing_to_remove(key.as_bytes(), &e)
            {
                tracing::warn!(vrf = %self.name, peer = %addr, error = %e, "bgp vrf: listener MD5 set failed");
            }
        }
    }

    /// Reconcile the passive-side TCP-AO MKT on this VRF's listener for
    /// every peer from `config.transport.resolved_ao_key`.
    pub fn refresh_listener_ao(&mut self) {
        for ident in self.peers.idents() {
            let Some(peer) = self.peers.get_mut_by_idx(ident) else {
                continue;
            };
            let addr = peer.address;
            if addr.is_unspecified() {
                continue;
            }
            let fd = match addr {
                std::net::IpAddr::V4(_) => self.listen_fd_v4,
                std::net::IpAddr::V6(_) => self.listen_fd_v6,
            };
            let Some(fd) = fd else { continue };
            let want = peer.config.transport.resolved_ao_key.clone();
            super::super::auth::sync_listener_ao(
                fd,
                addr,
                &mut peer.last_ao_installed,
                want.as_ref(),
            );
        }
    }

    /// Drive the passive side of the FSM for one accepted inbound
    /// connection against this VRF's own `peers` — the same path
    /// `peer::accept` runs for the global instance. Fed by both this
    /// VRF's own listener (`accept_rx`) and the global dispatcher's
    /// `BgpVrfMsg::Accept` forward (the pre-respawn fallback: it only
    /// carries inbound during the placeholder-ctx window, before this
    /// task's own listener opens on the kernel-ctx respawn).
    fn handle_accept(&mut self, stream: tokio::net::TcpStream, sockaddr: std::net::SocketAddr) {
        tracing::debug!(vrf = %self.name, peer = %sockaddr.ip(), "bgp vrf: inbound Accept");
        let peer_addr = sockaddr.ip();
        let scope_id = match sockaddr {
            std::net::SocketAddr::V6(addr) if addr.scope_id() != 0 => Some(addr.scope_id()),
            _ => None,
        };
        if let Some(stream) =
            super::super::peer::handle_peer_connection(&mut self.peers, peer_addr, scope_id, stream)
        {
            // No matching peer in this VRF — drop, closing the TCP.
            drop(stream);
        }
    }

    /// Reset `ident`'s session, as the global `Bgp::stop_peer` does: a
    /// reset that does not fit on the bounded event queue is kept in
    /// [`Self::pending_stops`], not dropped.
    fn stop_peer(&mut self, ident: usize) {
        if self
            .tx
            .try_send(Message::Event(ident, super::super::peer::Event::Stop))
            .is_err()
        {
            self.pending_stops.insert(ident);
        }
    }

    /// BMP: who this VRF's Loc-RIB says it is (RFC 9069 §5.1): the AS
    /// and the BGP Identifier of the VRF. Neither changes while the task
    /// runs — a VRF whose AS or `router-id` changes is started again —
    /// so, unlike the default instance, it can always say.
    fn bmp_identity(&self) -> Option<crate::bgp::bmp::LocRibIdentity> {
        Some(crate::bgp::bmp::LocRibIdentity {
            asn: self.asn,
            router_id: self.router_id,
        })
    }

    /// BMP: report what this turn of the loop changed in the RIBs of
    /// this VRF the targets are shown: the Adj-RIBs-In of its neighbors,
    /// what they are sent, and its Loc-RIB.
    fn bmp_upkeep(&mut self) {
        if self.bmp.is_active() {
            let identity = self.bmp_identity();
            self.bmp.upkeep(&mut self.shard, identity);
            self.bmp.held_upkeep(&mut self.local_rib);
            self.bmp.adj_rib_out_upkeep(&mut self.peers);
        }
    }

    /// BMP: queue this VRF's part of the round `due`: a Statistics
    /// Report about each of its neighbors a session was told of, and
    /// one about its Loc-RIB where the session is shown it. The numbers
    /// are all here: the counters on the peer, and the tables — what
    /// the neighbor sent, and what it is sent.
    fn bmp_stats_report(&mut self, due: crate::bgp::bmp::StatsDue) {
        let (peers, shard, groups) = (&self.peers, &self.shard, &self.update_groups);
        let ribs = crate::bgp::bmp::Ribs::new(shard, &self.local_rib, peers);
        self.bmp.stats_report(due, ribs, |ident, _epoch| {
            let peer = peers.get_by_idx(ident)?;
            let mut stats = crate::bgp::bmp::stats::neighbor(peer, shard.adj_in(ident), None);
            let egress_v4 = crate::bgp::bmp::egress::count(peer, groups);
            stats.extend(crate::bgp::bmp::stats::sent(peer, egress_v4));
            Some(stats)
        });
    }

    /// The kernel VRF this task runs in is about to be deleted
    /// ([`BgpVrfMsg::VrfGoing`]). Every session is closed now, while
    /// the close still has a way to the neighbor, and `hold` is kept
    /// until the sockets are closed: the RIB waits for it before it
    /// takes the VRF apart.
    ///
    /// The sessions are closed as `clear bgp` and `enabled false` close
    /// one, with no NOTIFICATION. The sockets go first and the hold with
    /// them; what a session's end costs besides (its routes withdrawn,
    /// its exports with them) comes after, so that a large table does
    /// not keep the RIB waiting.
    ///
    /// From here on the peers rest in Idle ([`Peer::no_vrf`]). Nothing
    /// dials through a device that is gone, and a connection the
    /// neighbor opens is dropped: the global listener takes it once the
    /// link is in the default table, and hands it to this task. The
    /// listeners are closed as well, and the raw fds the MD5 and TCP-AO
    /// keys are set on are forgotten with them. The neighbors' BFD
    /// sessions are given back ([`Self::bfd_reconcile`]).
    ///
    /// The task itself stays, as the VRF's BGP configuration does. When
    /// the VRF is back (`RibRx::VrfAdd`) it is spawned again on the new
    /// device, with new peers.
    ///
    /// [`Peer::no_vrf`]: super::super::peer::Peer::no_vrf
    pub(crate) async fn vrf_going(&mut self, hold: crate::rib::api::VrfHold) {
        use super::super::peer::{Event, PeerDownReason};

        self.no_vrf = true;
        let mut closing = std::mem::take(&mut self.listen_tasks);
        self.listen_fd_v4 = None;
        self.listen_fd_v6 = None;
        let idents = self.peers.idents();
        for &ident in &idents {
            if let Some(peer) = self.peers.get_mut_by_idx(ident) {
                peer.no_vrf = true;
                peer.down_reason = Some(PeerDownReason::VrfDeleted);
                closing.extend(peer.take_conn_tasks());
            }
        }
        for task in closing {
            task.stopped().await;
        }
        drop(hold);
        tracing::info!(
            vrf = %self.name,
            peers = idents.len(),
            "bgp vrf: the VRF is being deleted, its sessions are closed",
        );
        for ident in idents {
            self.process_msg(Message::Event(ident, Event::Stop));
            // The neighbor's BFD session goes as well: there is none
            // without the VRF.
            self.bfd_reconcile(ident);
        }
    }

    /// Run the resets [`Self::stop_peer`] could not queue.
    fn drain_pending_stops(&mut self) {
        for ident in std::mem::take(&mut self.pending_stops) {
            self.process_msg(Message::Event(ident, super::super::peer::Event::Stop));
        }
    }

    pub async fn event_loop(&mut self) {
        self.open_listeners().await;
        loop {
            self.drain_pending_stops();
            // Priority lane first: keepalive / hold timer events must
            // not queue behind an ingest backlog on `rx` (see the
            // `ptx` field docs). `try_recv` keeps this non-blocking;
            // the select below still has a `prx` arm so a lone timer
            // event wakes the loop when everything else is idle.
            while let Ok(msg) = self.prx.try_recv() {
                self.process_msg(msg);
            }
            self.settle_unsettled_paths();
            self.bmp_upkeep();
            self.publish_local_changes();
            let nexthops = self.local_rib.vrf_nexthops.as_ref();
            let next_wait = nexthops.and_then(|n| n.next_wait());
            tokio::select! {
                Some(msg) = self.prx.recv() => {
                    self.process_msg(msg);
                }
                () = crate::bgp::snmp::vrf_tick(&mut self.snmp) => self.sample_snmp_context(),
                () = async {
                    match next_wait {
                        Some(at) => tokio::time::sleep_until(at).await,
                        None => std::future::pending().await,
                    }
                } => self.end_nexthop_waits(),
                Some(()) = self.bmp.tick_rx.recv() => {
                    // One chunk of the initial dump of every BMP
                    // session this VRF has one running on; it re-arms
                    // itself. The tables are all here: no shard workers.
                    let ribs =
                        crate::bgp::bmp::Ribs::new(&self.shard, &self.local_rib, &self.peers)
                            .with_groups(&self.update_groups);
                    self.bmp.dump_tick(ribs, None);
                }
                msg = self.global_rx.recv() => {
                    match msg {
                        Some(BgpVrfMsg::Shutdown) => {
                            bgp_vrf_trace!(&self.tracing, vrf = %self.name, "bgp vrf: shutdown");
                            break;
                        }
                        // Here and not in `process_global_msg`: it waits
                        // for the sockets to be closed.
                        Some(BgpVrfMsg::VrfGoing { hold }) => self.vrf_going(hold).await,
                        Some(other) => self.process_global_msg(other),
                        None => {
                            // All senders dropped — the global task
                            // exited without sending Shutdown.
                            bgp_vrf_trace!(
                                &self.tracing,
                                vrf = %self.name,
                                "bgp vrf: inbound channel closed; exiting",
                            );
                            break;
                        }
                    }
                }
                _msg = self.cm.rx.recv() => {
                    // CM dispatch from /router/bgp/vrf/<name>/...
                    // arrives once `spawn_bgp_vrf` registers the
                    // path handler. Drained but ignored when no
                    // consumer is wired yet — keeps the select!
                    // arm from livelocking.
                }
                Some(msg) = self.rib_rx.recv() => {
                    // Redistributed routes streamed back from the RIB
                    // (RibRx::RouteAdd/RouteDel for the connected/static
                    // sources this VRF subscribed to). A placeholder-ctx
                    // spawn holds a closed channel here, so this arm is
                    // inert until the kernel-ctx respawn provides a live
                    // subscription.
                    self.process_rib_msg(msg);
                }
                Some(msg) = self.show.rx.recv() => {
                    // `show bgp vrf <name> …` — the manager stripped the
                    // `vrf <name>` selector and redirected the plain
                    // command here; render against this VRF's RIB/peers.
                    crate::bgp::show::process_vrf_show(self, msg).await;
                }
                Some(msg) = self.policy_rx.recv() => {
                    // Resolution (or clearing) of a policy / prefix-set
                    // this VRF's peers bound. Routed here rather than to
                    // the global task because we subscribed under our own
                    // proto — see `policy_rx`.
                    self.process_policy_msg(msg);
                }
                Some(msg) = self.rpki_rx.recv() => {
                    // VRPs changed. Told by the RPKI task itself, under
                    // this VRF's own subscription.
                    self.process_rpki_msg(msg);
                }
                Some(event) = self.bfd_event_rx.recv() => {
                    // BFD state change for one of this VRF's CE sessions;
                    // a transition to Down tears the BGP session down.
                    self.process_bfd_event(event);
                }
                Some((stream, sockaddr)) = self.accept_rx.recv() => {
                    // A connection this VRF's own listener accepted.
                    self.handle_accept(stream, sockaddr);
                }
                Some(msg) = self.rx.recv() => {
                    self.process_msg(msg);
                }
            }
        }
    }

    /// Handle a per-VRF FSM event off `self.rx`. Wires the same
    /// set the global `Bgp::process_msg` handles — minus `Accept`
    /// (passive accept lives at the global task and is forwarded
    /// via `BgpVrfMsg::Accept`; the per-VRF path doesn't yet drive
    /// it because `peer::accept` is tied to the global `Bgp`).
    fn process_msg(&mut self, msg: Message) {
        use super::super::peer::{BgpTop, fsm};
        match msg {
            Message::Event(ident, event) => {
                let prev_state = self.peers.get_by_idx(ident).map(|peer| peer.state);
                let was_established = prev_state.is_some_and(|state| state.is_established());
                // BMP: should this event end the session, a Peer Down
                // carries the NOTIFICATION it brought.
                let bmp_notification = match &event {
                    super::super::peer::Event::NotifMsg(_, packet) if self.bmp.is_active() => {
                        Some(crate::bgp::bmp::event::notification_bytes(packet))
                    }
                    _ => None,
                };
                // Build a fresh `VrfExporter` per call so the
                // shared `route_update_ipv4` path emits Export to
                // the global Bgp instance when this VRF's
                // best-path changes. The handle is the same
                // `global_tx` the per-VRF runtime already holds;
                // we wrap it with the VRF name so the receiver
                // can resolve RD/RT.
                let exporter = self.exporter();
                let mut top = BgpTop {
                    router_id: &self.router_id,
                    srv6_ipv6_export: None,
                    local_rib: &mut self.local_rib,
                    shard: &mut self.shard,
                    tx: &self.tx,
                    rib_client: &self.ctx.rib,
                    attr_store: &mut self.attr_store,
                    update_groups: &mut self.update_groups,
                    interface_addrs: &self.interface_addrs,
                    vrf_export: Some(&exporter),
                    // Color → Flex-Algo binding is a default-VRF
                    // concept today; per-VRF support is a follow-up.
                    color_policy: Some(&self.color_policy),
                    flex_algo_routes: None,
                    flex_algo_srv6_routes: Some(&self.flex_algo_srv6_routes),
                    // Per-VRF tasks never receive VPNv4 NLRI directly,
                    // so no import dispatcher to thread through.
                    vrf_import: None,
                    nexthop_cache: None,
                    vrf_transport_v4: Some(&self.import_transport_v4),
                    vrf_transport_v6: Some(&self.import_transport_v6),
                    as_sets_withdraw: true,
                };
                // Per-VRF tasks don't drive the global shard pool (their
                // RIB is the VRF's own); ingest stays synchronous.
                fsm(&mut top, &mut self.peers, ident, event, None);
                if !was_established {
                    self.session_established(ident);
                }
                // BMP: into Established is a Peer Up, out of it a Peer
                // Down, as for the default instance.
                if self.bmp.is_active() {
                    self.bmp.session_transition(
                        &mut self.peers,
                        &self.update_groups,
                        ident,
                        prev_state,
                        bmp_notification,
                    );
                }
            }
            Message::Accept(_, _) => {
                // Active-connect path is driven by `Event(...)` from
                // peer-side timers; the global Bgp's accept
                // dispatcher routes passive connections to a VRF
                // via `BgpVrfMsg::Accept`, but `peer::accept` is
                // tied to `&mut Bgp` — refactoring it for per-VRF
                // is a follow-up. Drop here so the channel doesn't
                // accumulate stale Accepts if `peer.rs::accept`
                // ever gains a path that sends into `vrf.tx`.
                tracing::debug!(
                    vrf = %self.name,
                    "bgp vrf: ignored Accept on vrf.tx (active-only path)",
                );
            }
            Message::FlushUpdateGroupIpv4(group_id) => {
                super::super::update_group::flush_ipv4(
                    &mut self.update_groups,
                    &mut self.peers,
                    &self.tx,
                    &group_id,
                    &self.interface_addrs,
                );
            }
            Message::FlushUpdateGroupIpv6(group_id) => {
                super::super::update_group::flush_ipv6(
                    &mut self.update_groups,
                    &mut self.peers,
                    &self.tx,
                    &group_id,
                );
            }
            Message::FlushDoneIpv4(group_id, deltas) => {
                let resync = super::super::update_group::flush_done_ipv4(
                    &mut self.update_groups,
                    &mut self.peers,
                    &self.tx,
                    &group_id,
                    deltas,
                    &self.interface_addrs,
                    self.router_id,
                    true,
                );
                // Peers moved out of this group once its job completed
                // (`regroup_if_stale`): re-sync them under their new egress
                // transform, replacing whatever they were skipped for while
                // frozen.
                for ident in resync {
                    self.soft_reapply_peer(ident, super::super::policy::InOut::Output);
                }
            }
            Message::FlushDoneIpv6(group_id, deltas) => {
                let resync = super::super::update_group::flush_done_ipv6(
                    &mut self.update_groups,
                    &mut self.peers,
                    &self.tx,
                    &group_id,
                    deltas,
                    self.router_id,
                    true,
                );
                // Peers moved out of this group once its job completed
                // (`regroup_if_stale`): re-sync them under their new egress
                // transform, replacing whatever they were skipped for while
                // frozen.
                for ident in resync {
                    self.soft_reapply_peer(ident, super::super::policy::InOut::Output);
                }
            }
            Message::BgpLs { .. } => {
                // BGP-LS (RFC 9552) is produced and stored only by the
                // global BGP instance — per-VRF tasks never see it.
            }
            Message::MupC(_) => {
                // The MUP controller reports only to the global BGP
                // instance (it is handed the global `tx`); per-VRF tasks
                // never see `MupC`.
            }
            Message::Bmp(_) => {
                // BMP targets are tasks of the global BGP instance and
                // report to it; per-VRF tasks never see `Bmp`.
            }
            Message::BmpSent(note) => {
                // An egress task that holds the IPv4 unicast
                // Adj-RIB-Out of one of this VRF's neighbors.
                self.bmp.sent_noted(note, &self.peers);
            }
            Message::Relisten => {
                // `router bgp port` is a global-instance knob; only the
                // global event loop queues (and handles) Relisten.
                // Per-VRF tasks keep their default-port listeners.
            }
            Message::EsHoldExpired { .. }
            | Message::NetworksWake { .. }
            | Message::EsCarveDue { .. }
            | Message::EvpnDadRecover { .. } => {
                // Ethernet Segments, their startup holds and their RFC 9722
                // carving instants live on the global instance
                // (`Bgp::ethernet_segments`), which is also what arms the
                // timers and owns the EVPN Loc-RIB the wake-ups re-originate
                // into. Per-VRF tasks never see them, nor EVPN
                // duplicate-address recoveries, which the global instance
                // arms over the same Loc-RIB.
            }
        }
    }

    /// Insert an imported VPNv4 route into the per-VRF
    /// IPv4 unicast LocRIB and fan out to CE peers. `attr` is
    /// re-interned in the per-VRF `attr_store`, the VPNv4
    /// next-hop is rewritten to the VRF's router-id
    /// (next-hop-self — CE peers cannot reach the PE address
    /// the original carried), and the BgpRib lands with
    /// `typ: Originated` because there's no peer-side ident
    /// behind the import.
    ///
    /// After best-path runs, the shared `route_advertise_local_path`
    /// helper flows the winner out to every Established CE peer
    /// with (AFI=Ip, SAFI=Unicast). The BgpTop hands
    /// `vrf_export: None` so the export hook in
    /// `route_ipv4_update` doesn't re-emit the imported route
    /// back to the global instance — VPNv4 round-trip would be
    /// a loop.
    /// The synthetic candidate id for imports from `rd` out of `source`,
    /// allocating the RD's slot on first sight (see
    /// [`Self::import_slots`]). Each slot owns two ids, the EVPN one
    /// first: `remote_id` is best-path's last tie-break (lower wins), so
    /// when the two copies of one RD's route tie on every attribute the
    /// EVPN Type-5 is installed. Under `encapsulation vxlan` it is the
    /// copy that carries the VXLAN encapsulation (VTEP, L3VNI, Router's
    /// MAC); its VPNv4 twin carries an MPLS label.
    fn import_id(&mut self, rd: bgp_packet::RouteDistinguisher, source: ImportSource) -> u32 {
        let next = self.import_slots.len() as u32;
        let slot = *self.import_slots.entry(rd).or_insert(next);
        import_id_of(slot, source)
    }

    /// Build the same policy-adjusted row for the ordinary import and
    /// for a received alternative hidden behind a local VPN winner.
    fn import_row(
        &mut self,
        rd: bgp_packet::RouteDistinguisher,
        source: ImportSource,
        prefix: ipnet::IpNet,
        attr: bgp_packet::BgpAttr,
        label: u32,
        via_ibgp: bool,
    ) -> Option<super::super::route::BgpRib> {
        use super::super::route::{BgpRib, BgpRibType};
        let PolicyDecision {
            mut attr,
            weight,
            tag,
        } = self.import_policy(source, prefix, attr)?;
        // Capture the remote VTEP before rewriting the next hop for CEs.
        let vxlan_vtep = super::super::route::attr_vxlan_vtep(&attr);
        attr.nexthop = match prefix {
            ipnet::IpNet::V4(_) => Some(bgp_packet::BgpNexthop::Ipv4(self.router_id)),
            ipnet::IpNet::V6(_) => None,
        };
        untranspose_import_sid(&mut attr, source, label);
        // ORIGINATED_PEER keeps synthetic rows distinct from CE slot 0.
        // vrf_imported also keeps them below direct CE paths on a tie.
        let mut row = BgpRib::new_arc(
            ORIGINATED_PEER,
            self.router_id,
            BgpRibType::Originated,
            self.import_id(rd, source),
            weight,
            self.shard.intern(attr),
            (label != 0).then(|| bgp_packet::Label::new(label, 0, true)),
            None,
            false,
        );
        row.vrf_imported = true;
        row.via_ibgp = via_ibgp;
        row.vxlan_vtep = vxlan_vtep;
        row.tag = tag;
        Some(row)
    }

    fn note_import_origin(
        &mut self,
        rd: bgp_packet::RouteDistinguisher,
        source: ImportSource,
        prefix: ipnet::IpNet,
        origin: super::msg::ImportOrigin,
    ) {
        let super::msg::ImportOrigin::Sibling(received) = origin else {
            if let Some(id) = self.existing_import_id(rd, source) {
                self.clear_sibling(prefix, id);
            }
            return;
        };
        let id = self.import_id(rd, source);
        self.clear_sibling(prefix, id);
        self.local.siblings.insert((prefix, id));
        if let Some(path) = received
            && let Some(row) =
                self.import_row(rd, source, prefix, path.attr, path.label, path.via_ibgp)
        {
            self.local
                .alternates
                .entry(prefix)
                .or_default()
                .insert(id, (row, path.transport));
            self.record_alternate(prefix);
        }
    }

    fn clear_sibling(&mut self, prefix: ipnet::IpNet, id: u32) {
        self.local.siblings.remove(&(prefix, id));
        if let Some(paths) = self.local.alternates.get_mut(&prefix)
            && paths.remove(&id).is_some()
        {
            if paths.is_empty() {
                self.local.alternates.remove(&prefix);
            }
            self.record_alternate(prefix);
        }
    }

    // The sibling itself may have been denied by policy, in which case
    // there was no ordinary selection to journal the change for us.
    fn record_alternate(&mut self, prefix: ipnet::IpNet) {
        match prefix {
            ipnet::IpNet::V4(p) => self.shard.v4.6.record(p),
            ipnet::IpNet::V6(p) => self.shard.v6.6.record(p),
        }
    }

    /// The candidate id of an import [`Self::import_id`] already
    /// allocated, or `None` when this VRF never imported from `rd`.
    fn existing_import_id(
        &self,
        rd: bgp_packet::RouteDistinguisher,
        source: ImportSource,
    ) -> Option<u32> {
        self.import_slots
            .get(&rd)
            .map(|&slot| import_id_of(slot, source))
    }

    fn handle_import_v4(
        &mut self,
        rd: bgp_packet::RouteDistinguisher,
        source: ImportSource,
        prefix: ipnet::Ipv4Net,
        attr: bgp_packet::BgpAttr,
        label: u32,
        transport: &[crate::rib::nht::ResolvedNexthop],
        via_ibgp: bool,
    ) {
        let Some(rib) = self.import_row(rd, source, prefix.into(), attr, label, via_ibgp) else {
            self.handle_withdraw_import(rd, source, prefix);
            return;
        };
        let import_id = rib.remote_id;
        let (_, selected, local_id) = self.shard.update(None, prefix, rib);
        let winners = selected.len();

        // Persist this candidate's resolved transport under its own id;
        // `fib_install` looks up whichever candidate wins best-path, now
        // or after a later change (a CE route withdrawing). An empty
        // transport (unresolved) clears the candidate's entry.
        if transport.is_empty() {
            self.import_transport_v4.remove(&(prefix, import_id));
        } else {
            self.import_transport_v4
                .insert((prefix, import_id), transport.to_vec());
        }

        let mut top = super::super::peer::BgpTop {
            router_id: &self.router_id,
            srv6_ipv6_export: None,
            local_rib: &mut self.local_rib,
            shard: &mut self.shard,
            tx: &self.tx,
            rib_client: &self.ctx.rib,
            attr_store: &mut self.attr_store,
            update_groups: &mut self.update_groups,
            interface_addrs: &self.interface_addrs,
            // No re-export of imported routes: a VPNv4-from-RD
            // re-emitted as a VPNv4-with-same-RD would loop.
            vrf_export: None,
            color_policy: Some(&self.color_policy),
            flex_algo_routes: None,
            flex_algo_srv6_routes: Some(&self.flex_algo_srv6_routes),
            vrf_import: None,
            nexthop_cache: None,
            vrf_transport_v4: Some(&self.import_transport_v4),
            vrf_transport_v6: Some(&self.import_transport_v6),
            as_sets_withdraw: true,
        };
        super::super::route::route_advertise_local_path(
            None,
            prefix,
            &selected,
            local_id,
            &mut top,
            &mut self.peers,
        );

        // Single VRF FIB install path: `fib_install_v4` programs the
        // current best-path winner — the imported route's labelled
        // tunnel entry (via `vrf_transport_v4`) when it wins, or a CE
        // route's plain entry when that wins, or a withdraw when
        // neither. The VRF-bound `ctx.rib` lands it in the VRF table;
        // a placeholder (no-kernel) context's parked client no-ops.
        super::super::route::fib_install_v4(&mut top, prefix, &selected);

        // Fabric changes can displace or restore a local Type-5 even
        // when this VRF does not relay fabric imports.
        let candidates = self.shard.v4.candidates(prefix);
        if self.reexport.any() || candidates.iter().any(|r| r.local_import.is_some()) {
            vrf_export_best_v4(&self.exporter(), prefix, &selected, candidates);
        }

        bgp_vpn_trace!(
            &self.tracing,
            vrf = %self.name,
            %prefix,
            rd = %rd,
            label,
            winners,
            "bgp vrf: ImportV4 written to LocRIB and advertised to CE peers",
        );
    }

    /// Drop an imported route from the per-VRF LocRIB
    /// and advertise the withdraw (or a replacement winner) to
    /// CE peers. Symmetric with [`Self::handle_import_v4`].
    fn handle_withdraw_import(
        &mut self,
        rd: bgp_packet::RouteDistinguisher,
        source: ImportSource,
        prefix: ipnet::Ipv4Net,
    ) {
        // Remove exactly the withdrawing RD's row. An RD this VRF never
        // imported from has nothing to remove — and must not touch a
        // sibling RD's row (the aliasing this fixes).
        let Some(import_id) = self.existing_import_id(rd, source) else {
            bgp_vpn_trace!(
                &self.tracing,
                vrf = %self.name,
                %prefix,
                rd = %rd,
                ?source,
                "bgp vrf: WithdrawImport for an RD with no imports — no-op",
            );
            return;
        };
        let removed = self.shard.remove(
            None,
            prefix,
            import_id,
            super::super::route::ORIGINATED_PEER,
        );
        self.clear_sibling(prefix.into(), import_id);
        // The import policy denied it, or it is withdrawn twice.
        if removed.is_empty() {
            return;
        }
        let selected = self.shard.select_best_path(prefix);
        let removed_n = removed.len();
        let winners = selected.len();

        // Drop the withdrawing candidate's transport. A surviving
        // candidate keeps its own (a dual-homed prefix keeps forwarding
        // on the other PE's tunnel).
        self.import_transport_v4.remove(&(prefix, import_id));

        let mut top = super::super::peer::BgpTop {
            router_id: &self.router_id,
            srv6_ipv6_export: None,
            local_rib: &mut self.local_rib,
            shard: &mut self.shard,
            tx: &self.tx,
            rib_client: &self.ctx.rib,
            attr_store: &mut self.attr_store,
            update_groups: &mut self.update_groups,
            interface_addrs: &self.interface_addrs,
            vrf_export: None,
            color_policy: Some(&self.color_policy),
            flex_algo_routes: None,
            flex_algo_srv6_routes: Some(&self.flex_algo_srv6_routes),
            vrf_import: None,
            nexthop_cache: None,
            vrf_transport_v4: Some(&self.import_transport_v4),
            vrf_transport_v6: Some(&self.import_transport_v6),
            as_sets_withdraw: true,
        };
        super::super::route::route_withdraw_local_path(
            None,
            prefix,
            &selected,
            removed,
            &mut top,
            &mut self.peers,
        );

        // Reconcile the VRF FIB against the *new* best-path. If a CE
        // route was runner-up it now wins and gets installed; if there's
        // no winner left, `fib_install_v4` emits the withdraw. (The old
        // code unconditionally deleted, dropping a now-winning CE route.)
        super::super::route::fib_install_v4(&mut top, prefix, &selected);

        // Inter-AS Option AB: mirror `handle_import_v4` — re-export the
        // replacement winner, or withdraw the global VPNv4 row when the
        // last candidate is gone.
        let candidates = self.shard.v4.candidates(prefix);
        if self.reexport.any() || candidates.iter().any(|r| r.local_import.is_some()) {
            vrf_export_best_v4(&self.exporter(), prefix, &selected, candidates);
        }

        bgp_vpn_trace!(
            &self.tracing,
            vrf = %self.name,
            %prefix,
            rd = %rd,
            removed = removed_n,
            winners,
            "bgp vrf: WithdrawImport removed from LocRIB and withdrawn from CE peers",
        );
    }

    /// VPNv6 counterpart of [`Self::handle_import_v4`]. Inserts the
    /// imported route into the VRF's IPv6 unicast Loc-RIB and fans it
    /// out to CE peers. Unlike v4 we don't pre-stamp a next-hop — the
    /// VRF router-id is IPv4 and can't serve as a v6 next-hop, so
    /// `route_update_ipv6` applies v6 next-hop-self (the CE-facing
    /// session-local address) at advertise time since the row is
    /// `Originated`. The direct Loc-RIB insert bypasses the inbound
    /// `route_ipv6_update` path, so the VRF→global export hook never
    /// fires for an imported route (no VPNv6 round-trip loop).
    fn handle_import_v6(
        &mut self,
        rd: bgp_packet::RouteDistinguisher,
        source: ImportSource,
        prefix: ipnet::Ipv6Net,
        attr: bgp_packet::BgpAttr,
        label: u32,
        transport: &[crate::rib::nht::ResolvedNexthop],
        via_ibgp: bool,
    ) {
        let Some(rib) = self.import_row(rd, source, prefix.into(), attr, label, via_ibgp) else {
            self.handle_withdraw_import_v6(rd, source, prefix);
            return;
        };
        let import_id = rib.remote_id;
        let (_, selected, _gen) = self.shard.update_v6(prefix, rib);
        let winners = selected.len();

        // Per-candidate transport (see `handle_import_v4`).
        if transport.is_empty() {
            self.import_transport_v6.remove(&(prefix, import_id));
        } else {
            self.import_transport_v6
                .insert((prefix, import_id), transport.to_vec());
        }

        let mut top = super::super::peer::BgpTop {
            router_id: &self.router_id,
            srv6_ipv6_export: None,
            local_rib: &mut self.local_rib,
            shard: &mut self.shard,
            tx: &self.tx,
            rib_client: &self.ctx.rib,
            attr_store: &mut self.attr_store,
            update_groups: &mut self.update_groups,
            interface_addrs: &self.interface_addrs,
            vrf_export: None,
            color_policy: Some(&self.color_policy),
            flex_algo_routes: None,
            flex_algo_srv6_routes: Some(&self.flex_algo_srv6_routes),
            vrf_import: None,
            nexthop_cache: None,
            vrf_transport_v4: Some(&self.import_transport_v4),
            vrf_transport_v6: Some(&self.import_transport_v6),
            as_sets_withdraw: true,
        };
        super::super::route::route_advertise_to_peers_v6(
            prefix,
            &selected,
            &mut top,
            &mut self.peers,
        );

        // Single VRF FIB install path (see `handle_import_v4`).
        super::super::route::fib_install_v6(&mut top, prefix, &selected);

        // Inter-AS Option AB (VPNv6): re-export the imported route — see
        // `handle_import_v4`.
        let candidates = self.shard.v6.candidates(prefix);
        if self.reexport.any() || candidates.iter().any(|r| r.local_import.is_some()) {
            vrf_export_best_v6(&self.exporter(), prefix, &selected, candidates);
        }

        bgp_vpn_trace!(
            &self.tracing,
            vrf = %self.name,
            %prefix,
            rd = %rd,
            label,
            winners,
            "bgp vrf: ImportV6 written to LocRIB and advertised to CE peers",
        );
    }

    /// VPNv6 counterpart of [`Self::handle_withdraw_import`].
    fn handle_withdraw_import_v6(
        &mut self,
        rd: bgp_packet::RouteDistinguisher,
        source: ImportSource,
        prefix: ipnet::Ipv6Net,
    ) {
        // See `handle_withdraw_import`: only the withdrawing RD's row.
        let Some(import_id) = self.existing_import_id(rd, source) else {
            bgp_vpn_trace!(
                &self.tracing,
                vrf = %self.name,
                %prefix,
                rd = %rd,
                ?source,
                "bgp vrf: WithdrawImportV6 for an RD with no imports — no-op",
            );
            return;
        };
        let removed = self
            .shard
            .remove_v6(prefix, import_id, super::super::route::ORIGINATED_PEER);
        self.clear_sibling(prefix.into(), import_id);
        // See `handle_withdraw_import`.
        if removed.is_empty() {
            return;
        }
        let selected = self.shard.select_best_path_v6(prefix);
        let removed_n = removed.len();
        let winners = selected.len();

        self.import_transport_v6.remove(&(prefix, import_id));

        let mut top = super::super::peer::BgpTop {
            router_id: &self.router_id,
            srv6_ipv6_export: None,
            local_rib: &mut self.local_rib,
            shard: &mut self.shard,
            tx: &self.tx,
            rib_client: &self.ctx.rib,
            attr_store: &mut self.attr_store,
            update_groups: &mut self.update_groups,
            interface_addrs: &self.interface_addrs,
            vrf_export: None,
            color_policy: Some(&self.color_policy),
            flex_algo_routes: None,
            flex_algo_srv6_routes: Some(&self.flex_algo_srv6_routes),
            vrf_import: None,
            nexthop_cache: None,
            vrf_transport_v4: Some(&self.import_transport_v4),
            vrf_transport_v6: Some(&self.import_transport_v6),
            as_sets_withdraw: true,
        };
        super::super::route::route_advertise_to_peers_v6(
            prefix,
            &selected,
            &mut top,
            &mut self.peers,
        );

        // Reconcile against the new best-path (see `handle_withdraw_import`).
        super::super::route::fib_install_v6(&mut top, prefix, &selected);

        // Inter-AS Option AB (VPNv6): re-export the replacement winner or
        // withdraw the global row — see `handle_withdraw_import`.
        let candidates = self.shard.v6.candidates(prefix);
        if self.reexport.any() || candidates.iter().any(|r| r.local_import.is_some()) {
            vrf_export_best_v6(&self.exporter(), prefix, &selected, candidates);
        }

        bgp_vpn_trace!(
            &self.tracing,
            vrf = %self.name,
            %prefix,
            rd = %rd,
            removed = removed_n,
            winners,
            "bgp vrf: WithdrawImportV6 removed from LocRIB and withdrawn from CE peers",
        );
    }

    /// What an advertisement of one of this VRF's own routes to its CE
    /// peers needs, borrowed at once.
    ///
    /// The `network` and redistribute paths advertise: the session-up sync
    /// dumps the whole Loc-RIB, so a route that is there by then reaches
    /// the CE for free — but one added, changed or removed while the
    /// session is Established is only seen if that path advertises it,
    /// exactly as the import paths do.
    fn ce_advertise_top(&mut self) -> (super::super::peer::BgpTop<'_>, &mut PeerMap) {
        let top = super::super::peer::BgpTop {
            router_id: &self.router_id,
            srv6_ipv6_export: None,
            local_rib: &mut self.local_rib,
            shard: &mut self.shard,
            tx: &self.tx,
            rib_client: &self.ctx.rib,
            attr_store: &mut self.attr_store,
            update_groups: &mut self.update_groups,
            interface_addrs: &self.interface_addrs,
            // No re-export here: the VPN export is emitted separately
            // by the caller via `vrf_export_best_v4` / `_v6`.
            vrf_export: None,
            color_policy: Some(&self.color_policy),
            flex_algo_routes: None,
            flex_algo_srv6_routes: Some(&self.flex_algo_srv6_routes),
            vrf_import: None,
            nexthop_cache: None,
            vrf_transport_v4: Some(&self.import_transport_v4),
            vrf_transport_v6: Some(&self.import_transport_v6),
            as_sets_withdraw: true,
        };
        (top, &mut self.peers)
    }

    /// Bring the VRF's FIB in line after one of its own routes went.
    /// `selected` is what is left: a CE's route or an imported one was
    /// runner-up, was not installed as such, and forwards from now on.
    /// With nothing left the BGP entry goes.
    fn fib_reconcile_v4(
        &mut self,
        prefix: ipnet::Ipv4Net,
        selected: &[super::super::route::BgpRib],
    ) {
        let (mut top, _) = self.ce_advertise_top();
        super::super::route::fib_install_v4(&mut top, prefix, selected);
    }

    /// IPv6 twin of [`Self::fib_reconcile_v4`].
    fn fib_reconcile_v6(
        &mut self,
        prefix: ipnet::Ipv6Net,
        selected: &[super::super::route::BgpRib],
    ) {
        let (mut top, _) = self.ce_advertise_top();
        super::super::route::fib_install_v6(&mut top, prefix, selected);
    }

    /// Push `prefix`'s current best path out to this VRF's Established
    /// CE peers. An empty `selected` is a withdraw (no path left).
    fn advertise_to_ce_v6(
        &mut self,
        prefix: ipnet::Ipv6Net,
        selected: &[super::super::route::BgpRib],
    ) {
        let (mut top, peers) = self.ce_advertise_top();
        super::super::route::route_advertise_to_peers_v6(prefix, selected, &mut top, peers);
    }

    /// Originate one `network <p>` self-route into this VRF's
    /// Loc-RIB as an `Originated` row and emit `Export` so the
    /// global instance promotes it to a VPNv4 advertisement. Shared
    /// by the spawn-time `materialize_self_originated_networks` and
    /// the dynamic [`BgpVrfMsg::OriginateNetwork`] path (a `network`
    /// added to an already-running VRF).
    pub fn originate_self_network_v4(&mut self, prefix: ipnet::Ipv4Net) {
        use bgp_packet::{BgpAttr, BgpNexthop, Origin};

        // Build a self-originated attr: IGP origin, next-hop-self.
        // Local-pref / weight default to the same values
        // `BgpAttr::new` uses for the global `network` path.
        let mut attr = BgpAttr::new();
        attr.origin = Some(Origin::Igp);
        attr.nexthop = Some(BgpNexthop::Ipv4(self.router_id));
        let interned = self.shard.intern(attr);

        let rib = self.self_originated_rib(ipnet::IpNet::V4(prefix), interned);
        let (_, selected, local_id) = self.shard.update(None, prefix, rib);
        // The new row is our own, so there is now something to export:
        // the winner, or our best own row if an import outranks it.
        let exporter = self.exporter();
        vrf_export_best_v4(
            &exporter,
            prefix,
            &selected,
            self.shard.v4.candidates(prefix),
        );
        // Reach CE peers that are already Established (a runtime
        // `network` add); at spawn this is a no-op — no peer is up yet
        // and the session-up sync carries the row.
        let (mut top, peers) = self.ce_advertise_top();
        super::super::route::route_advertise_local_path(
            None, prefix, &selected, local_id, &mut top, peers,
        );
    }

    /// Inverse of [`Self::originate_self_network_v4`]: drop the
    /// self-originated row (ident `ORIGINATED_PEER` / remote 0) for
    /// `prefix`, re-run best-path, and either re-export the surviving
    /// winner or emit `WithdrawExport` when nothing else carries the
    /// prefix. Driven by [`BgpVrfMsg::WithdrawNetwork`] when a
    /// `network` is removed from a running VRF.
    pub fn withdraw_self_network_v4(&mut self, prefix: ipnet::Ipv4Net) {
        // ident `ORIGINATED_PEER` — must match `originate_self_network_v4`
        // (see `self_originated_rib`), else the row is never found.
        let removed = self
            .shard
            .remove(None, prefix, 0, super::super::route::ORIGINATED_PEER);
        if removed.is_empty() {
            return;
        }
        let exporter = self.exporter();
        // `remove` does not re-run best-path; do it explicitly so a
        // surviving own candidate is exported instead of withdrawn (an
        // imported survivor is not: see `vrf_export_attr`).
        let selected = self.shard.select_best_path(prefix);
        vrf_export_best_v4(
            &exporter,
            prefix,
            &selected,
            self.shard.v4.candidates(prefix),
        );
        // Same for the CE side: an empty `selected` withdraws the
        // prefix, a surviving candidate replaces it.
        self.fib_reconcile_v4(prefix, &selected);
        let (mut top, peers) = self.ce_advertise_top();
        super::super::route::route_withdraw_local_path(
            None, prefix, &selected, removed, &mut top, peers,
        );
    }

    /// IPv6 counterpart of [`Self::originate_self_network_v4`]. The
    /// next-hop is a placeholder — the global re-advertise rewrites
    /// it to next-hop-self in `route_update_ipv6`.
    pub fn originate_self_network_v6(&mut self, prefix: ipnet::Ipv6Net) {
        use bgp_packet::{BgpAttr, BgpNexthop, Origin};

        let mut attr = BgpAttr::new();
        attr.origin = Some(Origin::Igp);
        attr.nexthop = Some(BgpNexthop::Ipv6(std::net::Ipv6Addr::UNSPECIFIED));
        let interned = self.shard.intern(attr);

        let rib = self.self_originated_rib(ipnet::IpNet::V6(prefix), interned);
        let (_, selected, _) = self.shard.update_v6(prefix, rib);
        let exporter = self.exporter();
        vrf_export_best_v6(
            &exporter,
            prefix,
            &selected,
            self.shard.v6.candidates(prefix),
        );
        // See `originate_self_network_v4` — reach already-Established
        // CE peers on a runtime `network` add.
        self.advertise_to_ce_v6(prefix, &selected);
    }

    /// IPv6 counterpart of [`Self::withdraw_self_network_v4`].
    pub fn withdraw_self_network_v6(&mut self, prefix: ipnet::Ipv6Net) {
        // ident `ORIGINATED_PEER` — see `withdraw_self_network_v4`.
        let removed = self
            .shard
            .remove_v6(prefix, 0, super::super::route::ORIGINATED_PEER);
        if removed.is_empty() {
            return;
        }
        let exporter = self.exporter();
        let selected = self.shard.select_best_path_v6(prefix);
        vrf_export_best_v6(
            &exporter,
            prefix,
            &selected,
            self.shard.v6.candidates(prefix),
        );
        self.fib_reconcile_v6(prefix, &selected);
        self.advertise_to_ce_v6(prefix, &selected);
    }

    /// Tell the RIB to start redistributing `source` for `afi` into
    /// this VRF. The RIB resolves our subscriber by proto name
    /// (`bgp:vrf:<name>`, registered at spawn) → its `vrf_id` (this
    /// VRF's kernel table id) → walks `vrf_tables[table_id]` and
    /// streams the matching routes back on `rib_rx`. Empty subtype set
    /// = wildcard (every subtype under the rtype). `pub(super)` so
    /// `spawn_bgp_vrf` can replay the staged config at spawn time.
    pub(super) fn redist_subscribe(&self, afi: crate::rib::RedistAfi, source: BgpRedistSource) {
        let _ = self.ctx.rib.send(crate::rib::Message::RedistAdd {
            proto: format!("bgp:vrf:{}", self.name),
            afi,
            rtype: redist_source_rtype(source),
            subtypes: std::collections::BTreeSet::new(),
        });
    }

    /// Inverse of [`Self::redist_subscribe`]: drop the redistribute
    /// subscription. The RIB replays the matched prefixes as
    /// `RouteDel`, which `process_rib_msg` turns into withdraws — so no
    /// local sweep is needed here.
    fn redist_unsubscribe(&self, afi: crate::rib::RedistAfi, source: BgpRedistSource) {
        let _ = self.ctx.rib.send(crate::rib::Message::RedistDel {
            proto: format!("bgp:vrf:{}", self.name),
            afi,
            rtype: redist_source_rtype(source),
        });
    }

    /// Find the address an `update-source <interface>` gives one
    /// neighbor now, among this VRF's interfaces, and store it as the
    /// neighbor's source. The per-VRF twin of the default instance's
    /// `config::update_source_resolve`: nothing to do for a neighbor
    /// with the address form or no statement, and a neighbor held for
    /// want of an address is started the moment the interface gives one.
    ///
    /// Returns `true` when the source changed; the caller owes a
    /// [`Self::bfd_reconcile`] then.
    pub(in crate::bgp) fn update_source_resolve(&mut self, ident: usize) -> bool {
        use super::super::update_source::{Adopted, adopt};
        let Some((ifname, address)) = self.peers.get_by_idx(ident).and_then(|peer| {
            let ifname = peer.config.transport.update_source_if.clone()?;
            Some((ifname, peer.address))
        }) else {
            return false;
        };
        let want = self.source_interfaces.resolve(&ifname, address);
        let Some(peer) = self.peers.get_mut_by_idx(ident) else {
            return false;
        };
        match adopt(peer, want) {
            Adopted::Unchanged => false,
            Adopted::Changed { start } => {
                if start {
                    let _ = self
                        .tx
                        .try_send(Message::Event(ident, super::super::peer::Event::Start));
                }
                true
            }
        }
    }

    /// What a link or address event of this VRF may have changed for a
    /// neighbor, made again for each one: the address its
    /// `update-source <interface>` gives
    /// ([`Self::update_source_resolve`]), then its BFD session, which is
    /// keyed by that address and by the interface the neighbor is
    /// connected on ([`Self::bfd_reconcile`]). A session asked for
    /// before the RIB reported its interface gets the interface here.
    fn interfaces_changed(&mut self) {
        for ident in self.peers.idents() {
            self.update_source_resolve(ident);
            self.bfd_reconcile(ident);
        }
    }

    /// Consume one RIB notification. The route add/del stream feeds a
    /// per-VRF redistribute subscriber; the link and address events of
    /// this VRF's interfaces are kept for `update-source <interface>`
    /// and for the BFD sessions' interfaces
    /// ([`Self::source_interfaces`]), and a next hop that resolves in
    /// another way has its routes installed again. Router-id / EoR
    /// markers are ignored.
    fn process_rib_msg(&mut self, msg: crate::rib::api::RibRx) {
        use crate::rib::RouteBatch;
        use crate::rib::api::RibRx;
        if self.source_interfaces.rib_event(&msg) {
            self.interfaces_changed();
            return;
        }
        match msg {
            RibRx::RouteAdd { rtype, routes, .. } => match routes {
                RouteBatch::V4(entries) => {
                    for e in entries {
                        self.redist_inject_v4(rtype, e.prefix, e.metric);
                    }
                }
                RouteBatch::V6(entries) => {
                    for e in entries {
                        self.redist_inject_v6(rtype, e.prefix, e.metric);
                    }
                }
            },
            RibRx::RouteDel { rtype, routes, .. } => match routes {
                RouteBatch::V4(entries) => {
                    for e in entries {
                        self.redist_withdraw_v4(rtype, e.prefix);
                    }
                }
                RouteBatch::V6(entries) => {
                    for e in entries {
                        self.redist_withdraw_v6(rtype, e.prefix);
                    }
                }
            },
            RibRx::NexthopUpdate {
                vrf_id,
                nh,
                resolution,
            } => {
                let nexthops = self.local_rib.vrf_nexthops.as_mut();
                let moved = nexthops.map(|n| n.update(vrf_id, nh, resolution));
                let moved = moved.unwrap_or_default();
                self.reinstall(&moved.reinstall);
                for prefix in moved.reselect {
                    self.settle_paths(prefix);
                }
            }
            _ => {}
        }
    }

    /// Take every next hop as resolved, where no RIB answers.
    #[cfg(test)]
    fn assume_nexthops_resolve(&mut self) {
        if let Some(nexthops) = &mut self.local_rib.vrf_nexthops {
            nexthops.all_resolve = true;
        }
    }

    /// Follow the next hops of the paths that changed since the last time,
    /// and select anew where one is no longer, or now is, a candidate
    /// ([`super::nht`]).
    fn settle_unsettled_paths(&mut self) {
        let nexthops = self.local_rib.vrf_nexthops.as_mut();
        for prefix in nexthops.map(|n| n.take_unsettled()).unwrap_or_default() {
            self.settle_paths(prefix);
        }
    }

    /// Paths that kept losing their next hop have waited long enough.
    fn end_nexthop_waits(&mut self) {
        if let Some(nexthops) = &mut self.local_rib.vrf_nexthops {
            nexthops.end_waits();
        }
    }

    /// Make the paths to `prefix` candidates, or not, as their next hops
    /// say, and pass on the best path that is left: to the FIB, the VPN and
    /// the CEs.
    fn settle_paths(&mut self, prefix: ipnet::IpNet) {
        use super::super::route;

        let Some(nexthops) = &mut self.local_rib.vrf_nexthops else {
            return;
        };
        let paths = match prefix {
            ipnet::IpNet::V4(p) => self.shard.v4.candidates(p),
            ipnet::IpNet::V6(p) => self.shard.v6.candidates(p),
        };
        nexthops.follow(&self.ctx.rib, prefix, paths);
        let candidate = |path: &route::BgpRib| nexthops.is_candidate(prefix, path);
        let changed = match prefix {
            ipnet::IpNet::V4(p) => self.shard.v4.set_reachable(p, candidate),
            ipnet::IpNet::V6(p) => self.shard.v6.set_reachable(p, candidate),
        };
        if changed.is_empty() {
            return;
        }
        self.reselect_unicast(prefix, changed);
    }

    /// A new MED rule can move the VRF winner, its multipath set, or
    /// just the best publishable path behind a sibling. Reconcile every
    /// prefix with a choice of reachable paths, including untracked CEs.
    fn reselect_med(&mut self, med: MedPolicy) {
        // Apply each edit in order, even when the global task has already
        // installed a later one. Selection, exports and local publication
        // must all see the same policy until the next message.
        let previous = self.shard.v4.med_policy();
        self.shard.v4.set_vrf_med(med);
        self.shard.v6.set_vrf_med(med);
        // A policy may have denied the sibling. Its received alternative
        // can still compete for publication outside the ordinary table.
        for &prefix in self.local.alternates.keys() {
            match prefix {
                ipnet::IpNet::V4(p) => self.shard.v4.6.record(p),
                ipnet::IpNet::V6(p) => self.shard.v6.6.record(p),
            }
        }
        let competing = |paths: &[super::super::route::BgpRib]| {
            paths
                .iter()
                .filter(|p| p.nexthop_reachable)
                .nth(1)
                .is_some()
        };
        let prefixes: Vec<_> = self
            .shard
            .v4
            .0
            .iter()
            .filter_map(|(p, paths)| competing(paths).then_some(ipnet::IpNet::V4(p)))
            .chain(
                self.shard
                    .v6
                    .0
                    .iter()
                    .filter_map(|(p, paths)| competing(paths).then_some(ipnet::IpNet::V6(p))),
            )
            .collect();
        let exporter = self.exporter();
        for prefix in prefixes {
            match prefix {
                ipnet::IpNet::V4(p) => {
                    let Some(change) = med_change(&mut self.shard.v4, p, previous, &exporter)
                    else {
                        continue;
                    };
                    if let Some(to) = change.export {
                        vrf_export_to_v4(
                            &exporter,
                            to,
                            p,
                            &change.selected,
                            self.shard.v4.candidates(p),
                        );
                    }
                    if change.fib {
                        self.fib_reconcile_v4(p, &change.selected);
                    }
                    if change.ce {
                        let (mut top, peers) = self.ce_advertise_top();
                        super::super::route::route_advertise_to_peers(
                            None,
                            p,
                            &change.selected,
                            0,
                            &mut top,
                            peers,
                        );
                    }
                }
                ipnet::IpNet::V6(p) => {
                    let Some(change) = med_change(&mut self.shard.v6, p, previous, &exporter)
                    else {
                        continue;
                    };
                    if let Some(to) = change.export {
                        vrf_export_to_v6(
                            &exporter,
                            to,
                            p,
                            &change.selected,
                            self.shard.v6.candidates(p),
                        );
                    }
                    if change.fib {
                        self.fib_reconcile_v6(p, &change.selected);
                    }
                    if change.ce {
                        self.advertise_to_ce_v6(p, &change.selected);
                    }
                }
            }
        }
    }

    pub(super) fn reselect_unicast(
        &mut self,
        prefix: ipnet::IpNet,
        changed: std::collections::BTreeSet<std::net::IpAddr>,
    ) {
        use super::super::route;
        let exporter = self.exporter();
        match prefix {
            ipnet::IpNet::V4(p) => {
                let selected = self.shard.select_best_path(p);
                vrf_export_best_v4(&exporter, p, &selected, self.shard.v4.candidates(p));
                self.fib_reconcile_v4(p, &selected);
                let (mut top, peers) = self.ce_advertise_top();
                route::route_advertise_to_peers(None, p, &selected, 0, &mut top, peers);
                for nh in changed {
                    route::route_addpath_nexthop_flip(None, p, nh, &mut top, peers);
                }
            }
            ipnet::IpNet::V6(p) => {
                let selected = self.shard.select_best_path_v6(p);
                vrf_export_best_v6(&exporter, p, &selected, self.shard.v6.candidates(p));
                self.fib_reconcile_v6(p, &selected);
                self.advertise_to_ce_v6(p, &selected);
            }
        }
    }

    /// Install the best paths of `prefixes` again, for the RIB to attach
    /// them to what their next hops resolve to now. Nothing is selected or
    /// advertised anew.
    fn reinstall(&mut self, prefixes: &[ipnet::IpNet]) {
        let (mut top, _) = self.ce_advertise_top();
        for prefix in prefixes {
            match *prefix {
                ipnet::IpNet::V4(p) => {
                    let selected = top.shard.select_best_path(p);
                    super::super::route::fib_install_v4(&mut top, p, &selected);
                }
                ipnet::IpNet::V6(p) => {
                    let selected = top.shard.select_best_path_v6(p);
                    super::super::route::fib_install_v6(&mut top, p, &selected);
                }
            }
        }
    }

    /// Originate one redistributed IPv4 route into this VRF's Loc-RIB,
    /// export the winner to the global VPNv4 table and advertise it to the
    /// CE peers. Mirrors
    /// [`Self::originate_self_network_v4`] but keyed by a redistribute
    /// identity (so it coexists with a `network` row for the same
    /// prefix) and carries the source RIB cost as MED.
    fn redist_inject_v4(
        &mut self,
        rtype: crate::rib::RibType,
        prefix: ipnet::Ipv4Net,
        metric: u32,
    ) {
        use bgp_packet::{BgpAttr, BgpNexthop, Med, Origin};

        let mut attr = BgpAttr::new();
        attr.origin = Some(Origin::Incomplete);
        attr.nexthop = Some(BgpNexthop::Ipv4(self.router_id));
        attr.med = Some(Med::new(metric));
        let interned = self.shard.intern(attr);

        let rib = self.redist_originated_rib(ipnet::IpNet::V4(prefix), interned, rtype);
        let (_, selected, local_id) = self.shard.update(None, prefix, rib);
        let exporter = self.exporter();
        vrf_export_best_v4(
            &exporter,
            prefix,
            &selected,
            self.shard.v4.candidates(prefix),
        );
        let (mut top, peers) = self.ce_advertise_top();
        super::super::route::route_advertise_local_path(
            None, prefix, &selected, local_id, &mut top, peers,
        );
    }

    /// Inverse of [`Self::redist_inject_v4`].
    fn redist_withdraw_v4(&mut self, rtype: crate::rib::RibType, prefix: ipnet::Ipv4Net) {
        let removed = self
            .shard
            .remove(None, prefix, redist_remote_id(rtype), ORIGINATED_PEER);
        if removed.is_empty() {
            return;
        }
        let exporter = self.exporter();
        let selected = self.shard.select_best_path(prefix);
        vrf_export_best_v4(
            &exporter,
            prefix,
            &selected,
            self.shard.v4.candidates(prefix),
        );
        self.fib_reconcile_v4(prefix, &selected);
        let (mut top, peers) = self.ce_advertise_top();
        super::super::route::route_withdraw_local_path(
            None, prefix, &selected, removed, &mut top, peers,
        );
    }

    /// IPv6 counterpart of [`Self::redist_inject_v4`]. The next-hop is a
    /// placeholder — the global re-advertise rewrites it to
    /// next-hop-self in `route_update_ipv6`.
    fn redist_inject_v6(
        &mut self,
        rtype: crate::rib::RibType,
        prefix: ipnet::Ipv6Net,
        metric: u32,
    ) {
        use bgp_packet::{BgpAttr, BgpNexthop, Med, Origin};

        let mut attr = BgpAttr::new();
        attr.origin = Some(Origin::Incomplete);
        attr.nexthop = Some(BgpNexthop::Ipv6(std::net::Ipv6Addr::UNSPECIFIED));
        attr.med = Some(Med::new(metric));
        let interned = self.shard.intern(attr);

        let rib = self.redist_originated_rib(ipnet::IpNet::V6(prefix), interned, rtype);
        let (_, selected, _) = self.shard.update_v6(prefix, rib);
        let exporter = self.exporter();
        vrf_export_best_v6(
            &exporter,
            prefix,
            &selected,
            self.shard.v6.candidates(prefix),
        );
        self.advertise_to_ce_v6(prefix, &selected);
    }

    /// IPv6 counterpart of [`Self::redist_withdraw_v4`].
    fn redist_withdraw_v6(&mut self, rtype: crate::rib::RibType, prefix: ipnet::Ipv6Net) {
        let removed = self
            .shard
            .remove_v6(prefix, redist_remote_id(rtype), ORIGINATED_PEER);
        if removed.is_empty() {
            return;
        }
        let exporter = self.exporter();
        let selected = self.shard.select_best_path_v6(prefix);
        vrf_export_best_v6(
            &exporter,
            prefix,
            &selected,
            self.shard.v6.candidates(prefix),
        );
        self.fib_reconcile_v6(prefix, &selected);
        self.advertise_to_ce_v6(prefix, &selected);
    }

    /// A redistribute-originated [`BgpRib`]: the self-originated shape
    /// with a redistribute identity (ident `ORIGINATED_PEER`, per-rtype
    /// `remote_id`) so distinct sources — and a `network` row at
    /// id 0 — coexist for the same prefix without overwriting.
    fn redist_originated_rib(
        &self,
        prefix: ipnet::IpNet,
        attr: std::sync::Arc<bgp_packet::BgpAttr>,
        rtype: crate::rib::RibType,
    ) -> super::super::route::BgpRib {
        let mut rib = self.self_originated_rib(prefix, attr);
        rib.ident = ORIGINATED_PEER;
        rib.remote_id = redist_remote_id(rtype);
        rib
    }

    /// Build a fresh [`VrfExporter`] pointing at the global task.
    fn exporter(&self) -> VrfExporter {
        VrfExporter {
            med: self.shard.v4.med_policy(),
            name: self.name.clone(),
            tx: self.global_tx.clone(),
            label: self.label,
            reexport: self.reexport,
            domains: self.domains,
            policies: self.policies.clone(),
        }
    }

    /// A self-originated `BgpRib` (ident 0 / remote 0) to `prefix`,
    /// carrying the interned `attr`. Identical shape for v4 and v6 —
    /// only the shard table the caller inserts into differs.
    fn self_originated_rib(
        &self,
        prefix: ipnet::IpNet,
        attr: std::sync::Arc<bgp_packet::BgpAttr>,
    ) -> super::super::route::BgpRib {
        super::super::route::BgpRib {
            // The origin of a route without an AS_PATH is this VRF's
            // own AS (RFC 8481 section 4). Its AS_PATH is not verified:
            // no neighbor sent it.
            rpki: crate::rpki::Validity {
                origin: self.shard.rpki.state(prefix, &attr),
                ..Default::default()
            },
            evpn_label2: None,
            evpn_gw_ip: None,
            remote_id: 0,
            local_id: 0,
            attr,
            // `ORIGINATED_PEER`, not 0: a self-originated row must not
            // alias any real peer's ident, or the egress split-horizon
            // (`route_update_ipv4`: `rib.ident == ctx.ident`) drops the
            // route when advertising to the peer that happens to hold
            // ident 0 (the first CE enrolled in this VRF's PeerMap). The
            // redistribute path already uses `ORIGINATED_PEER` for the
            // same reason; the withdraw paths key on it too.
            ident: super::super::route::ORIGINATED_PEER,
            router_id: self.router_id,
            peer_addr: None,
            weight: 32768,
            tag: 0,
            typ: super::super::route::BgpRibType::Originated,
            from_client: false,
            best_path: false,
            multipath: false,
            best_reason: super::super::route::Reason::Default,
            label: None,
            local_label: None,
            nexthop: None,
            nexthop_reachable: true,
            igp_metric: 0,
            enhe_egress: None,
            stale: false,
            esi: None,
            vrf_transit_only: false,
            vrf_imported: false,
            via_ibgp: false,
            local_import: None,
            smet_flags: 0,
            igmp_max_resp_time: 0,
            ingress_region: None,
            mup_st1: None,
            vxlan_vtep: None,
        }
    }

    /// Add a CE peer to this running VRF task. Task-side half of the
    /// incremental neighbor-add path: the global side already resolved
    /// `remote_as`, `config` (family set + next-hop-self) and `knobs`
    /// against `Bgp::neighbor_groups`, so this simply builds and starts
    /// the peer with the SAME `insert_started_peer` the spawn-time
    /// materialize uses — a peer added at runtime is built identically to
    /// one present at spawn. Idempotent on the running FSM: `insert_with_key`
    /// keeps the live peer's ident on a re-add.
    fn add_peer(
        &mut self,
        addr: std::net::IpAddr,
        remote_as: u32,
        config: PeerConfig,
        knobs: &InheritableKnobs,
        policy_refs: &std::collections::BTreeMap<
            (bgp_packet::AfiSafi, super::super::vrf_config::VrfPolicyRef),
            String,
        >,
    ) {
        super::spawn::insert_started_peer(self, &addr, remote_as, config, knobs, policy_refs);
        // Install this peer's MD5 key on the VRF listener so a CE-initiated
        // (passive) authenticated session comes up without waiting for a
        // respawn. The active/dial side is keyed from `peer.config` directly;
        // the listener needs an explicit per-address install. TCP-AO rides
        // the key-chain watch `insert_started_peer` just registered — its
        // resolve reply runs `resolve_ao_keys`, which keys the listener — so
        // it needs no call here (the resolved key isn't known yet anyway).
        self.refresh_listener_md5();
        bgp_vrf_trace!(
            &self.tracing,
            vrf = %self.name,
            peer = %addr,
            remote_as,
            "bgp vrf: added CE peer at runtime",
        );
    }

    /// Enumerate one peer's registered policy / prefix-set watches, as
    /// `(name, ident, policy_type)`, captured before a peer leaves the map
    /// so the runtime remove / rebind path can Unregister them. (Whole-VRF
    /// teardown instead clears every watch in one shot via
    /// `policy::Message::UnregisterProto` in `despawn_bgp_vrf`.)
    fn peer_policy_watches(
        &self,
        addr: &std::net::IpAddr,
    ) -> Vec<(String, usize, crate::policy::PolicyType)> {
        use crate::policy::PolicyType;
        let mut out = Vec::new();
        let Some(peer) = self.peers.get(addr) else {
            return out;
        };
        let idx = peer.ident;
        let mut push = |name: Option<&String>, policy_type: PolicyType, fam| {
            if let Some(name) = name {
                out.push((
                    name.clone(),
                    super::super::config::peer_policy_ident(idx, Some(fam)),
                    policy_type,
                ));
            }
        };
        for (fam, io) in &peer.policy_list {
            push(
                io.get(&super::super::policy::InOut::Input).name.as_ref(),
                PolicyType::PolicyListIn,
                *fam,
            );
            push(
                io.get(&super::super::policy::InOut::Output).name.as_ref(),
                PolicyType::PolicyListOut,
                *fam,
            );
        }
        for (fam, io) in &peer.prefix_set {
            push(
                io.get(&super::super::policy::InOut::Input).name.as_ref(),
                PolicyType::PrefixSetIn,
                *fam,
            );
            push(
                io.get(&super::super::policy::InOut::Output).name.as_ref(),
                PolicyType::PrefixSetOut,
                *fam,
            );
        }
        out
    }

    /// Unregister a set of `(name, ident, policy_type)` policy watches on
    /// this VRF's policy channel — the per-peer analog of the despawn-time
    /// cleanup, so a removed / rebound CE peer's watches don't linger in
    /// the actor (and a stale `None` reply can't clear a live binding).
    fn unregister_policy_watches(&self, watches: &[(String, usize, crate::policy::PolicyType)]) {
        if watches.is_empty() {
            return;
        }
        let Some(policy_tx) = &self.policy_tx else {
            return;
        };
        let proto = self.policy_proto();
        for (name, ident, policy_type) in watches {
            let _ = policy_tx.send(crate::policy::Message::Unregister {
                proto: proto.clone(),
                name: name.clone(),
                ident: *ident,
                policy_type: *policy_type,
            });
        }
    }

    /// Register or Unregister a peer's TCP-AO key-chain watch on this VRF's
    /// policy channel. Keyed by the RAW `ident` (not `peer_policy_ident`)
    /// and the `KeyChain` policy type — matching the spawn-time
    /// `insert_started_peer` registration, and distinct from the policy /
    /// prefix-set watches [`Self::peer_policy_watches`] tracks, so it must be
    /// (un)registered on its own by the runtime add / reconfigure / remove
    /// paths.
    fn ao_keychain_watch(&self, name: &str, ident: usize, register: bool) {
        let Some(policy_tx) = &self.policy_tx else {
            return;
        };
        let policy_type =
            crate::policy::PolicyType::KeyChain(crate::policy::KeyChainScope::BgpNeighbor);
        let proto = self.policy_proto();
        let msg = if register {
            crate::policy::Message::Register {
                proto,
                name: name.to_string(),
                ident,
                policy_type,
            }
        } else {
            crate::policy::Message::Unregister {
                proto,
                name: name.to_string(),
                ident,
                policy_type,
            }
        };
        let _ = policy_tx.send(msg);
    }

    /// Remove a CE peer from this running VRF task. Mirrors the global
    /// `remove_peer_full` (`config.rs`): `route_clean` withdraws the
    /// peer's routes (Adj-RIB-In sweep + best-path re-run + CE
    /// re-advertise), `update_group::detach` drops its update-group
    /// membership so no group keeps the dead ident, then the peer
    /// leaves `peers`. The listener auth / TCP-MSS / IP_TRANSPARENT
    /// reconciliations the global path also runs have no per-VRF analog
    /// (the VRF task owns no shared listener — passive connects arrive
    /// via `BgpVrfMsg::Accept`), so they are deliberately omitted. The
    /// peer's policy watches are Unregistered, the per-peer analog of the
    /// despawn cleanup.
    fn remove_peer(&mut self, addr: std::net::IpAddr) {
        let Some(peer_idx) = self.peers.get(&addr).map(|p| p.ident) else {
            // Nothing to remove — the peer was never materialized (e.g.
            // it had no remote-as, so `resolve_vrf_peer_config` skipped
            // it and the global diff still emitted a RemovePeer).
            return;
        };
        // Capture the peer's policy watches before it leaves the map.
        let watches = self.peer_policy_watches(&addr);
        // BMP: if its session was reported up, it is reported down. The
        // connection is about to be closed without a NOTIFICATION.
        if self.bmp.is_active() {
            self.bmp
                .peer_down(peer_idx, crate::bgp::bmp::DownCause::deconfigured());
        }
        // Withdraw exports (`vrf_export: Some`), NOT `None` as the global
        // `remove_peer_full` uses. The global instance has no VPNv4 export
        // concept, but a per-VRF CE peer's learned routes WERE exported to
        // the global VPNv4 table (the normal session-down path runs
        // `route_clean` inside `fsm` with this same `Some(&exporter)`), so
        // deleting the neighbor must withdraw them the same way — else a
        // stale VPNv4 advertisement outlives the CE route that fed it.
        let exporter = self.exporter();
        let mut top = super::super::peer::BgpTop {
            router_id: &self.router_id,
            srv6_ipv6_export: None,
            local_rib: &mut self.local_rib,
            shard: &mut self.shard,
            tx: &self.tx,
            rib_client: &self.ctx.rib,
            attr_store: &mut self.attr_store,
            update_groups: &mut self.update_groups,
            interface_addrs: &self.interface_addrs,
            vrf_export: Some(&exporter),
            color_policy: Some(&self.color_policy),
            flex_algo_routes: None,
            flex_algo_srv6_routes: Some(&self.flex_algo_srv6_routes),
            vrf_import: None,
            nexthop_cache: None,
            vrf_transport_v4: Some(&self.import_transport_v4),
            vrf_transport_v6: Some(&self.import_transport_v6),
            as_sets_withdraw: true,
        };
        // Per-VRF tasks don't drive the global shard pool (their RIB is
        // the VRF's own), so pass `None` for shards — same as every other
        // per-VRF route op.
        super::super::route::route_clean(peer_idx, &mut top, &mut self.peers, None);
        // Update-groups live outside `PeerMap`: the removal below purges
        // the membership index, but the group member sets must be
        // detached explicitly or the dead ident lingers there.
        super::super::update_group::detach(&mut self.update_groups, &mut self.peers, peer_idx);
        // Drop this peer's inbound-policy snapshot from the shard so it
        // holds none for a dead ident (the add path seeds a new peer's).
        self.shard.set_in_policy(peer_idx, None);
        // Drop this peer's key from the VRF listener before it leaves the
        // map. `refresh_listener_*` only (re)installs for peers still
        // present, so it can't clear a departed peer's key; a lingering MD5
        // key would make the kernel demand MD5 on future SYNs from this
        // address, breaking a later no-auth peer re-added at the same IP.
        // `last_ao_installed` is maintained by `refresh_listener_ao`.
        if let Some(peer) = self.peers.get(&addr) {
            let ao_ids = peer
                .last_ao_installed
                .as_ref()
                .map(|key| (key.send_id, key.recv_id));
            let fd = match addr {
                std::net::IpAddr::V4(_) => self.listen_fd_v4,
                std::net::IpAddr::V6(_) => self.listen_fd_v6,
            };
            if let Some(fd) = fd {
                let _ = super::super::auth::set_tcp_md5_key(fd, addr, b"");
                if let Some((s, r)) = ao_ids {
                    let _ = super::super::auth::del_tcp_ao_key(fd, addr, s, r);
                }
            }
        }
        // Unregister the peer's TCP-AO key-chain watch. It's a raw-ident
        // `KeyChain` watch, separate from the policy / prefix-set watches
        // above, so it needs its own Unregister — otherwise it lingers in the
        // actor until the whole VRF despawns (`UnregisterProto`).
        let ao_chain = self
            .peers
            .get(&addr)
            .and_then(|p| p.config.transport.ao_config.as_ref())
            .map(|ao| ao.key_chain.clone())
            .filter(|c| !c.is_empty());
        if let Some(chain) = &ao_chain {
            self.ao_keychain_watch(chain, peer_idx, false);
        }
        // Tear down this peer's BFD session (if any) before it leaves the map.
        // `bfd_reconcile` can't do it — it reads `peer.config.bfd` (still
        // "enabled") and would re-subscribe — so unsubscribe the tracked key
        // directly. Whole-VRF despawn would clear it via `UnsubscribeClient`,
        // but a per-peer remove must drop it now.
        if let (Some(key), Some(bfd_client_tx)) = (
            self.peers.get(&addr).and_then(|p| p.bfd_session_key),
            self.bfd_client_tx.clone(),
        ) {
            let _ = bfd_client_tx.send(crate::bfd::inst::ClientReq::Unsubscribe {
                client: self.bfd_client(),
                key,
            });
        }
        self.peers.remove(&addr);
        self.unregister_policy_watches(&watches);
        // Notify the global accept dispatcher this VRF no longer claims the
        // address — the symmetric counterpart to the spawn-site
        // `RegisterPeer` emission. The global runtime-diff dispatch also
        // clears `peer_index` directly for immediacy; this message is the
        // owner-guarded async backstop (a stale unregister can't clobber a
        // fresh claim another VRF made on the same address).
        let _ = self.global_tx.send(BgpGlobalMsg::UnregisterPeer {
            vrf: self.name.clone(),
            addr,
        });
        bgp_vrf_trace!(
            &self.tracing,
            vrf = %self.name,
            peer = %addr,
            "bgp vrf: removed CE peer at runtime",
        );
    }

    /// Reconfigure an existing CE peer on this running VRF task. The
    /// global side resolved the new `remote_as`, `config` and `knobs`
    /// against the group map; this applies them to the live peer and
    /// bounces only when re-OPEN is required.
    ///
    /// Bounce criteria — a faithful subset of the global neighbor rules.
    /// The session knobs are applied through the SHARED
    /// `apply_resolved_session_knobs` (the same `apply_*` primitives the
    /// global path uses), which returns whether any of them needs a fresh
    /// OPEN; a change to the negotiated address-family set (`config.mp`)
    /// on an Established session adds to that. Everything else (timers,
    /// description, next-hop-self, per-AFI knobs) takes effect on the next
    /// advertisement without dropping the session.
    ///
    /// remote-as: a bare remote-as change does NOT bounce, mirroring the
    /// global `config_remote_as` (`config.rs`), which only sets
    /// remote_as / peer_type / start() with no `Event::Stop`. Only the
    /// mp / session-knob change bounces.
    fn reconfigure_peer(
        &mut self,
        addr: std::net::IpAddr,
        remote_as: u32,
        config: PeerConfig,
        knobs: &InheritableKnobs,
        policy_refs: &std::collections::BTreeMap<
            (bgp_packet::AfiSafi, super::super::vrf_config::VrfPolicyRef),
            String,
        >,
    ) {
        use super::super::peer::PeerType;
        if self.peers.get(&addr).is_none() {
            // Not present (e.g. it never had a remote-as). Treat a
            // reconfigure of an absent peer as an add so a peer that
            // gains a remote-as via edit still comes up.
            self.add_peer(addr, remote_as, config, knobs, policy_refs);
            return;
        }
        // Capture the currently-registered policy watches so we can diff
        // them against the new refs after applying the config.
        let old_watches = self.peer_policy_watches(&addr);

        let peer = self.peers.get_mut(&addr).expect("peer present");
        let ident = peer.ident;
        // The TCP-AO key-chain binding before the config swap, so a change
        // can be detected after and the watch re-subscribed.
        let old_ao_chain = peer
            .config
            .transport
            .ao_config
            .as_ref()
            .map(|ao| ao.key_chain.clone())
            .filter(|c| !c.is_empty());
        // `AfiSafis` is not `PartialEq`; compare its inner
        // `BTreeMap<AfiSafi, bool>` key set directly for the family-set
        // change.
        let before_mp: std::collections::BTreeSet<bgp_packet::AfiSafi> =
            peer.config.mp.0.keys().copied().collect();
        // ADD-PATH rides the same OPEN (RFC 7911 §4), so a changed mode
        // needs the same bounce.
        let before_add_path = peer.config.effective_add_path();
        // So do the per-family graceful-restart settings (RFC 4724 §3,
        // RFC 9494 §3).
        let before_restart = peer.config.effective_graceful_restart();
        // And `encapsulation-type`, which is in no OPEN: whether the
        // neighbor's SRv6 SIDs are taken is decided when a route arrives,
        // so the ones it sent before have to be sent again.
        let before_srv6_encap = peer.ipv6_srv6_encap();
        peer.remote_as = remote_as;
        peer.peer_type = if remote_as == self.asn {
            PeerType::IBGP
        } else {
            PeerType::EBGP
        };
        // Apply the config blob first, then the resolved session knobs on
        // top: knob-applied `Peer` fields (e.g. `reflector_client`, a
        // `Peer` field NOT in `PeerConfig`) must win over a blob-swap that
        // would otherwise drop them.
        // The TCP-AO key is this task's own, and not in the config it is
        // sent: kept, for `resolve_ao_keys` below to compare with.
        let ao_key = peer.config.transport.resolved_ao_key.take();
        peer.config = config;
        peer.config.transport.resolved_ao_key = ao_key;
        let mut bounce = super::super::neighbor_group::apply_resolved_session_knobs(peer, knobs);
        let after_mp: std::collections::BTreeSet<bgp_packet::AfiSafi> =
            peer.config.mp.0.keys().copied().collect();
        bounce |= (before_mp != after_mp
            || before_add_path != peer.config.effective_add_path()
            || before_restart != peer.config.effective_graceful_restart()
            || before_srv6_encap != peer.ipv6_srv6_encap())
            && peer.open_sent();
        // The TCP-AO key-chain binding after the config swap (set by
        // `apply_resolved_session_knobs`'s `apply_ao_config`).
        let new_ao_chain = peer
            .config
            .transport
            .ao_config
            .as_ref()
            .map(|ao| ao.key_chain.clone())
            .filter(|c| !c.is_empty());
        // A peer that was never started (added while it lacked a
        // remote-as) needs arming now that one resolved. `start()` is
        // idempotent and self-gating, so calling it unconditionally is
        // safe.
        peer.start();

        // Re-bind the policy / prefix-set slots and reconcile watches:
        // Unregister the ones that were dropped or changed, Register the
        // new set. Done after the config swap (which does NOT touch the
        // resolved slots — those live on `Peer`, not `PeerConfig`).
        self.rebind_policy_refs(&addr, policy_refs, &old_watches);

        if bounce {
            // Bounce through the FSM event channel, exactly like the
            // global `clear bgp <peer>` / config-change path
            // (`Message::Event(idx, Event::Stop)`). `fsm_stop` returns
            // Idle with no NOTIFICATION; the peer re-dials and OPENs with
            // the new family set / session parameters.
            self.stop_peer(ident);
        }
        // Push a changed/removed MD5 password to the VRF listener (passive
        // side); the active dial already picked it up from `peer.config`.
        self.refresh_listener_md5();
        // TCP-AO: if the key-chain binding changed, re-subscribe the watch
        // (Unregister the old chain, Register the new). Re-resolve the key
        // either way: `resolve_ao_keys` recomputes `resolved_ao_key` from the
        // current key-chain snapshot NOW — clearing a removed / undefined
        // chain and adopting an already-known one, refreshing the listener,
        // and bouncing a live session whose key changed. A not-yet-known
        // chain's Register reply calls `resolve_ao_keys` again on arrival.
        if old_ao_chain != new_ao_chain {
            if let Some(old) = &old_ao_chain {
                self.ao_keychain_watch(old, ident, false);
            }
            if let Some(new) = &new_ao_chain {
                self.ao_keychain_watch(new, ident, true);
            }
        }
        self.resolve_ao_keys();
        // The config swap above put the statement back as written: an
        // `update-source <interface>` is a name again, so find what it
        // gives before BFD (keyed by it) is reconciled.
        self.update_source_resolve(ident);
        // Reconcile BFD against the new config: `bfd_reconcile` subscribes /
        // unsubscribes / re-parametrizes the session to match `peer.config.bfd`
        // (a no-op when unchanged). Covers a runtime `bfd enabled` toggle or an
        // echo-param edit on a live CE session.
        self.bfd_reconcile(ident);
        bgp_vrf_trace!(
            &self.tracing,
            vrf = %self.name,
            peer = %addr,
            remote_as,
            bounced = bounce,
            "bgp vrf: reconfigured CE peer at runtime",
        );
    }

    /// Set a peer's policy / prefix-set slots to `policy_refs` and
    /// reconcile the actor watches: Unregister any of `old_watches` whose
    /// `(name, ident, policy_type)` is no longer wanted, and Register the
    /// wanted set (a Register for an unchanged watch is a harmless
    /// refresh). Used by [`Self::reconfigure_peer`].
    fn rebind_policy_refs(
        &mut self,
        addr: &std::net::IpAddr,
        policy_refs: &std::collections::BTreeMap<
            (bgp_packet::AfiSafi, super::super::vrf_config::VrfPolicyRef),
            String,
        >,
        old_watches: &[(String, usize, crate::policy::PolicyType)],
    ) {
        use super::super::policy::InOut;
        use super::super::vrf_config::VrfPolicyRef;

        // First clear every currently-bound slot, then set the wanted
        // ones, so a dropped ref leaves an empty slot (fail-closed) rather
        // than a stale name.
        let Some(peer) = self.peers.get_mut(addr) else {
            return;
        };
        let ident = peer.ident;
        for io in peer.policy_list.values_mut() {
            io.get_mut(&InOut::Input).name = None;
            io.get_mut(&InOut::Output).name = None;
        }
        for io in peer.prefix_set.values_mut() {
            io.get_mut(&InOut::Input).name = None;
            io.get_mut(&InOut::Output).name = None;
        }
        for ((fam, kind), name) in policy_refs {
            match kind {
                VrfPolicyRef::PolicyIn => {
                    peer.policy_list_slot(*fam, InOut::Input).name = Some(name.clone())
                }
                VrfPolicyRef::PolicyOut => {
                    peer.policy_list_slot(*fam, InOut::Output).name = Some(name.clone())
                }
                VrfPolicyRef::PrefixSetIn => {
                    peer.prefix_set_slot(*fam, InOut::Input).name = Some(name.clone())
                }
                VrfPolicyRef::PrefixSetOut => {
                    peer.prefix_set_slot(*fam, InOut::Output).name = Some(name.clone())
                }
            }
        }
        // The outbound names are update-group signature fields: re-form
        // the peer's groups now, before the policy actor's reply runs the
        // soft-out on the peer's new group (review finding #4). The VRF
        // instance always advertises with `as_sets_withdraw: true`.
        super::super::update_group::regroup_if_stale(
            &mut self.update_groups,
            &mut self.peers,
            ident,
            self.router_id,
            true,
        );

        // The wanted watch set, computed from the resolved refs.
        let wanted: Vec<(String, usize, crate::policy::PolicyType)> = policy_refs
            .iter()
            .map(|((fam, kind), name)| {
                (
                    name.clone(),
                    super::super::config::peer_policy_ident(ident, Some(*fam)),
                    kind.policy_type(),
                )
            })
            .collect();

        // Unregister the old watches that are no longer wanted.
        let dropped: Vec<(String, usize, crate::policy::PolicyType)> = old_watches
            .iter()
            .filter(|w| !wanted.contains(w))
            .cloned()
            .collect();
        self.unregister_policy_watches(&dropped);

        // Register the wanted set (idempotent refresh for unchanged ones).
        if !wanted.is_empty()
            && let Some(policy_tx) = self.policy_tx.clone()
        {
            let proto = self.policy_proto();
            for ((fam, kind), name) in policy_refs {
                let _ = policy_tx.send(crate::policy::Message::Register {
                    proto: proto.clone(),
                    name: name.clone(),
                    ident: super::super::config::peer_policy_ident(ident, Some(*fam)),
                    policy_type: kind.policy_type(),
                });
            }
        }
    }

    /// Per-task handling of cross-task messages that aren't
    /// `Shutdown`.
    pub(in crate::bgp) fn process_global_msg(&mut self, msg: BgpVrfMsg) {
        match msg {
            BgpVrfMsg::ReselectMed(med) => self.reselect_med(med),
            BgpVrfMsg::PublicationOnly {
                rd,
                prefix,
                received,
            } => {
                match prefix {
                    ipnet::IpNet::V4(p) => self.handle_withdraw_import(rd, ImportSource::Vpn, p),
                    ipnet::IpNet::V6(p) => self.handle_withdraw_import_v6(rd, ImportSource::Vpn, p),
                }
                self.note_import_origin(
                    rd,
                    ImportSource::Vpn,
                    prefix,
                    super::msg::ImportOrigin::Sibling(Some(received)),
                );
            }
            BgpVrfMsg::LocalWatch { family, generation } => self.local_watch(family, generation),
            BgpVrfMsg::LocalImport {
                source,
                prefix,
                path,
            } => self.local_import(source, prefix, path),
            BgpVrfMsg::ColourSteering {
                color_policy,
                srv6_shadow,
            } => {
                // Mirror the global colour-steering state so this VRF's
                // FIB install can steer imported SRv6 L3VPN routes. No
                // re-install of existing routes here — the next best-path
                // / NHT churn re-runs `fib_install`; steady-state VPN
                // routes refresh on the SPF that changed the shadow.
                self.color_policy = color_policy;
                self.flex_algo_srv6_routes = srv6_shadow;
            }
            BgpVrfMsg::Snmp(path) => self.set_snmp_context(path),
            BgpVrfMsg::Policies(names) => self.set_policies(&names),
            BgpVrfMsg::Domains(domains) => self.set_domains(domains),
            BgpVrfMsg::Reexport(table) => self.reexport_table(table, |_| true),
            BgpVrfMsg::Tracing(tracing) => {
                // Instance-wide tracing config changed. Purely a
                // logging switch — nothing to re-run.
                self.tracing = tracing;
            }
            BgpVrfMsg::Bmp(crate::bgp::bmp::BmpVrfMsg::Targets(seeds)) => {
                // The targets this VRF reports to, as they are now, and
                // with them what the tables are to note of the RIBs
                // they are shown: a session joined here starts its
                // dumps from the tables as they are, and what changes
                // after is noted.
                let identity = self.bmp_identity();
                self.bmp.follow(seeds, &self.peers, identity);
                self.bmp.watch_ribs(&mut self.shard, &mut self.local_rib);
                self.bmp.watch_sent(&mut self.peers, &self.update_groups);
            }
            BgpVrfMsg::Bmp(crate::bgp::bmp::BmpVrfMsg::Notice(notice)) => {
                // A session opened or closed, or a round of Statistics
                // Reports is due on it.
                let identity = self.bmp_identity();
                if let Some(due) = self.bmp.notice(notice, &self.tracing, identity) {
                    self.bmp_stats_report(due);
                }
            }
            BgpVrfMsg::MupSegmentCatalog(catalog) => {
                // The interwork/direct segment associations moved (or this
                // is the post-spawn seed). Re-derive the GTP datapath —
                // match contexts and decap targets both come from the
                // catalog. Diff-gated locally: the seed is unconditional.
                if self.mup_segment_catalog != catalog {
                    self.mup_segment_catalog = catalog;
                    if matches!(self.dataplane, super::super::vrf_config::MupDataplane::Gtp) {
                        self.reconcile_mup_gtp();
                    }
                }
            }
            BgpVrfMsg::Accept(stream, sockaddr) => {
                // Passive accept forwarded by the global dispatcher (the
                // pre-respawn fallback, before this task's own listener
                // opens). Same handling as a connection our own listener
                // accepts.
                self.handle_accept(stream, sockaddr);
            }
            BgpVrfMsg::AddPeer {
                addr,
                remote_as,
                config,
                knobs,
                policy_refs,
            } => {
                self.add_peer(addr, remote_as, *config, &knobs, &policy_refs);
            }
            BgpVrfMsg::RemovePeer { addr } => {
                self.remove_peer(addr);
            }
            BgpVrfMsg::ReconfigurePeer {
                addr,
                remote_as,
                config,
                knobs,
                policy_refs,
            } => {
                self.reconfigure_peer(addr, remote_as, *config, &knobs, &policy_refs);
            }
            BgpVrfMsg::ImportV4 {
                origin,
                rd,
                source,
                prefix,
                attr,
                label,
                transport,
                via_ibgp,
            } => {
                self.handle_import_v4(rd, source, prefix, attr, label, &transport, via_ibgp);
                self.note_import_origin(rd, source, prefix.into(), origin);
            }
            BgpVrfMsg::WithdrawImport { rd, source, prefix } => {
                self.handle_withdraw_import(rd, source, prefix);
            }
            BgpVrfMsg::ImportV6 {
                origin,
                rd,
                source,
                prefix,
                attr,
                label,
                transport,
                via_ibgp,
            } => {
                self.handle_import_v6(rd, source, prefix, attr, label, &transport, via_ibgp);
                self.note_import_origin(rd, source, prefix.into(), origin);
            }
            BgpVrfMsg::WithdrawImportV6 { rd, source, prefix } => {
                self.handle_withdraw_import_v6(rd, source, prefix);
            }
            BgpVrfMsg::OriginateNetwork { prefix } => {
                self.originate_self_network_v4(prefix);
            }
            BgpVrfMsg::WithdrawNetwork { prefix } => {
                self.withdraw_self_network_v4(prefix);
            }
            BgpVrfMsg::OriginateNetworkV6 { prefix } => {
                self.originate_self_network_v6(prefix);
            }
            BgpVrfMsg::WithdrawNetworkV6 { prefix } => {
                self.withdraw_self_network_v6(prefix);
            }
            BgpVrfMsg::RedistEnable { afi, source } => {
                self.redist_subscribe(afi, source);
            }
            BgpVrfMsg::RedistDisable { afi, source } => {
                self.redist_unsubscribe(afi, source);
            }
            // Authoritative per-VRF MUP import (RT-matched at the global
            // dispatch): insert the route as a candidate in this VRF's own
            // MUP RIB and best-path it. The VRF receives the global winner
            // per prefix, so best-path is single-candidate here, but the
            // table is authoritative — `show bgp vrf <name> mup` (redirected
            // here) reads the resulting `selected`. MUP has no CE peers and
            // no kernel FIB yet, so this neither re-advertises nor installs;
            // it owns the control-plane RIB only.
            //
            // The route is keyed under the VRF's *own* RD, not the message's
            // origin RD: a VRF holds its MUP routes under its own RD (the one
            // it would re-originate them with), exactly as an L3VPN VRF drops
            // the VPNv4 RD on import. So a cross-RD import (e.g. an ISD
            // originated under RD 65501:20, imported by a VRF whose rd is
            // 65501:10) lands under 65501:10 here. A VRF with no `rd` falls
            // back to the message RD.
            BgpVrfMsg::MupUpdate {
                rd,
                prefix,
                rib,
                transport,
                endpoint_transport,
            } => {
                let rd = self.rd.unwrap_or(rd);
                // A received segment route (DSD/ISD) carries the
                // global-resolved underlay transport for its next-hop; stash
                // it (keyed by the re-keyed rd + prefix) so the ST2→DSD /
                // ST1→ISD reconcile can build the endpoint / UE encap. Empty
                // transport ⇒ unresolved.
                if matches!(
                    prefix,
                    bgp_packet::MupPrefix::Dsd { .. } | bgp_packet::MupPrefix::Isd { .. }
                ) {
                    if transport.is_empty() {
                        self.mup_segment_transport.remove(&(rd, prefix.clone()));
                    } else {
                        self.mup_segment_transport
                            .insert((rd, prefix.clone()), transport);
                    }
                }
                // A Type-1 ST carries the global-resolved v4 underlay transport
                // for its GTP endpoint (gNB); stash it for the `dataplane gtp`
                // downlink `GTP4.E` encap. Empty ⇒ the endpoint is unresolved.
                if matches!(prefix, bgp_packet::MupPrefix::T1st { .. }) {
                    if endpoint_transport.is_empty() {
                        self.mup_endpoint_transport.remove(&(rd, prefix.clone()));
                    } else {
                        self.mup_endpoint_transport
                            .insert((rd, prefix.clone()), endpoint_transport);
                    }
                }
                let _ = self
                    .local_rib
                    .mup
                    .entry(rd)
                    .or_default()
                    .update(prefix, rib);
                match self.dataplane {
                    super::super::vrf_config::MupDataplane::Gtp => self.reconcile_mup_gtp(),
                    super::super::vrf_config::MupDataplane::EndDt46 => {
                        self.reconcile_mup_st1_isd();
                        self.reconcile_mup_st2_dsd();
                    }
                }
            }
            BgpVrfMsg::MupWithdraw { rd, prefix } => {
                // Same own-RD scoping as MupUpdate. The VRF holds the single
                // dispatched winner per prefix, so a prefix-keyed removal
                // clears it; prune the per-RD table when it empties so an
                // empty RD never renders.
                let rd = self.rd.unwrap_or(rd);
                self.mup_segment_transport.remove(&(rd, prefix.clone()));
                self.mup_endpoint_transport.remove(&(rd, prefix.clone()));
                let empty = if let Some(table) = self.local_rib.mup.get_mut(&rd) {
                    table.cands.remove(&prefix);
                    table.selected.remove(&prefix);
                    table.is_empty()
                } else {
                    false
                };
                if empty {
                    self.local_rib.mup.remove(&rd);
                }
                match self.dataplane {
                    super::super::vrf_config::MupDataplane::Gtp => self.reconcile_mup_gtp(),
                    super::super::vrf_config::MupDataplane::EndDt46 => {
                        self.reconcile_mup_st1_isd();
                        self.reconcile_mup_st2_dsd();
                    }
                }
            }
            // VRF-first MUP origination: build the RD-free ST NLRI for every
            // dispatched direction binding — a dual-direction VRF (single-N6
            // UPF, issue #1947) builds the session's T1ST AND T2ST here — and
            // export each to the global SAFI-85 RIB. The global export
            // handler applies the RD, export route-targets and controller
            // next-hop; the resulting routes are mirrored back here
            // (RT/RD-origin) so this VRF's own `show bgp vrf <name> mup`
            // reflects them. A Modification reconciles against the prior
            // exports as a set — the ST keys exclude the session-transform
            // fields (an ST1 keys on RD+Prefix alone, §3.2.1), so a handover
            // that only moves the tunnel (new TEID/QFI/endpoint) rebuilds the
            // *same* NLRI key: re-export it and let the Loc-RIB replace in
            // place (an implicit withdraw on the wire). Only a prior export
            // no longer among the built keys — a changed UE prefix / ST2 core
            // tunnel, an ST the modified session no longer builds, or a
            // direction unbound since — gets an explicit withdraw, so peers
            // and the dataplane never see the surviving routes flap
            // mid-handover.
            BgpVrfMsg::MupOriginate { session, bindings } => {
                let built: Vec<_> = bindings
                    .into_iter()
                    .filter_map(|(direction, ext_comm)| {
                        super::super::route::build_mup_st_route(&session, direction, ext_comm)
                    })
                    .collect();
                let prior = self
                    .mup_originated
                    .remove(&session.seid)
                    .unwrap_or_default();
                for old in prior {
                    if !built.iter().any(|(p, _, _)| p == &old) {
                        let _ = self.global_tx.send(BgpGlobalMsg::WithdrawMupExport {
                            vrf: self.name.clone(),
                            prefix: old,
                        });
                    }
                }
                for (prefix, st1, attr) in built {
                    self.mup_originated
                        .entry(session.seid)
                        .or_default()
                        .push(prefix.clone());
                    let _ = self.global_tx.send(BgpGlobalMsg::MupExport {
                        vrf: self.name.clone(),
                        prefix,
                        st1,
                        attr,
                    });
                }
            }
            BgpVrfMsg::MupWithdrawOriginate { seid } => {
                self.withdraw_mup_originate(seid);
            }
            // VRF-first MUP segment origination: build the RD-free DSD/ISD NLRI
            // (DSD = this VRF's router-id, ISD = the interwork prefix) and
            // export it. The global gated on SID/locator/kernel-VRF/RD before
            // sending this; the global export handler stamps the RD,
            // export-RTs, locator next-hop and End.DT46 Prefix-SID. If the NLRI
            // key changed from a prior segment (direct↔interwork / router-id),
            // withdraw the old one first.
            BgpVrfMsg::MupSegmentOriginate {
                mode,
                ext_comm,
                interwork_prefix,
            } => {
                let prefix =
                    super::super::route::mup_segment_nlri(mode, self.router_id, interwork_prefix);
                if let Some(old) = self.mup_segment_prefix.take()
                    && Some(&old) != prefix.as_ref()
                {
                    let _ = self.global_tx.send(BgpGlobalMsg::WithdrawMupExport {
                        vrf: self.name.clone(),
                        prefix: old,
                    });
                }
                if let Some(prefix) = prefix {
                    let attr = super::super::route::build_mup_segment_attr(mode, ext_comm);
                    self.mup_segment_prefix = Some(prefix.clone());
                    let _ = self.global_tx.send(BgpGlobalMsg::MupExport {
                        vrf: self.name.clone(),
                        prefix,
                        // A DSD/ISD segment carries no off-key ST1 fields.
                        st1: None,
                        attr,
                    });
                }
            }
            BgpVrfMsg::MupSegmentWithdraw => {
                if let Some(prefix) = self.mup_segment_prefix.take() {
                    let _ = self.global_tx.send(BgpGlobalMsg::WithdrawMupExport {
                        vrf: self.name.clone(),
                        prefix,
                    });
                }
            }
            BgpVrfMsg::VrfGoing { .. } | BgpVrfMsg::Shutdown => {
                unreachable!("handled in event_loop")
            }
        }
    }
}

/// Spawn the per-VRF event loop on its own tokio task. Mirrors
/// [`crate::bgp::inst::serve`] / [`crate::nd::inst::serve`].
/// Accept loop for one per-VRF listener socket: hand each accepted
/// stream to the VRF task via `BgpVrfMsg::Accept` (the same message the
/// global dispatcher forwards). Exits when the inbox is gone (task ended)
/// or on a persistent accept error.
fn spawn_accept_loop(
    listener: tokio::net::TcpListener,
    accept_tx: tokio::sync::mpsc::UnboundedSender<(tokio::net::TcpStream, std::net::SocketAddr)>,
    name: String,
) -> Task<()> {
    Task::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, sockaddr)) => {
                    if accept_tx.send((stream, sockaddr)).is_err() {
                        return;
                    }
                }
                Err(e) => {
                    tracing::warn!(vrf = %name, error = %e, "bgp vrf: accept error");
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                }
            }
        }
    })
}

pub fn serve_vrf(mut vrf: BgpVrf) -> Task<()> {
    Task::spawn(async move {
        vrf.event_loop().await;
    })
}

#[cfg(test)]
#[path = "tests/addpath_local_routes.rs"]
mod addpath_local_routes_tests;

#[cfg(test)]
#[path = "tests/redistribute_to_ce.rs"]
mod redistribute_to_ce_tests;

#[cfg(test)]
#[path = "tests/rpki.rs"]
mod rpki_tests;

#[cfg(test)]
#[path = "tests/ce_import_fallback.rs"]
mod ce_import_fallback_tests;

#[cfg(test)]
#[path = "tests/ce_srv6_sid.rs"]
mod ce_srv6_sid_tests;

#[cfg(test)]
#[path = "tests/gateway_pe.rs"]
mod gateway_pe_tests;

#[cfg(test)]
#[path = "tests/local_type5.rs"]
pub(in crate::bgp) mod local_type5_tests;

#[cfg(test)]
#[path = "tests/hybrid_ibgp.rs"]
mod hybrid_ibgp_tests;

#[cfg(test)]
#[path = "tests/domains.rs"]
mod domains_tests;

#[cfg(test)]
#[path = "tests/policy.rs"]
mod policy_tests;

#[cfg(test)]
pub(in crate::bgp) mod tests {
    use std::time::Duration;

    use tokio::sync::mpsc::unbounded_channel;

    use crate::rib::client::{ProtoId, RibClient, RibInbound};

    use super::*;

    fn test_ctx_for_vrf(table_id: u32, ifname: &str) -> ProtoContext {
        // Parked RibClient — the test doesn't exercise rib.send().
        let (inbound_tx, inbound_rx) = unbounded_channel::<RibInbound>();
        Box::leak(Box::new(inbound_rx));
        let rib = RibClient::new(inbound_tx, ProtoId::from_raw(0));
        ProtoContext::for_vrf(rib, table_id, ifname.to_string())
    }

    /// Regression guard: a self-originated `network` row must carry
    /// `ORIGINATED_PEER`, not ident 0. Ident 0 aliases the first CE
    /// enrolled in the VRF PeerMap (also ident 0), so the egress
    /// split-horizon (`route_update_ipv4`: `rib.ident == ctx.ident`)
    /// dropped the route to that peer — a bare `network` never reached
    /// the CE. `redist_inject_v4` already used `ORIGINATED_PEER`.
    #[tokio::test]
    async fn self_originated_network_uses_originated_peer_ident() {
        let (global_tx, _global_rx) = unbounded_channel::<BgpGlobalMsg>();
        let ctx = test_ctx_for_vrf(51, "vrf-selforig");
        let (_rib_tx, rib_rx) = mpsc::unbounded_channel();
        let (mut vrf, _inbox) = BgpVrf::new(
            "vrf-selforig".to_string(),
            ctx,
            Ipv4Addr::UNSPECIFIED,
            65000,
            /* label */ 16,
            global_tx,
            rib_rx,
        );

        let prefix: ipnet::Ipv4Net = "10.9.0.0/24".parse().unwrap();
        vrf.originate_self_network_v4(prefix);
        let row = vrf.shard.select_best_path(prefix);
        let rib = row.first().expect("self-originated v4 row present");
        assert_eq!(
            rib.ident,
            crate::bgp::route::ORIGINATED_PEER,
            "self-originated v4 ident must be ORIGINATED_PEER, not 0 (split-horizon)"
        );

        let prefix6: ipnet::Ipv6Net = "2001:db8:9::/64".parse().unwrap();
        vrf.originate_self_network_v6(prefix6);
        let row6 = vrf.shard.select_best_path_v6(prefix6);
        assert_eq!(
            row6.first().expect("self-originated v6 row present").ident,
            crate::bgp::route::ORIGINATED_PEER,
            "self-originated v6 ident must be ORIGINATED_PEER, not 0"
        );

        // And the withdraw must find and remove the row by that ident.
        vrf.withdraw_self_network_v4(prefix);
        assert!(
            vrf.shard.select_best_path(prefix).is_empty(),
            "withdraw must remove the self-originated row (matching ident)"
        );
    }

    /// Regression guard: a `network` added to (or removed from) a VRF
    /// whose CE session is ALREADY Established must be advertised /
    /// withdrawn right then. The spawn path gets this for free from the
    /// session-up sync, so before the fix `originate_self_network_v4`
    /// wrote the Loc-RIB and emitted the VPNv4 export but the CE never
    /// saw the prefix. `adj_out` is the per-peer record of what was
    /// advertised.
    #[tokio::test]
    async fn runtime_network_edit_reaches_an_established_ce() {
        use crate::bgp::peer::{Peer, State};
        use bgp_packet::{Afi, CapMultiProtocol, Safi};
        use std::net::IpAddr;

        let (global_tx, _global_rx) = unbounded_channel::<BgpGlobalMsg>();
        let ctx = test_ctx_for_vrf(52, "vrf-runtime-net");
        let (_rib_tx, rib_rx) = mpsc::unbounded_channel();
        let (mut vrf, _inbox) = BgpVrf::new(
            "vrf-runtime-net".to_string(),
            ctx,
            Ipv4Addr::new(1, 1, 1, 1),
            65000,
            /* label */ 16,
            global_tx,
            rib_rx,
        );

        // An Established CE peer with IPv4 unicast negotiated. It lands
        // at ident 0 — the split-horizon collision case.
        let addr: IpAddr = Ipv4Addr::new(10, 1, 0, 2).into();
        let (peer_tx, _peer_rx) = mpsc::channel::<Message>(4);
        let peer_ctx = test_ctx_for_vrf(52, "vrf-runtime-net");
        let mut peer = Peer::new(
            0,
            65000,
            Ipv4Addr::new(1, 1, 1, 1),
            65001,
            addr,
            None,
            peer_tx,
            peer_ctx,
        );
        peer.state = State::Established;
        {
            let key = CapMultiProtocol::new(&Afi::Ip, &Safi::Unicast);
            let entry = peer
                .cap_map
                .entries
                .get_mut(&key)
                .expect("v4 unicast family pre-seeded in CapAfiMap");
            entry.send = true;
            entry.recv = true;
        }
        vrf.peers.insert(addr, peer);
        let peer_idx = vrf.peers.get(&addr).expect("peer inserted").ident;
        assert_eq!(peer_idx, 0, "first CE takes ident 0 (the collision case)");
        // The advertise audience is the family-membership index, which
        // the FSM populates on entering Established; this test sets the
        // state directly, so enroll explicitly.
        vrf.peers.membership_enroll(peer_idx);

        // Runtime `network` add → must reach the established CE.
        let prefix: ipnet::Ipv4Net = "10.9.0.0/24".parse().unwrap();
        vrf.originate_self_network_v4(prefix);
        assert!(
            vrf.peers
                .get_mut_by_idx(peer_idx)
                .expect("peer")
                .adj_out
                .contains_key(None, &prefix),
            "a runtime `network` add must be advertised to an established CE"
        );

        // Runtime `network` delete → must be withdrawn from it.
        vrf.withdraw_self_network_v4(prefix);
        assert!(
            !vrf.peers
                .get_mut_by_idx(peer_idx)
                .expect("peer")
                .adj_out
                .contains_key(None, &prefix),
            "removing the `network` must withdraw it from the established CE"
        );
    }

    #[tokio::test]
    async fn shutdown_message_exits_event_loop_within_timeout() {
        // Lifecycle invariant: `Shutdown` on the inbound channel
        // makes `event_loop` return — without that contract,
        // `despawn_bgp_vrf` wouldn't be able to tear a VRF task
        // down cleanly.
        let (global_tx, _global_rx) = unbounded_channel::<BgpGlobalMsg>();
        let ctx = test_ctx_for_vrf(10, "vrf-test");
        let (_rib_tx, rib_rx) = mpsc::unbounded_channel();
        let (mut vrf, inbox) = BgpVrf::new(
            "vrf-test".to_string(),
            ctx,
            Ipv4Addr::UNSPECIFIED,
            65000,
            /* label */ 16,
            global_tx,
            rib_rx,
        );

        inbox.send(BgpVrfMsg::Shutdown).expect("inbound rx alive");

        // Two-second timeout: the loop should exit on the very
        // next `recv` call; a slow exit would indicate a deadlock
        // on the inbound channel.
        tokio::time::timeout(Duration::from_secs(2), vrf.event_loop())
            .await
            .expect("event_loop returns after Shutdown");
    }

    /// The runtime `AddPeer` / `RemovePeer` handlers insert and remove a CE
    /// peer on a live task without touching any other session — the core of
    /// the incremental-neighbor path. `AddPeer` builds the peer via the same
    /// `insert_started_peer` the spawn-time materialize uses, so its
    /// peer-type derives from the AS comparison; `RemovePeer` mirrors the
    /// global `remove_peer_full` (route_clean + detach + remove).
    #[tokio::test]
    async fn add_and_remove_peer_at_runtime() {
        use crate::bgp::peer::PeerType;

        let (global_tx, _global_rx) = unbounded_channel::<BgpGlobalMsg>();
        let ctx = test_ctx_for_vrf(7, "vrf-nbr");
        let (_rib_tx, rib_rx) = mpsc::unbounded_channel();
        let (mut vrf, _inbox) = BgpVrf::new(
            "vrf-nbr".to_string(),
            ctx,
            Ipv4Addr::UNSPECIFIED,
            65000,
            /* label */ 16,
            global_tx,
            rib_rx,
        );

        let a: std::net::IpAddr = "192.0.2.1".parse().unwrap();
        // Resolve exactly as the global side would, so the test drives the
        // real message payload.
        let (remote_as, config, knobs) = super::super::spawn::resolve_vrf_peer_config(
            &a,
            &crate::bgp::vrf_config::BgpVrfNeighborConfig {
                remote_as: Some(65001),
                ..Default::default()
            },
            &std::collections::BTreeMap::new(),
        )
        .expect("neighbor with remote-as resolves");

        vrf.process_global_msg(BgpVrfMsg::AddPeer {
            addr: a,
            remote_as,
            config: Box::new(config),
            knobs: Box::new(knobs),
            policy_refs: std::collections::BTreeMap::new(),
        });

        let peer = vrf.peers.get(&a).expect("peer added at runtime");
        assert_eq!(peer.remote_as, 65001);
        // remote-as 65001 != VRF AS 65000 → eBGP, derived from the AS
        // comparison in `insert_started_peer`.
        assert_eq!(peer.peer_type, PeerType::EBGP);

        vrf.process_global_msg(BgpVrfMsg::RemovePeer { addr: a });
        assert!(
            vrf.peers.get(&a).is_none(),
            "peer removed from the map at runtime"
        );
    }

    /// A VRF neighbor's `rpki accept-state-community` and
    /// `send-state-community`, and its group's, reach the peer the task
    /// makes.
    #[tokio::test]
    async fn a_vrf_neighbor_gets_rpki_accept_state_community() {
        let (mut vrf, _inbox) = vrf_for_going("vrf-rsc");
        let groups = {
            let mut groups = std::collections::BTreeMap::new();
            let mut group = crate::bgp::neighbor_group::NeighborGroup::default();
            group.knobs.rpki_accept_state_community = Some(true);
            group.knobs.rpki_send_state_community = Some(true);
            groups.insert("G".to_string(), group);
            groups
        };
        let cases = [
            ("192.0.2.1", Some(true), None, true),
            ("192.0.2.2", None, None, false),
            ("192.0.2.3", None, Some("G"), true),
        ];
        for (addr, own, group, want) in cases {
            let addr: std::net::IpAddr = addr.parse().unwrap();
            let mut neighbor = crate::bgp::vrf_config::BgpVrfNeighborConfig {
                remote_as: Some(65001),
                ..Default::default()
            };
            neighbor.config.knobs_explicit.rpki_accept_state_community = own;
            neighbor.config.knobs_explicit.rpki_send_state_community = own;
            neighbor.config.neighbor_group = group.map(str::to_string);
            let (remote_as, config, knobs) =
                super::super::spawn::resolve_vrf_peer_config(&addr, &neighbor, &groups)
                    .expect("neighbor with remote-as resolves");
            vrf.process_global_msg(BgpVrfMsg::AddPeer {
                addr,
                remote_as,
                config: Box::new(config),
                knobs: Box::new(knobs),
                policy_refs: std::collections::BTreeMap::new(),
            });
            let peer = vrf.peers.get(&addr).expect("peer added");
            assert_eq!(peer.config.rpki_accept_state_community, want, "{addr}");
            assert_eq!(peer.config.rpki_send_state_community, want, "{addr}");
        }
    }

    /// A task for the tests of a VRF about to be deleted.
    fn vrf_for_going(name: &str) -> (BgpVrf, BgpVrfInbox) {
        let (global_tx, global_rx) = unbounded_channel::<BgpGlobalMsg>();
        Box::leak(Box::new(global_rx));
        let ctx = test_ctx_for_vrf(9, name);
        let (_rib_tx, rib_rx) = mpsc::unbounded_channel();
        BgpVrf::new(
            name.to_string(),
            ctx,
            Ipv4Addr::UNSPECIFIED,
            65000,
            /* label */ 16,
            global_tx,
            rib_rx,
        )
    }

    /// Configure neighbor `addr` on the task, as the global side does.
    fn add_neighbor(vrf: &mut BgpVrf, addr: std::net::IpAddr) {
        let (remote_as, config, knobs) = super::super::spawn::resolve_vrf_peer_config(
            &addr,
            &crate::bgp::vrf_config::BgpVrfNeighborConfig {
                remote_as: Some(65001),
                ..Default::default()
            },
            &std::collections::BTreeMap::new(),
        )
        .expect("neighbor with remote-as resolves");
        vrf.process_global_msg(BgpVrfMsg::AddPeer {
            addr,
            remote_as,
            config: Box::new(config),
            knobs: Box::new(knobs),
            policy_refs: std::collections::BTreeMap::new(),
        });
    }

    /// Configure neighbor `addr` with `bfd enabled true` on the task,
    /// and return what the task asks of BFD from then on.
    fn add_bfd_neighbor(
        vrf: &mut BgpVrf,
        addr: std::net::IpAddr,
    ) -> mpsc::UnboundedReceiver<crate::bfd::inst::ClientReq> {
        let (bfd_tx, bfd_rx) = mpsc::unbounded_channel();
        vrf.set_bfd_client(Some(bfd_tx));
        let mut neighbor = crate::bgp::vrf_config::BgpVrfNeighborConfig {
            remote_as: Some(65001),
            ..Default::default()
        };
        neighbor.config.bfd.enable = Some(true);
        let (remote_as, config, knobs) = super::super::spawn::resolve_vrf_peer_config(
            &addr,
            &neighbor,
            &std::collections::BTreeMap::new(),
        )
        .expect("neighbor with remote-as resolves");
        vrf.process_global_msg(BgpVrfMsg::AddPeer {
            addr,
            remote_as,
            config: Box::new(config),
            knobs: Box::new(knobs),
            policy_refs: std::collections::BTreeMap::new(),
        });
        bfd_rx
    }

    /// A connection from neighbor `addr`, handed to the task as its
    /// listener hands one over. Returns the neighbor's end as a plain
    /// socket: what it reads is what the kernel has for it, whatever the
    /// runtime has come to.
    async fn connection_from(vrf: &mut BgpVrf, addr: std::net::IpAddr) -> std::net::TcpStream {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let theirs = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (ours, _) = listener.accept().await.unwrap();
        vrf.handle_accept(ours, std::net::SocketAddr::new(addr, 179));
        theirs.into_std().unwrap()
    }

    /// Whether the neighbor's end of a connection has been closed on it.
    ///
    /// It waits on the thread, not on the runtime, for up to 200 ms: on a
    /// test's single-threaded runtime nothing else runs meanwhile. So a
    /// connection whose tasks were told to stop and have not stopped yet
    /// reads as open, however long this waits, and one that is closed is
    /// given the time the kernel may take to say so.
    fn closed(theirs: &mut std::net::TcpStream) -> bool {
        use std::io::Read;
        let mut buf = [0u8; 4096];
        for _ in 0..200 {
            match theirs.read(&mut buf) {
                Ok(0) => return true,
                // The OPEN.
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(1));
                }
                // Reset.
                Err(_) => return true,
            }
        }
        false
    }

    /// Something a task owns, to tell when the task is gone.
    struct Owned(std::sync::Arc<std::sync::atomic::AtomicBool>);

    impl Drop for Owned {
        fn drop(&mut self) {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// The VRF is about to be deleted. The task closes the session it
    /// has and its listener, and the hold is let go only when both are
    /// closed: at that moment the neighbor has the end of the connection
    /// and the listener's task is gone. The peer is left in Idle with
    /// nothing that would dial it again, and the reason is recorded.
    #[tokio::test]
    async fn a_vrf_about_to_go_has_its_sessions_closed_under_the_hold() {
        use crate::bgp::peer::{PeerDownReason, State};
        use std::sync::atomic::Ordering;

        let (mut vrf, _inbox) = vrf_for_going("vrf-going");
        let a: std::net::IpAddr = "192.0.2.1".parse().unwrap();
        add_neighbor(&mut vrf, a);
        vrf.peers.get_mut(&a).unwrap().state = State::Active;
        let mut theirs = connection_from(&mut vrf, a).await;
        assert_eq!(vrf.peers.get(&a).unwrap().state, State::OpenSent);
        assert!(!closed(&mut theirs), "the session is open");

        // A listener stands in for the real ones, which need the device.
        let listener_gone = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let owned = Owned(listener_gone.clone());
        vrf.listen_tasks
            .push(crate::context::Task::spawn(async move {
                let _owned = owned;
                std::future::pending::<()>().await
            }));
        vrf.listen_fd_v4 = Some(0);
        vrf.listen_fd_v6 = Some(0);
        tokio::task::yield_now().await;

        let (hold, mut released) = crate::rib::api::vrf_hold();
        let (session_closed, listener_closed) = {
            let going = vrf.vrf_going(hold);
            tokio::pin!(going);
            // One step of it at a time. What counts is what there is
            // when the step that lets the hold go returns, before the
            // runtime has run anything else: a socket that is closed a
            // moment later was not closed under the hold.
            loop {
                let ended = futures::poll!(&mut going).is_ready();
                if released.is_released() {
                    let seen = (closed(&mut theirs), listener_gone.load(Ordering::SeqCst));
                    if !ended {
                        going.await;
                    }
                    break seen;
                }
                assert!(!ended, "it ended and still holds the VRF");
                tokio::task::yield_now().await;
            }
        };
        assert!(
            session_closed,
            "the hold was let go with the connection still open"
        );
        assert!(
            listener_closed,
            "the hold was let go with the listener still open"
        );

        assert!(vrf.no_vrf);
        assert!(vrf.listen_tasks.is_empty());
        assert_eq!((vrf.listen_fd_v4, vrf.listen_fd_v6), (None, None));
        let peer = vrf.peers.get(&a).unwrap();
        assert_eq!(peer.state, State::Idle);
        assert!(peer.no_vrf);
        assert!(!peer.is_dialable());
        assert!(
            peer.timer.idle_hold_timer.is_none(),
            "nothing dials it again"
        );
        assert!(peer.task.reader.is_none() && peer.task.writer.is_none());
        assert!(peer.packet_tx.is_none());
        assert_eq!(peer.down_reason, Some(PeerDownReason::VrfDeleted));
    }

    /// While the VRF is away its neighbors are neither dialed nor taken
    /// back. A start event that was already queued leaves the peer in
    /// Idle with no dial, and a connection the neighbor opens (the
    /// global listener hands it over once the link is in the default
    /// table) is dropped. A neighbor configured meanwhile waits as the
    /// others do.
    #[tokio::test]
    async fn the_neighbors_of_a_vrf_that_is_gone_are_left_alone() {
        use crate::bgp::peer::{Event, State};

        let (mut vrf, _inbox) = vrf_for_going("vrf-gone");
        let a: std::net::IpAddr = "192.0.2.1".parse().unwrap();
        add_neighbor(&mut vrf, a);
        let ident = vrf.peers.get(&a).unwrap().ident;
        assert!(vrf.peers.get(&a).unwrap().is_dialable());

        let (hold, mut released) = crate::rib::api::vrf_hold();
        vrf.vrf_going(hold).await;
        assert!(released.is_released(), "nothing was open: no wait");

        vrf.process_msg(Message::Event(ident, Event::Start));
        let peer = vrf.peers.get(&a).unwrap();
        assert_eq!(peer.state, State::Idle);
        assert!(peer.task.connect.is_none(), "no dial");

        let mut theirs = connection_from(&mut vrf, a).await;
        assert!(closed(&mut theirs), "the neighbor's connection is dropped");
        assert_eq!(vrf.peers.get(&a).unwrap().state, State::Idle);

        let b: std::net::IpAddr = "192.0.2.2".parse().unwrap();
        add_neighbor(&mut vrf, b);
        let peer = vrf.peers.get(&b).expect("peer added while the VRF is away");
        assert!(peer.no_vrf);
        assert!(!peer.active, "not started");
        assert!(peer.timer.idle_hold_timer.is_none());
    }

    /// A task for the tests of an instance whose VRF does not exist: it
    /// is given the context a VRF's task is started with then, which is
    /// bound to no device.
    fn vrf_without_its_vrf(name: &str) -> (BgpVrf, BgpVrfInbox) {
        let (global_tx, global_rx) = unbounded_channel::<BgpGlobalMsg>();
        Box::leak(Box::new(global_rx));
        let (_rib_tx, rib_rx) = mpsc::unbounded_channel();
        BgpVrf::new(
            name.to_string(),
            ProtoContext::default_table_no_rib(),
            Ipv4Addr::UNSPECIFIED,
            65000,
            /* label */ 16,
            global_tx,
            rib_rx,
        )
    }

    /// An instance without its VRF runs no session. A task started
    /// while the VRF does not exist is at rest from the start: its
    /// neighbors are not dialed, and a connection one of them opens
    /// (the link is in the default table, and the global listener hands
    /// it over) is dropped. A task started in the VRF runs its
    /// neighbors.
    #[tokio::test]
    async fn an_instance_without_its_vrf_runs_no_session() {
        use crate::bgp::peer::{Event, State};

        let a: std::net::IpAddr = "192.0.2.1".parse().unwrap();

        let (mut vrf, _inbox) = vrf_without_its_vrf("vrf-absent");
        assert!(vrf.no_vrf);
        add_neighbor(&mut vrf, a);
        let peer = vrf.peers.get(&a).expect("the neighbor is configured");
        let ident = peer.ident;
        assert!(peer.no_vrf);
        assert!(!peer.is_dialable());
        assert!(!peer.active, "not started");
        assert!(peer.timer.idle_hold_timer.is_none());

        vrf.process_msg(Message::Event(ident, Event::Start));
        let peer = vrf.peers.get(&a).unwrap();
        assert_eq!(peer.state, State::Idle);
        assert!(peer.task.connect.is_none(), "no dial");

        let mut theirs = connection_from(&mut vrf, a).await;
        assert!(closed(&mut theirs), "the neighbor's connection is dropped");
        assert_eq!(vrf.peers.get(&a).unwrap().state, State::Idle);

        let (mut vrf, _inbox) = vrf_for_going("vrf-there");
        assert!(!vrf.no_vrf);
        add_neighbor(&mut vrf, a);
        let peer = vrf.peers.get(&a).unwrap();
        assert!(!peer.no_vrf);
        assert!(peer.is_dialable());
        assert!(peer.active, "started");
    }

    /// An instance without its VRF has no BFD session for a neighbor
    /// either. BFD sends from a socket that is in no VRF: a session a
    /// task without its VRF asked for would run over the default table,
    /// to a neighbor the instance runs no BGP session with. A task
    /// started without the VRF asks for none, at any reconcile, and a
    /// task whose VRF is about to go gives back the one it has.
    #[tokio::test]
    async fn an_instance_without_its_vrf_has_no_bfd_session() {
        use crate::bfd::inst::ClientReq;

        let a: std::net::IpAddr = "192.0.2.1".parse().unwrap();

        let (mut vrf, _inbox) = vrf_without_its_vrf("vrf-absent");
        let mut asked = add_bfd_neighbor(&mut vrf, a);
        let ident = vrf.peers.get(&a).expect("the neighbor is configured").ident;
        vrf.bfd_reconcile(ident);
        assert!(asked.try_recv().is_err(), "no session is asked for");
        assert!(vrf.peers.get(&a).unwrap().bfd_session_key.is_none());

        let (mut vrf, _inbox) = vrf_for_going("vrf-there");
        let mut asked = add_bfd_neighbor(&mut vrf, a);
        let subscribed = std::iter::from_fn(|| asked.try_recv().ok())
            .any(|r| matches!(r, ClientReq::Subscribe { key, .. } if key.remote == a));
        assert!(subscribed, "in the VRF the neighbor has its session");
        assert!(vrf.peers.get(&a).unwrap().bfd_session_key.is_some());

        let (hold, _released) = crate::rib::api::vrf_hold();
        vrf.vrf_going(hold).await;
        let given_back = std::iter::from_fn(|| asked.try_recv().ok())
            .any(|r| matches!(r, ClientReq::Unsubscribe { key, .. } if key.remote == a));
        assert!(given_back, "and gives it back when the VRF is about to go");
        assert!(vrf.peers.get(&a).unwrap().bfd_session_key.is_none());
    }

    /// The event loop takes the message, and goes on to the next.
    #[tokio::test]
    async fn the_event_loop_closes_for_a_vrf_about_to_go() {
        let (mut vrf, inbox) = vrf_for_going("vrf-loop");
        let (hold, mut released) = crate::rib::api::vrf_hold();
        inbox.send(BgpVrfMsg::VrfGoing { hold }).unwrap();
        inbox.send(BgpVrfMsg::Shutdown).unwrap();
        tokio::time::timeout(Duration::from_secs(2), vrf.event_loop())
            .await
            .expect("event_loop returns after Shutdown");
        assert!(vrf.no_vrf);
        assert!(released.is_released());
    }

    /// The VRF's listener is swept for every neighbor each time it is
    /// opened or a neighbor changes. A neighbor without a password has
    /// no key there to remove: nothing is logged about it. A configured
    /// key is installed, a key no longer configured is removed, and a
    /// failure that is one is still reported.
    #[tokio::test]
    async fn the_listener_sweep_says_nothing_of_a_neighbor_without_a_password() {
        use crate::bgp::auth::set_tcp_md5_key;
        use std::os::fd::AsRawFd;

        let (mut vrf, _inbox) = vrf_for_going("vrf-md5");
        let plain: std::net::IpAddr = "192.0.2.1".parse().unwrap();
        let keyed: std::net::IpAddr = "192.0.2.2".parse().unwrap();
        add_neighbor(&mut vrf, plain);
        add_neighbor(&mut vrf, keyed);
        vrf.peers
            .get_mut(&keyed)
            .unwrap()
            .config
            .transport
            .md5_password = Some("s3cret".to_string());

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let fd = listener.as_raw_fd();
        vrf.listen_fd_v4 = Some(fd);

        let logged = crate::test_log::warnings(|| vrf.refresh_listener_md5());
        assert_eq!(logged, "", "nothing to say of either neighbor");
        // The configured key is on the socket: it is there to remove,
        // once. The other neighbor never had one.
        set_tcp_md5_key(fd, keyed, b"").expect("the key was installed");
        let none = set_tcp_md5_key(fd, plain, b"").expect_err("no key was installed");
        assert_eq!(none.kind(), std::io::ErrorKind::NotFound);

        // The same sweep once more puts the key back (the check above
        // took it out). Then the password is taken away: the sweep
        // removes the key, and has nothing to say of that either.
        vrf.refresh_listener_md5();
        vrf.peers
            .get_mut(&keyed)
            .unwrap()
            .config
            .transport
            .md5_password = None;
        let logged = crate::test_log::warnings(|| vrf.refresh_listener_md5());
        assert_eq!(logged, "");
        let none = set_tcp_md5_key(fd, keyed, b"").expect_err("the sweep removed the key");
        assert_eq!(none.kind(), std::io::ErrorKind::NotFound);

        // A descriptor that is no socket: that is a failure, for the
        // neighbor without a password as for any other.
        vrf.listen_fd_v4 = Some(-1);
        let logged = crate::test_log::warnings(|| vrf.refresh_listener_md5());
        assert!(
            logged.contains("listener MD5 set failed") && logged.contains("192.0.2.1"),
            "{logged}"
        );
    }

    /// A runtime `ReconfigurePeer` swaps the resolved config on the running
    /// peer. Not Established here (no session), so no bounce fires; the new
    /// remote-as (and derived peer-type) simply take effect.
    #[tokio::test]
    async fn reconfigure_peer_at_runtime() {
        use crate::bgp::peer::PeerType;

        let (global_tx, _global_rx) = unbounded_channel::<BgpGlobalMsg>();
        let ctx = test_ctx_for_vrf(8, "vrf-recfg");
        let (_rib_tx, rib_rx) = mpsc::unbounded_channel();
        let (mut vrf, _inbox) = BgpVrf::new(
            "vrf-recfg".to_string(),
            ctx,
            Ipv4Addr::UNSPECIFIED,
            65000,
            /* label */ 16,
            global_tx,
            rib_rx,
        );

        let a: std::net::IpAddr = "192.0.2.1".parse().unwrap();
        let resolve = |asn: u32| {
            super::super::spawn::resolve_vrf_peer_config(
                &a,
                &crate::bgp::vrf_config::BgpVrfNeighborConfig {
                    remote_as: Some(asn),
                    ..Default::default()
                },
                &std::collections::BTreeMap::new(),
            )
            .unwrap()
        };

        let (ra, cfg, knobs) = resolve(65001);
        vrf.process_global_msg(BgpVrfMsg::AddPeer {
            addr: a,
            remote_as: ra,
            config: Box::new(cfg),
            knobs: Box::new(knobs),
            policy_refs: std::collections::BTreeMap::new(),
        });
        assert_eq!(vrf.peers.get(&a).unwrap().peer_type, PeerType::EBGP);

        // Reconfigure to the VRF's own AS → now iBGP.
        let (ra, cfg, knobs) = resolve(65000);
        vrf.process_global_msg(BgpVrfMsg::ReconfigurePeer {
            addr: a,
            remote_as: ra,
            config: Box::new(cfg),
            knobs: Box::new(knobs),
            policy_refs: std::collections::BTreeMap::new(),
        });
        let peer = vrf
            .peers
            .get(&a)
            .expect("peer still present after reconfigure");
        assert_eq!(peer.remote_as, 65000);
        assert_eq!(peer.peer_type, PeerType::IBGP);
    }

    /// A `ReconfigurePeer` that changes the family set restarts a peer
    /// whose OPEN is out, OpenSent and OpenConfirm included: it would
    /// otherwise come up on the families already sent. Before the OPEN is
    /// built nothing bounces.
    #[tokio::test]
    async fn reconfigure_family_change_bounces_a_peer_whose_open_is_out() {
        use crate::bgp::peer::{Event, State};
        use bgp_packet::{Afi, AfiSafi, Safi};

        for (state, bounces) in [
            (State::Connect, false),
            (State::Active, false),
            (State::OpenSent, true),
            (State::OpenConfirm, true),
            (State::Established, true),
        ] {
            let (global_tx, _global_rx) = unbounded_channel::<BgpGlobalMsg>();
            let ctx = test_ctx_for_vrf(8, "vrf-recfg-mp");
            let (_rib_tx, rib_rx) = mpsc::unbounded_channel();
            let (mut vrf, _inbox) = BgpVrf::new(
                "vrf-recfg-mp".to_string(),
                ctx,
                Ipv4Addr::UNSPECIFIED,
                65000,
                /* label */ 16,
                global_tx,
                rib_rx,
            );

            let a: std::net::IpAddr = "192.0.2.1".parse().unwrap();
            let resolve = || {
                super::super::spawn::resolve_vrf_peer_config(
                    &a,
                    &crate::bgp::vrf_config::BgpVrfNeighborConfig {
                        remote_as: Some(65001),
                        ..Default::default()
                    },
                    &std::collections::BTreeMap::new(),
                )
                .unwrap()
            };

            let (ra, cfg, knobs) = resolve();
            vrf.process_global_msg(BgpVrfMsg::AddPeer {
                addr: a,
                remote_as: ra,
                config: Box::new(cfg),
                knobs: Box::new(knobs),
                policy_refs: std::collections::BTreeMap::new(),
            });
            let ident = vrf.peers.get(&a).unwrap().ident;
            vrf.peers.get_mut(&a).unwrap().state = state;
            while vrf.rx.try_recv().is_ok() {}

            let (ra, mut cfg, knobs) = resolve();
            cfg.mp.set(AfiSafi::new(Afi::Ip6, Safi::Unicast), true);
            vrf.process_global_msg(BgpVrfMsg::ReconfigurePeer {
                addr: a,
                remote_as: ra,
                config: Box::new(cfg),
                knobs: Box::new(knobs),
                policy_refs: std::collections::BTreeMap::new(),
            });
            let mut stopped = false;
            while let Ok(msg) = vrf.rx.try_recv() {
                stopped |= matches!(msg, Message::Event(i, Event::Stop) if i == ident);
            }
            assert_eq!(stopped, bounces, "{state:?}");
        }
    }

    /// A `ReconfigurePeer` that changes only the neighbor's `add-path`
    /// restarts a peer whose OPEN is out as well: the capability is in the
    /// same OPEN as the family set.
    #[tokio::test]
    async fn reconfigure_add_path_change_bounces_a_peer_whose_open_is_out() {
        use crate::bgp::peer::{Event, State};
        use bgp_packet::{AddPathSendReceive, Afi, AfiSafi, Safi};

        for (state, bounces) in [
            (State::Connect, false),
            (State::OpenSent, true),
            (State::OpenConfirm, true),
            (State::Established, true),
        ] {
            let (global_tx, _global_rx) = unbounded_channel::<BgpGlobalMsg>();
            let ctx = test_ctx_for_vrf(8, "vrf-recfg-ap");
            let (_rib_tx, rib_rx) = mpsc::unbounded_channel();
            let (mut vrf, _inbox) = BgpVrf::new(
                "vrf-recfg-ap".to_string(),
                ctx,
                Ipv4Addr::UNSPECIFIED,
                65000,
                /* label */ 16,
                global_tx,
                rib_rx,
            );

            let a: std::net::IpAddr = "192.0.2.1".parse().unwrap();
            let resolve = || {
                super::super::spawn::resolve_vrf_peer_config(
                    &a,
                    &crate::bgp::vrf_config::BgpVrfNeighborConfig {
                        remote_as: Some(65001),
                        ..Default::default()
                    },
                    &std::collections::BTreeMap::new(),
                )
                .unwrap()
            };

            let (ra, cfg, knobs) = resolve();
            vrf.process_global_msg(BgpVrfMsg::AddPeer {
                addr: a,
                remote_as: ra,
                config: Box::new(cfg),
                knobs: Box::new(knobs),
                policy_refs: std::collections::BTreeMap::new(),
            });
            let ident = vrf.peers.get(&a).unwrap().ident;
            vrf.peers.get_mut(&a).unwrap().state = state;
            while vrf.rx.try_recv().is_ok() {}

            let (ra, mut cfg, knobs) = resolve();
            cfg.stage_add_path(
                AfiSafi::new(Afi::Ip, Safi::Unicast),
                Some(AddPathSendReceive::SendReceive),
            );
            vrf.process_global_msg(BgpVrfMsg::ReconfigurePeer {
                addr: a,
                remote_as: ra,
                config: Box::new(cfg),
                knobs: Box::new(knobs),
                policy_refs: std::collections::BTreeMap::new(),
            });
            let mut stopped = false;
            while let Ok(msg) = vrf.rx.try_recv() {
                stopped |= matches!(msg, Message::Event(i, Event::Stop) if i == ident);
            }
            assert_eq!(stopped, bounces, "{state:?}");
        }
    }

    /// The per-VRF twin of `a_bounce_survives_a_full_event_queue`: with
    /// the VRF's event queue full, a reconfigure's reset waits in
    /// `pending_stops` and the loop runs it.
    #[tokio::test]
    async fn reconfigure_bounce_survives_a_full_event_queue() {
        use crate::bgp::peer::State;
        use bgp_packet::{Afi, AfiSafi, Safi};

        let (global_tx, _global_rx) = unbounded_channel::<BgpGlobalMsg>();
        let ctx = test_ctx_for_vrf(8, "vrf-recfg-full");
        let (_rib_tx, rib_rx) = mpsc::unbounded_channel();
        let (mut vrf, _inbox) = BgpVrf::new(
            "vrf-recfg-full".to_string(),
            ctx,
            Ipv4Addr::UNSPECIFIED,
            65000,
            /* label */ 16,
            global_tx,
            rib_rx,
        );

        let a: std::net::IpAddr = "192.0.2.1".parse().unwrap();
        let resolve = || {
            super::super::spawn::resolve_vrf_peer_config(
                &a,
                &crate::bgp::vrf_config::BgpVrfNeighborConfig {
                    remote_as: Some(65001),
                    ..Default::default()
                },
                &std::collections::BTreeMap::new(),
            )
            .unwrap()
        };

        let (ra, cfg, knobs) = resolve();
        vrf.process_global_msg(BgpVrfMsg::AddPeer {
            addr: a,
            remote_as: ra,
            config: Box::new(cfg),
            knobs: Box::new(knobs),
            policy_refs: std::collections::BTreeMap::new(),
        });
        let ident = vrf.peers.get(&a).unwrap().ident;
        vrf.peers.get_mut(&a).unwrap().state = State::Established;
        while vrf.rx.try_recv().is_ok() {}

        // The queue takes nothing more.
        while vrf.tx.try_send(Message::Relisten).is_ok() {}
        let (ra, mut cfg, knobs) = resolve();
        cfg.mp.set(AfiSafi::new(Afi::Ip6, Safi::Unicast), true);
        vrf.process_global_msg(BgpVrfMsg::ReconfigurePeer {
            addr: a,
            remote_as: ra,
            config: Box::new(cfg),
            knobs: Box::new(knobs),
            policy_refs: std::collections::BTreeMap::new(),
        });
        assert!(
            vrf.pending_stops.contains(&ident),
            "the reset is kept, not dropped"
        );

        vrf.drain_pending_stops();
        assert!(vrf.pending_stops.is_empty());
        assert_eq!(
            vrf.peers.get(&a).unwrap().state,
            State::Idle,
            "the session is reset"
        );
    }

    /// A `ReconfigurePeer` that changes only the neighbor's per-family
    /// graceful-restart settings restarts a peer whose OPEN is out: the
    /// Graceful Restart and Long-Lived Graceful Restart capabilities are in
    /// the same OPEN as the family set.
    #[tokio::test]
    async fn reconfigure_graceful_restart_change_bounces_a_peer_whose_open_is_out() {
        use crate::bgp::peer::{Event, State};
        use bgp_packet::{Afi, AfiSafi, Safi};

        let v4 = AfiSafi::new(Afi::Ip, Safi::Unicast);
        let changes: [(&str, fn(&mut PeerConfig, AfiSafi)); 2] = [
            ("graceful-restart", |cfg, family| {
                cfg.sub.entry(family).or_default().graceful_restart = Some(120)
            }),
            ("long-lived", |cfg, family| {
                cfg.sub.entry(family).or_default().llgr = Some(300)
            }),
        ];
        for (what, change) in changes {
            for (state, bounces) in [
                (State::Connect, false),
                (State::OpenSent, true),
                (State::OpenConfirm, true),
                (State::Established, true),
            ] {
                let (global_tx, _global_rx) = unbounded_channel::<BgpGlobalMsg>();
                let ctx = test_ctx_for_vrf(8, "vrf-recfg-gr");
                let (_rib_tx, rib_rx) = mpsc::unbounded_channel();
                let (mut vrf, _inbox) = BgpVrf::new(
                    "vrf-recfg-gr".to_string(),
                    ctx,
                    Ipv4Addr::UNSPECIFIED,
                    65000,
                    /* label */ 16,
                    global_tx,
                    rib_rx,
                );

                let a: std::net::IpAddr = "192.0.2.1".parse().unwrap();
                let resolve = || {
                    super::super::spawn::resolve_vrf_peer_config(
                        &a,
                        &crate::bgp::vrf_config::BgpVrfNeighborConfig {
                            remote_as: Some(65001),
                            ..Default::default()
                        },
                        &std::collections::BTreeMap::new(),
                    )
                    .unwrap()
                };

                let (ra, cfg, knobs) = resolve();
                vrf.process_global_msg(BgpVrfMsg::AddPeer {
                    addr: a,
                    remote_as: ra,
                    config: Box::new(cfg),
                    knobs: Box::new(knobs),
                    policy_refs: std::collections::BTreeMap::new(),
                });
                let ident = vrf.peers.get(&a).unwrap().ident;
                vrf.peers.get_mut(&a).unwrap().state = state;
                while vrf.rx.try_recv().is_ok() {}

                let (ra, mut cfg, knobs) = resolve();
                change(&mut cfg, v4);
                vrf.process_global_msg(BgpVrfMsg::ReconfigurePeer {
                    addr: a,
                    remote_as: ra,
                    config: Box::new(cfg),
                    knobs: Box::new(knobs),
                    policy_refs: std::collections::BTreeMap::new(),
                });
                let mut stopped = false;
                while let Ok(msg) = vrf.rx.try_recv() {
                    stopped |= matches!(msg, Message::Event(i, Event::Stop) if i == ident);
                }
                assert_eq!(stopped, bounces, "{what}, {state:?}");
            }
        }
    }

    /// A `ReconfigurePeer` for a peer that is not present is treated as an
    /// add — a neighbor that gains a remote-as via edit still comes up.
    #[tokio::test]
    async fn reconfigure_absent_peer_is_treated_as_add() {
        let (global_tx, _global_rx) = unbounded_channel::<BgpGlobalMsg>();
        let ctx = test_ctx_for_vrf(9, "vrf-recfg-add");
        let (_rib_tx, rib_rx) = mpsc::unbounded_channel();
        let (mut vrf, _inbox) = BgpVrf::new(
            "vrf-recfg-add".to_string(),
            ctx,
            Ipv4Addr::UNSPECIFIED,
            65000,
            /* label */ 16,
            global_tx,
            rib_rx,
        );

        let a: std::net::IpAddr = "192.0.2.1".parse().unwrap();
        let (ra, cfg, knobs) = super::super::spawn::resolve_vrf_peer_config(
            &a,
            &crate::bgp::vrf_config::BgpVrfNeighborConfig {
                remote_as: Some(65001),
                ..Default::default()
            },
            &std::collections::BTreeMap::new(),
        )
        .unwrap();
        vrf.process_global_msg(BgpVrfMsg::ReconfigurePeer {
            addr: a,
            remote_as: ra,
            config: Box::new(cfg),
            knobs: Box::new(knobs),
            policy_refs: std::collections::BTreeMap::new(),
        });
        assert!(
            vrf.peers.get(&a).is_some(),
            "reconfigure of an absent peer adds it"
        );
    }

    /// A `ReconfigurePeer` that changes a peer's TCP-AO key-chain re-resolves
    /// `resolved_ao_key` against the new chain. Previously reconfigure did
    /// not re-subscribe the key-chain watch, so the session stayed pinned to
    /// the old key until an unrelated key-chain edit. The new chain is
    /// already in the key-chain snapshot here (standing in for the Register
    /// reply the re-subscribe triggers), so the re-resolve is immediate.
    #[tokio::test]
    async fn reconfigure_switches_tcp_ao_key_chain() {
        use crate::bgp::auth::AoConfig;
        use crate::policy::{CryptoAlgorithm, Key, KeyChain, KeyChainScope, PolicyRx, PolicyType};

        let (global_tx, _global_rx) = unbounded_channel::<BgpGlobalMsg>();
        let ctx = test_ctx_for_vrf(11, "vrf-ao-recfg");
        let (_rib_tx, rib_rx) = mpsc::unbounded_channel();
        let (mut vrf, _inbox) = BgpVrf::new(
            "vrf-ao-recfg".to_string(),
            ctx,
            Ipv4Addr::UNSPECIFIED,
            65000,
            /* label */ 16,
            global_tx,
            rib_rx,
        );

        let a: std::net::IpAddr = "192.0.2.1".parse().unwrap();
        // Resolve a neighbor config carrying an AO key-chain name.
        let resolve_ao = |chain: &str| {
            let mut n = crate::bgp::vrf_config::BgpVrfNeighborConfig {
                remote_as: Some(65001),
                ..Default::default()
            };
            n.config.knobs_explicit.ao_config = Some(AoConfig {
                key_chain: chain.to_string(),
                include_tcp_options: true,
            });
            super::super::spawn::resolve_vrf_peer_config(&a, &n, &std::collections::BTreeMap::new())
                .unwrap()
        };
        let key_chain = |send: u8, recv: u8, mat: &[u8]| {
            let mut kc = KeyChain::default();
            kc.keys.insert(
                1,
                Key {
                    algo: Some(CryptoAlgorithm::HmacSha256),
                    key_material: mat.to_vec(),
                    send_id: Some(send),
                    recv_id: Some(recv),
                    ..Default::default()
                },
            );
            kc
        };
        let reply = |vrf: &mut BgpVrf, ident: usize, name: &str, kc: KeyChain| {
            vrf.process_policy_msg(PolicyRx::KeyChain {
                name: name.to_string(),
                ident,
                policy_type: PolicyType::KeyChain(KeyChainScope::BgpNeighbor),
                key_chain: Some(kc),
            });
        };

        // Add the peer bound to KC1 and resolve it → keyed to key1.
        let (ra, cfg, knobs) = resolve_ao("KC1");
        vrf.process_global_msg(BgpVrfMsg::AddPeer {
            addr: a,
            remote_as: ra,
            config: Box::new(cfg),
            knobs: Box::new(knobs),
            policy_refs: std::collections::BTreeMap::new(),
        });
        let ident = vrf.peers.get(&a).unwrap().ident;
        reply(&mut vrf, ident, "KC1", key_chain(10, 20, b"one"));
        assert_eq!(
            vrf.peers
                .get(&a)
                .unwrap()
                .config
                .transport
                .resolved_ao_key
                .as_ref()
                .unwrap()
                .send_id,
            10,
        );

        // Make KC2's material known (stands in for the reply the re-subscribe
        // will trigger). The peer is still bound to KC1, so its key is
        // unchanged.
        reply(&mut vrf, ident, "KC2", key_chain(30, 40, b"two"));
        assert_eq!(
            vrf.peers
                .get(&a)
                .unwrap()
                .config
                .transport
                .resolved_ao_key
                .as_ref()
                .unwrap()
                .send_id,
            10,
            "still keyed to KC1 until the reconfigure rebinds",
        );

        // Reconfigure to KC2 → resolved re-resolves to key2 immediately.
        let (ra, cfg, knobs) = resolve_ao("KC2");
        vrf.process_global_msg(BgpVrfMsg::ReconfigurePeer {
            addr: a,
            remote_as: ra,
            config: Box::new(cfg),
            knobs: Box::new(knobs),
            policy_refs: std::collections::BTreeMap::new(),
        });
        let resolved = vrf
            .peers
            .get(&a)
            .unwrap()
            .config
            .transport
            .resolved_ao_key
            .as_ref()
            .expect("still keyed after the reconfigure");
        assert_eq!(
            resolved.send_id, 30,
            "reconfigure switched the AO key to the new chain",
        );
        assert_eq!(resolved.recv_id, 40);
        assert_eq!(resolved.key_material, b"two");
    }

    /// A CE neighbor added at runtime with `bfd enabled` subscribes a BFD
    /// session immediately — BFD is now live on the runtime path, not just at
    /// spawn — and removing it unsubscribes. The client-scoped teardown
    /// (`UnsubscribeClient`) is what makes tracking a runtime-added session
    /// safe without a spawn-time snapshot.
    #[tokio::test]
    async fn runtime_add_and_remove_peer_drives_bfd() {
        use crate::bfd::inst::ClientReq;

        let (global_tx, _global_rx) = unbounded_channel::<BgpGlobalMsg>();
        let ctx = test_ctx_for_vrf(12, "vrf-bfd");
        let (_rib_tx, rib_rx) = mpsc::unbounded_channel();
        let (mut vrf, _inbox) = BgpVrf::new(
            "vrf-bfd".to_string(),
            ctx,
            Ipv4Addr::UNSPECIFIED,
            65000,
            /* label */ 16,
            global_tx,
            rib_rx,
        );

        // Wire a BFD client channel so the Subscribe / Unsubscribe are
        // observable.
        let (bfd_tx, mut bfd_rx) = mpsc::unbounded_channel::<ClientReq>();
        vrf.set_bfd_client(Some(bfd_tx));

        let a: std::net::IpAddr = "192.0.2.1".parse().unwrap();
        let mut n = crate::bgp::vrf_config::BgpVrfNeighborConfig {
            remote_as: Some(65001),
            ..Default::default()
        };
        n.config.bfd.enable = Some(true);
        let (ra, cfg, knobs) = super::super::spawn::resolve_vrf_peer_config(
            &a,
            &n,
            &std::collections::BTreeMap::new(),
        )
        .unwrap();

        vrf.process_global_msg(BgpVrfMsg::AddPeer {
            addr: a,
            remote_as: ra,
            config: Box::new(cfg),
            knobs: Box::new(knobs),
            policy_refs: std::collections::BTreeMap::new(),
        });
        let subscribed = std::iter::from_fn(|| bfd_rx.try_recv().ok())
            .any(|r| matches!(r, ClientReq::Subscribe { key, .. } if key.remote == a));
        assert!(
            subscribed,
            "runtime AddPeer with bfd enabled subscribes a session",
        );

        vrf.process_global_msg(BgpVrfMsg::RemovePeer { addr: a });
        let unsubscribed = std::iter::from_fn(|| bfd_rx.try_recv().ok())
            .any(|r| matches!(r, ClientReq::Unsubscribe { key, .. } if key.remote == a));
        assert!(
            unsubscribed,
            "removing the peer unsubscribes its BFD session",
        );
    }

    /// Regression: a per-VRF neighbor's inbound prefix-set must be pushed to
    /// the shard's `in_policy`. The live IPv4-unicast ingest path
    /// (`route_ipv4_update_batch` with `shards: None`) filters received
    /// routes THROUGH the shard snapshot and consults nothing else, so if the
    /// resolved binding never reaches the shard the inbound filter is
    /// silently ignored on receive (the bug this guards). Seeding at bind
    /// time snapshots deny-all (fail-closed); the resolve reply refreshes it.
    #[tokio::test]
    async fn inbound_policy_populates_shard_in_policy() {
        use crate::bgp::config::peer_policy_ident;
        use crate::bgp::peer::Peer;
        use crate::bgp::policy::InOut;
        use crate::policy::prefix::set::{PrefixSet, PrefixSetEntry};
        use crate::policy::{PolicyRx, PolicyType};
        use bgp_packet::{Afi, AfiSafi, Safi};
        use std::net::IpAddr;

        let (global_tx, _global_rx) = unbounded_channel::<BgpGlobalMsg>();
        let ctx = test_ctx_for_vrf(60, "vrf-inpol");
        let (_rib_tx, rib_rx) = mpsc::unbounded_channel();
        let (mut vrf, _inbox) = BgpVrf::new(
            "vrf-inpol".to_string(),
            ctx,
            Ipv4Addr::UNSPECIFIED,
            65000,
            /* label */ 16,
            global_tx,
            rib_rx,
        );

        let addr: IpAddr = Ipv4Addr::new(10, 0, 0, 2).into();
        let v4u = AfiSafi::new(Afi::Ip, Safi::Unicast);
        let (peer_tx, _peer_rx) = mpsc::channel::<Message>(4);
        let peer_ctx = test_ctx_for_vrf(60, "vrf-inpol");
        // Deliberately NOT Established: the shard snapshot refresh must be
        // unconditional (a route can arrive right after OPEN).
        let mut peer = Peer::new(
            0,
            65000,
            Ipv4Addr::new(1, 1, 1, 1),
            65001,
            addr,
            None,
            peer_tx,
            peer_ctx,
        );
        peer.prefix_set_slot(v4u, InOut::Input).name = Some("ps-in".to_string());
        vrf.peers.insert(addr, peer);
        let ident = vrf.peers.get(&addr).expect("peer inserted").ident;

        // Bind-time seed (what `insert_started_peer` does): bound-but-
        // unresolved ⇒ snapshot present, prefix-set still None (deny-all).
        vrf.refresh_shard_in_policy(ident);
        let snap = vrf
            .shard
            .in_policy
            .get(&ident)
            .expect("shard in_policy seeded at bind");
        assert_eq!(snap.prefix_set.name.as_deref(), Some("ps-in"));
        assert!(
            snap.prefix_set.prefix_set.is_none(),
            "unresolved binding snapshots as deny-all"
        );

        // The actor resolves the set — `process_policy_msg` must refresh the
        // shard snapshot with the resolved data (via `soft_reapply_peer`).
        let prefix: ipnet::Ipv4Net = "10.9.0.0/24".parse().unwrap();
        let mut set = PrefixSet::default();
        set.insert(prefix.into(), PrefixSetEntry::default());
        vrf.process_policy_msg(PolicyRx::PrefixSet {
            name: "ps-in".to_string(),
            ident: peer_policy_ident(ident, Some(v4u)),
            policy_type: PolicyType::PrefixSetIn,
            prefix_set: Some(set),
        });
        let snap = vrf
            .shard
            .in_policy
            .get(&ident)
            .expect("shard in_policy present");
        assert!(
            snap.prefix_set.prefix_set.is_some(),
            "resolved inbound prefix-set was pushed to the shard in_policy",
        );
    }

    #[tokio::test]
    async fn dataplane_gtp_reconciles_st2_endpoints_to_pdrs() {
        use crate::bgp::route::{BgpRib, BgpRibType};
        use bgp_packet::{BgpAttr, MupPrefix};
        use std::net::{IpAddr, Ipv4Addr};

        let (global_tx, _global_rx) = unbounded_channel::<BgpGlobalMsg>();
        let ctx = test_ctx_for_vrf(42, "vrf-gtp");
        let (_rib_tx, rib_rx) = mpsc::unbounded_channel();
        let (mut vrf, _inbox) = BgpVrf::new(
            "vrf-gtp".to_string(),
            ctx,
            Ipv4Addr::UNSPECIFIED,
            65000,
            /* label */ 16,
            global_tx,
            rib_rx,
        );
        vrf.dataplane = crate::bgp::vrf_config::MupDataplane::Gtp;

        let attr = BgpAttr::new();
        let mk = || {
            BgpRib::new(
                1,
                Ipv4Addr::UNSPECIFIED,
                BgpRibType::EBGP,
                0,
                0,
                &attr,
                None,
                None,
                false,
            )
        };
        let rd: bgp_packet::RouteDistinguisher = "65000:1".parse().unwrap();
        {
            let table = vrf.local_rib.mup.entry(rd).or_default();
            // v4 endpoint + non-zero TEID → a decap PDR.
            table.selected.insert(
                MupPrefix::T2st {
                    endpoint: IpAddr::V4(Ipv4Addr::new(10, 9, 0, 1)),
                    teid: 0x1234,
                },
                mk(),
            );
            // teid 0 (the null TEID) → skipped.
            table.selected.insert(
                MupPrefix::T2st {
                    endpoint: IpAddr::V4(Ipv4Addr::new(10, 9, 0, 2)),
                    teid: 0,
                },
                mk(),
            );
            // v6 endpoint → a v6-outer (GTP6) PDR.
            table.selected.insert(
                MupPrefix::T2st {
                    endpoint: "2001:db8::1".parse().unwrap(),
                    teid: 0x5678,
                },
                mk(),
            );
        }

        vrf.reconcile_mup_gtp();
        assert_eq!(
            vrf.mup_gtp_pdr_installed
                .get(&(0, IpAddr::V4(Ipv4Addr::new(10, 9, 0, 1)), 0x1234)),
            Some(&42),
            "no segment catalog: global match context, own table as decap target"
        );
        assert_eq!(
            vrf.mup_gtp_pdr_installed
                .get(&(0, "2001:db8::1".parse().unwrap(), 0x5678)),
            Some(&42),
            "a v6 endpoint installs a v6-outer PDR the same way"
        );
        assert_eq!(
            vrf.mup_gtp_pdr_installed.len(),
            2,
            "both non-zero-TEID ST2s install decap PDRs (one per outer family)"
        );

        // The ST2 goes away → its PDR is withdrawn from the tracker.
        vrf.local_rib.mup.get_mut(&rd).unwrap().selected.clear();
        vrf.reconcile_mup_gtp();
        assert!(
            vrf.mup_gtp_pdr_installed.is_empty(),
            "the decap PDR is withdrawn when its ST2 is gone"
        );
    }

    /// Build a `BgpAttr` carrying the MUP Direct-segment id `seg` (the
    /// 0x0c/0x00 extended community an ST2 is stamped with).
    fn attr_with_segment_id(seg: [u8; 6]) -> bgp_packet::BgpAttr {
        use bgp_packet::{ExtCommunity, MupExtCom, MupExtComSubType};
        let mut attr = bgp_packet::BgpAttr::new();
        let mut ecom = ExtCommunity::default();
        ecom.0
            .insert(MupExtCom::new(MupExtComSubType::Sub00, seg).into());
        attr.ecom = Some(ecom);
        attr
    }

    #[tokio::test]
    async fn dataplane_gtp_uplink_resolves_match_context_and_decap_target() {
        use crate::bgp::route::{BgpRib, BgpRibType};
        use crate::bgp::vrf_config::{MupDirectEntry, MupInterworkEntry, MupSegmentCatalog};
        use bgp_packet::MupPrefix;
        use std::net::{IpAddr, Ipv4Addr};

        let (global_tx, _global_rx) = unbounded_channel::<BgpGlobalMsg>();
        // The interwork/N3 VRF: kernel table 7.
        let ctx = test_ctx_for_vrf(7, "N3");
        let (_rib_tx, rib_rx) = mpsc::unbounded_channel();
        let (mut vrf, _inbox) = BgpVrf::new(
            "N3".to_string(),
            ctx,
            Ipv4Addr::UNSPECIFIED,
            65000,
            /* label */ 16,
            global_tx,
            rib_rx,
        );
        vrf.dataplane = crate::bgp::vrf_config::MupDataplane::Gtp;
        let seg: bgp_packet::RouteDistinguisher = "1:6".parse().unwrap();
        let other: bgp_packet::RouteDistinguisher = "9:9".parse().unwrap();
        vrf.mup_segment_catalog = MupSegmentCatalog {
            interwork: vec![MupInterworkEntry {
                vrf: "N3".to_string(),
                table_id: 7,
                prefix: None,
            }],
            direct: vec![MupDirectEntry {
                vrf: "N6".to_string(),
                table_id: 9,
                segment_id: seg.val,
            }],
        };

        let mk = |attr: &bgp_packet::BgpAttr| {
            BgpRib::new(
                1,
                Ipv4Addr::UNSPECIFIED,
                BgpRibType::EBGP,
                0,
                0,
                attr,
                None,
                None,
                false,
            )
        };
        let rd: bgp_packet::RouteDistinguisher = "65000:3".parse().unwrap();
        {
            let table = vrf.local_rib.mup.entry(rd).or_default();
            // Direct-segment id matches the cataloged N6 segment → the
            // decap target is N6's table.
            table.selected.insert(
                MupPrefix::T2st {
                    endpoint: IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)),
                    teid: 0x100,
                },
                mk(&attr_with_segment_id(seg.val)),
            );
            // A Direct-segment id no direct segment carries → own table.
            table.selected.insert(
                MupPrefix::T2st {
                    endpoint: IpAddr::V4(Ipv4Addr::new(10, 0, 12, 3)),
                    teid: 0x200,
                },
                mk(&attr_with_segment_id(other.val)),
            );
            // No MUP Extended Community at all → own table.
            table.selected.insert(
                MupPrefix::T2st {
                    endpoint: IpAddr::V4(Ipv4Addr::new(10, 0, 12, 4)),
                    teid: 0x300,
                },
                mk(&bgp_packet::BgpAttr::new()),
            );
        }

        vrf.reconcile_mup_gtp();
        // All three PDRs are scoped to the interwork VRF's own table.
        assert_eq!(
            vrf.mup_gtp_pdr_installed
                .get(&(7, IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)), 0x100)),
            Some(&9),
            "matching Direct-segment id decaps into the direct segment's table"
        );
        assert_eq!(
            vrf.mup_gtp_pdr_installed
                .get(&(7, IpAddr::V4(Ipv4Addr::new(10, 0, 12, 3)), 0x200)),
            Some(&7),
            "an uncataloged Direct-segment id falls back to the holding VRF"
        );
        assert_eq!(
            vrf.mup_gtp_pdr_installed
                .get(&(7, IpAddr::V4(Ipv4Addr::new(10, 0, 12, 4)), 0x300)),
            Some(&7),
            "no MUP Extended Community falls back to the holding VRF"
        );
        assert_eq!(vrf.mup_gtp_pdr_installed.len(), 3);
    }

    #[tokio::test]
    async fn dataplane_gtp_uplink_catalog_change_rekeys_match_context() {
        use crate::bgp::route::{BgpRib, BgpRibType};
        use crate::bgp::vrf_config::{MupInterworkEntry, MupSegmentCatalog};
        use bgp_packet::{BgpAttr, MupPrefix};
        use std::net::{IpAddr, Ipv4Addr};

        let (global_tx, _global_rx) = unbounded_channel::<BgpGlobalMsg>();
        let ctx = test_ctx_for_vrf(7, "N3");
        let (_rib_tx, rib_rx) = mpsc::unbounded_channel();
        let (mut vrf, _inbox) = BgpVrf::new(
            "N3".to_string(),
            ctx,
            Ipv4Addr::UNSPECIFIED,
            65000,
            /* label */ 16,
            global_tx,
            rib_rx,
        );
        vrf.dataplane = crate::bgp::vrf_config::MupDataplane::Gtp;

        let attr = BgpAttr::new();
        let rd: bgp_packet::RouteDistinguisher = "65000:3".parse().unwrap();
        vrf.local_rib.mup.entry(rd).or_default().selected.insert(
            MupPrefix::T2st {
                endpoint: IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)),
                teid: 0x100,
            },
            BgpRib::new(
                1,
                Ipv4Addr::UNSPECIFIED,
                BgpRibType::EBGP,
                0,
                0,
                &attr,
                None,
                None,
                false,
            ),
        );

        // No catalog: global match context.
        vrf.reconcile_mup_gtp();
        assert!(vrf.mup_gtp_pdr_installed.contains_key(&(
            0,
            IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)),
            0x100
        )));

        // The VRF becomes an interwork segment: the PDR re-keys onto its
        // own table — the old global-context entry is withdrawn, not
        // leaked (a stale (0, dst, teid) would keep matching global-port
        // arrivals after the operator scoped the segment).
        vrf.mup_segment_catalog = MupSegmentCatalog {
            interwork: vec![MupInterworkEntry {
                vrf: "N3".to_string(),
                table_id: 7,
                prefix: None,
            }],
            direct: Vec::new(),
        };
        vrf.reconcile_mup_gtp();
        assert!(
            !vrf.mup_gtp_pdr_installed.contains_key(&(
                0,
                IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)),
                0x100
            )),
            "the global-context PDR is withdrawn on re-scope"
        );
        assert_eq!(
            vrf.mup_gtp_pdr_installed
                .get(&(7, IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)), 0x100)),
            Some(&7),
            "the PDR re-keys onto the interwork VRF's table"
        );
        assert_eq!(vrf.mup_gtp_pdr_installed.len(), 1);
    }

    #[tokio::test]
    async fn dataplane_gtp_uplink_lookup_ni_scopes_match_to_the_named_context() {
        use crate::bgp::route::{BgpRib, BgpRibType};
        use crate::bgp::vrf_config::{MupInterworkEntry, MupSegmentCatalog};
        use bgp_packet::{BgpAttr, MupPrefix};
        use std::net::{IpAddr, Ipv4Addr};

        // The split/GTP-gateway shape: ONE service VRF (table 2) holds the
        // ST2, and its interwork declaration names N3 (table 1) as the
        // GTP-side context via lookup-network-instance — the catalog entry
        // carries the NAMED table.
        let (global_tx, _global_rx) = unbounded_channel::<BgpGlobalMsg>();
        let ctx = test_ctx_for_vrf(2, "mobile");
        let (_rib_tx, rib_rx) = mpsc::unbounded_channel();
        let (mut vrf, _inbox) = BgpVrf::new(
            "mobile".to_string(),
            ctx,
            Ipv4Addr::UNSPECIFIED,
            65000,
            /* label */ 16,
            global_tx,
            rib_rx,
        );
        vrf.dataplane = crate::bgp::vrf_config::MupDataplane::Gtp;
        vrf.mup_segment_catalog = MupSegmentCatalog {
            interwork: vec![MupInterworkEntry {
                vrf: "mobile".to_string(),
                table_id: 1,
                prefix: Some("10.0.12.0/24".parse().unwrap()),
            }],
            direct: Vec::new(),
        };

        let attr = BgpAttr::new();
        let rd: bgp_packet::RouteDistinguisher = "65000:1".parse().unwrap();
        vrf.local_rib.mup.entry(rd).or_default().selected.insert(
            MupPrefix::T2st {
                endpoint: IpAddr::V4(Ipv4Addr::new(10, 0, 12, 1)),
                teid: 0x500,
            },
            BgpRib::new(
                1,
                Ipv4Addr::UNSPECIFIED,
                BgpRibType::EBGP,
                0,
                0,
                &attr,
                None,
                None,
                false,
            ),
        );

        vrf.reconcile_mup_gtp();
        // Match context = the named N3 table (1); decap target = the
        // holding service VRF's own table (2) — no direct segment needed.
        assert_eq!(
            vrf.mup_gtp_pdr_installed
                .get(&(1, IpAddr::V4(Ipv4Addr::new(10, 0, 12, 1)), 0x500)),
            Some(&2),
            "PDR matches in the named GTP context, decaps into the service VRF"
        );
        assert_eq!(vrf.mup_gtp_pdr_installed.len(), 1);
    }

    #[tokio::test]
    async fn dataplane_gtp_downlink_steers_via_remote_isd_with_local_precedence() {
        use crate::bgp::route::{BgpRib, BgpRibType};
        use crate::bgp::vrf_config::{MupInterworkEntry, MupSegmentCatalog};
        use crate::rib::nht::ResolvedNexthop;
        use bgp_packet::{
            BgpAttr, MupPrefix, MupSt1Fields, PrefixSid, PrefixSidTlv, SRV6_BEHAVIOR_END_DT46,
            Srv6ServiceTlv, Srv6SidInfo,
        };
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

        // A dataplane-gtp SRGW-ish node: the ST1's gNB endpoint is covered
        // by a REMOTE ISD (received, with a usable SID and resolved
        // transport) — the UE prefix must steer via SRv6, NOT local GTP,
        // even though the endpoint's own transport resolved (a globally
        // routable gNB). A local catalog entry then flips it back to GTP.
        let (global_tx, _global_rx) = unbounded_channel::<BgpGlobalMsg>();
        let ctx = test_ctx_for_vrf(5, "srgw");
        let (_rib_tx, rib_rx) = mpsc::unbounded_channel();
        let (mut vrf, _inbox) = BgpVrf::new(
            "srgw".to_string(),
            ctx,
            Ipv4Addr::UNSPECIFIED,
            65000,
            /* label */ 16,
            global_tx,
            rib_rx,
        );
        vrf.dataplane = crate::bgp::vrf_config::MupDataplane::Gtp;

        let dt46: Ipv6Addr = "fcbb:aaaa::46".parse().unwrap();
        let rd: bgp_packet::RouteDistinguisher = "65000:1".parse().unwrap();
        let isd_prefix = MupPrefix::Isd {
            prefix: "10.0.12.0/24".parse().unwrap(),
        };
        let ue: ipnet::IpNet = "10.60.1.0/24".parse().unwrap();
        let gnb = IpAddr::V4(Ipv4Addr::new(10, 0, 12, 1));
        {
            let table = vrf.local_rib.mup.entry(rd).or_default();
            let mut attr = BgpAttr::new();
            attr.prefix_sid = Some(PrefixSid {
                tlvs: vec![PrefixSidTlv::Srv6L3Service(Srv6ServiceTlv {
                    sids: vec![Srv6SidInfo::new(dt46, 0, SRV6_BEHAVIOR_END_DT46, None)],
                    ..Default::default()
                })],
            });
            table.selected.insert(
                isd_prefix.clone(),
                BgpRib::new(
                    1,
                    Ipv4Addr::UNSPECIFIED,
                    BgpRibType::EBGP,
                    0,
                    0,
                    &attr,
                    None,
                    None,
                    false,
                ),
            );
            let st1_attr = BgpAttr::new();
            let mut rib = BgpRib::new(
                1,
                Ipv4Addr::UNSPECIFIED,
                BgpRibType::EBGP,
                0,
                0,
                &st1_attr,
                None,
                None,
                false,
            );
            rib.mup_st1 = Some(MupSt1Fields {
                teid: 0x100,
                qfi: 5,
                endpoint: gnb,
                source: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2))),
            });
            table.selected.insert(MupPrefix::T1st { prefix: ue }, rib);
        }
        let transport = vec![ResolvedNexthop {
            addr: IpAddr::V4(Ipv4Addr::new(10, 0, 99, 1)),
            ifindex: 7,
            labels: Vec::new(),
            segs: vec![],
            seg_encap: None,
        }];
        vrf.mup_segment_transport
            .insert((rd, isd_prefix.clone()), transport.clone());
        vrf.mup_endpoint_transport
            .insert((rd, MupPrefix::T1st { prefix: ue }), transport);

        vrf.reconcile_mup_gtp();
        assert_eq!(
            vrf.mup_st1_isd_installed.get(&ue),
            Some(&dt46),
            "the remote ISD steers the UE prefix via SRv6"
        );
        assert!(
            !vrf.mup_gtp_encap_installed.contains_key(&ue),
            "no local GTP encap for a remotely-steered UE"
        );

        // A local interwork segment covering the endpoint takes over: this
        // node performs the GTP conversion itself.
        vrf.mup_segment_catalog = MupSegmentCatalog {
            interwork: vec![MupInterworkEntry {
                vrf: "srgw".to_string(),
                table_id: 5,
                prefix: Some("10.0.12.0/24".parse().unwrap()),
            }],
            direct: Vec::new(),
        };
        vrf.reconcile_mup_gtp();
        assert!(
            !vrf.mup_st1_isd_installed.contains_key(&ue),
            "the SRv6 steer is withdrawn once the segment is local"
        );
        assert!(
            vrf.mup_gtp_encap_installed.contains_key(&ue),
            "the local GTP encap takes over"
        );
    }

    #[tokio::test]
    async fn dataplane_gtp_uplink_default_steers_to_remote_dsd() {
        use crate::bgp::route::{BgpRib, BgpRibType};
        use crate::bgp::vrf_config::{MupDirectEntry, MupSegmentCatalog};
        use crate::rib::nht::ResolvedNexthop;
        use bgp_packet::{
            MupPrefix, PrefixSid, PrefixSidTlv, SRV6_BEHAVIOR_END_DT46, Srv6ServiceTlv, Srv6SidInfo,
        };
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

        // A dataplane-gtp SRGW: the ST2's Direct-segment id resolves to a
        // REMOTE DSD → default v4+v6 H.Encaps routes steer decapped traffic
        // to the anchor. A local direct segment with the same id wins.
        let (global_tx, _global_rx) = unbounded_channel::<BgpGlobalMsg>();
        let ctx = test_ctx_for_vrf(5, "srgw-ul");
        let (_rib_tx, rib_rx) = mpsc::unbounded_channel();
        let (mut vrf, _inbox) = BgpVrf::new(
            "srgw-ul".to_string(),
            ctx,
            Ipv4Addr::UNSPECIFIED,
            65000,
            /* label */ 16,
            global_tx,
            rib_rx,
        );
        vrf.dataplane = crate::bgp::vrf_config::MupDataplane::Gtp;

        let dt46: Ipv6Addr = "fcbb:bbbb::46".parse().unwrap();
        let seg: bgp_packet::RouteDistinguisher = "1:2".parse().unwrap();
        let rd: bgp_packet::RouteDistinguisher = "65000:1".parse().unwrap();
        let dsd = MupPrefix::Dsd {
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9)),
        };
        {
            let table = vrf.local_rib.mup.entry(rd).or_default();
            let mut attr = attr_with_segment_id(seg.val);
            attr.prefix_sid = Some(PrefixSid {
                tlvs: vec![PrefixSidTlv::Srv6L3Service(Srv6ServiceTlv {
                    sids: vec![Srv6SidInfo::new(dt46, 0, SRV6_BEHAVIOR_END_DT46, None)],
                    ..Default::default()
                })],
            });
            table.selected.insert(
                dsd.clone(),
                BgpRib::new(
                    1,
                    Ipv4Addr::UNSPECIFIED,
                    BgpRibType::EBGP,
                    0,
                    0,
                    &attr,
                    None,
                    None,
                    false,
                ),
            );
            let st2_attr = attr_with_segment_id(seg.val);
            table.selected.insert(
                MupPrefix::T2st {
                    endpoint: IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)),
                    teid: 0x500,
                },
                BgpRib::new(
                    1,
                    Ipv4Addr::UNSPECIFIED,
                    BgpRibType::EBGP,
                    0,
                    0,
                    &st2_attr,
                    None,
                    None,
                    false,
                ),
            );
        }
        vrf.mup_segment_transport.insert(
            (rd, dsd.clone()),
            vec![ResolvedNexthop {
                addr: IpAddr::V4(Ipv4Addr::new(10, 0, 99, 1)),
                ifindex: 7,
                labels: Vec::new(),
                segs: vec![],
                seg_encap: None,
            }],
        );

        vrf.reconcile_mup_gtp();
        assert_eq!(
            vrf.mup_gtp_srgw_default,
            (Some(dt46), Some(dt46)),
            "default v4+v6 H.Encaps steer decapped traffic to the remote anchor"
        );
        // The decap PDR itself still lands in this VRF's table.
        assert!(vrf.mup_gtp_pdr_installed.contains_key(&(
            0,
            IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)),
            0x500
        )));

        // A LOCAL direct segment claims the id: the defaults are withdrawn
        // and the decap target is its table instead.
        vrf.mup_segment_catalog = MupSegmentCatalog {
            interwork: Vec::new(),
            direct: vec![MupDirectEntry {
                vrf: "N6".to_string(),
                table_id: 9,
                segment_id: seg.val,
            }],
        };
        vrf.reconcile_mup_gtp();
        assert_eq!(
            vrf.mup_gtp_srgw_default,
            (None, None),
            "a local direct segment withdraws the default steer"
        );
        assert_eq!(
            vrf.mup_gtp_pdr_installed
                .get(&(0, IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)), 0x500)),
            Some(&9),
            "the decap target becomes the local direct segment's table"
        );
    }

    #[tokio::test]
    async fn dataplane_gtp_reconciles_st1_to_encaps() {
        use crate::bgp::route::{BgpRib, BgpRibType};
        use crate::rib::nht::ResolvedNexthop;
        use bgp_packet::{BgpAttr, MupPrefix, MupSt1Fields};
        use std::net::{IpAddr, Ipv4Addr};

        let (global_tx, _global_rx) = unbounded_channel::<BgpGlobalMsg>();
        let ctx = test_ctx_for_vrf(43, "vrf-gtp-dl");
        let (_rib_tx, rib_rx) = mpsc::unbounded_channel();
        let (mut vrf, _inbox) = BgpVrf::new(
            "vrf-gtp-dl".to_string(),
            ctx,
            Ipv4Addr::UNSPECIFIED,
            65000,
            /* label */ 16,
            global_tx,
            rib_rx,
        );
        vrf.dataplane = crate::bgp::vrf_config::MupDataplane::Gtp;

        let attr = BgpAttr::new();
        let mk_st1 = |teid: u32, endpoint: IpAddr, source: Option<IpAddr>| {
            let mut rib = BgpRib::new(
                1,
                Ipv4Addr::UNSPECIFIED,
                BgpRibType::EBGP,
                0,
                0,
                &attr,
                None,
                None,
                false,
            );
            rib.mup_st1 = Some(MupSt1Fields {
                teid,
                qfi: 5,
                endpoint,
                source,
            });
            rib
        };
        let rd: bgp_packet::RouteDistinguisher = "65000:1".parse().unwrap();
        let gnb = IpAddr::V4(Ipv4Addr::new(10, 0, 12, 1));
        let src = IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2));
        // A fully-specified ST1 whose gNB endpoint has resolved to a v4
        // underlay egress (gateway 10.0.99.1, oif 7).
        let ue_ok: ipnet::Ipv4Net = "10.60.1.0/24".parse().unwrap();
        let p_ok = MupPrefix::T1st {
            prefix: ipnet::IpNet::V4(ue_ok),
        };
        // An ST1 with no source → cannot build a GTP outer header → skipped.
        let ue_nosrc: ipnet::Ipv4Net = "10.60.2.0/24".parse().unwrap();
        let p_nosrc = MupPrefix::T1st {
            prefix: ipnet::IpNet::V4(ue_nosrc),
        };
        // An ST1 whose endpoint hasn't resolved (no endpoint transport) →
        // skipped.
        let ue_unres: ipnet::Ipv4Net = "10.60.3.0/24".parse().unwrap();
        let p_unres = MupPrefix::T1st {
            prefix: ipnet::IpNet::V4(ue_unres),
        };
        {
            let table = vrf.local_rib.mup.entry(rd).or_default();
            table
                .selected
                .insert(p_ok.clone(), mk_st1(0x2222, gnb, Some(src)));
            table
                .selected
                .insert(p_nosrc.clone(), mk_st1(0x3333, gnb, None));
            table
                .selected
                .insert(p_unres.clone(), mk_st1(0x4444, gnb, Some(src)));
        }
        // Only the first ST1's endpoint is resolved.
        vrf.mup_endpoint_transport.insert(
            (rd, p_ok.clone()),
            vec![ResolvedNexthop {
                addr: IpAddr::V4(Ipv4Addr::new(10, 0, 99, 1)),
                ifindex: 7,
                labels: Vec::new(),
                segs: vec![],
                seg_encap: None,
            }],
        );

        vrf.reconcile_mup_gtp();
        assert_eq!(
            vrf.mup_gtp_encap_installed.get(&ipnet::IpNet::V4(ue_ok)),
            Some(&(
                IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)),       // gtp_src
                IpAddr::V4(Ipv4Addr::new(10, 0, 12, 1)),       // gtp_dst (gNB endpoint)
                0x2222,                                        // teid
                Some(IpAddr::V4(Ipv4Addr::new(10, 0, 99, 1))), // resolved gateway
                7,                                             // resolved oif
            )),
            "the resolved ST1 with a source installs a GTP4.E encap"
        );
        assert_eq!(
            vrf.mup_gtp_encap_installed.len(),
            1,
            "only the source-carrying, endpoint-resolved ST1 installs an encap"
        );

        // The endpoint resolution goes away → the encap is withdrawn.
        vrf.mup_endpoint_transport.remove(&(rd, p_ok.clone()));
        vrf.reconcile_mup_gtp();
        assert!(
            vrf.mup_gtp_encap_installed.is_empty(),
            "the GTP4.E encap is withdrawn when its endpoint stops resolving"
        );
    }

    /// An ISD carrying a split End.DT4 + End.DT6 SID pair (instead of one
    /// End.DT46) must steer each ST1 UE prefix into the SID that can decap
    /// its family — not blindly the first SID. When the ISD loses the
    /// v6-capable SID, the v6 UE's encap is withdrawn rather than left (or
    /// re-pointed) at the End.DT4 SID.
    #[tokio::test]
    async fn st1_isd_reconcile_picks_sid_by_ue_family() {
        use crate::bgp::route::{BgpRib, BgpRibType};
        use crate::rib::nht::ResolvedNexthop;
        use bgp_packet::{
            BgpAttr, MupPrefix, MupSt1Fields, PrefixSid, PrefixSidTlv, SRV6_BEHAVIOR_END_DT4,
            SRV6_BEHAVIOR_END_DT6, Srv6ServiceTlv, Srv6SidInfo,
        };
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

        let (global_tx, _global_rx) = unbounded_channel::<BgpGlobalMsg>();
        let ctx = test_ctx_for_vrf(44, "vrf-isd");
        let (_rib_tx, rib_rx) = mpsc::unbounded_channel();
        let (mut vrf, _inbox) = BgpVrf::new(
            "vrf-isd".to_string(),
            ctx,
            Ipv4Addr::UNSPECIFIED,
            65000,
            /* label */ 16,
            global_tx,
            rib_rx,
        );

        let dt4: Ipv6Addr = "fcbb:aaaa::4".parse().unwrap();
        let dt6: Ipv6Addr = "fcbb:aaaa::6".parse().unwrap();
        let isd_rib = |sids: Vec<Srv6SidInfo>| {
            let mut attr = BgpAttr::new();
            attr.prefix_sid = Some(PrefixSid {
                tlvs: vec![PrefixSidTlv::Srv6L3Service(Srv6ServiceTlv {
                    sids,
                    ..Default::default()
                })],
            });
            BgpRib::new(
                1,
                Ipv4Addr::UNSPECIFIED,
                BgpRibType::EBGP,
                0,
                0,
                &attr,
                None,
                None,
                false,
            )
        };
        let mk_st1 = |ue: ipnet::IpNet, endpoint: IpAddr| {
            let attr = BgpAttr::new();
            let mut rib = BgpRib::new(
                1,
                Ipv4Addr::UNSPECIFIED,
                BgpRibType::EBGP,
                0,
                0,
                &attr,
                None,
                None,
                false,
            );
            rib.mup_st1 = Some(MupSt1Fields {
                teid: 0x100,
                qfi: 5,
                endpoint,
                source: None,
            });
            (MupPrefix::T1st { prefix: ue }, rib)
        };

        let rd: bgp_packet::RouteDistinguisher = "65000:1".parse().unwrap();
        let isd_prefix = MupPrefix::Isd {
            prefix: "10.0.12.0/24".parse().unwrap(),
        };
        let gnb = IpAddr::V4(Ipv4Addr::new(10, 0, 12, 1));
        let ue_v4: ipnet::IpNet = "10.60.1.0/24".parse().unwrap();
        let ue_v6: ipnet::IpNet = "2001:db8:cafe::/64".parse().unwrap();
        {
            let table = vrf.local_rib.mup.entry(rd).or_default();
            table.selected.insert(
                isd_prefix.clone(),
                isd_rib(vec![
                    Srv6SidInfo::new(dt4, 0, SRV6_BEHAVIOR_END_DT4, None),
                    Srv6SidInfo::new(dt6, 0, SRV6_BEHAVIOR_END_DT6, None),
                ]),
            );
            let (p, rib) = mk_st1(ue_v4, gnb);
            table.selected.insert(p, rib);
            let (p, rib) = mk_st1(ue_v6, gnb);
            table.selected.insert(p, rib);
        }
        // The ISD's next-hop has a resolved underlay.
        vrf.mup_segment_transport.insert(
            (rd, isd_prefix.clone()),
            vec![ResolvedNexthop {
                addr: IpAddr::V4(Ipv4Addr::new(10, 0, 99, 1)),
                ifindex: 7,
                labels: Vec::new(),
                segs: vec![],
                seg_encap: None,
            }],
        );

        vrf.reconcile_mup_st1_isd();
        assert_eq!(
            vrf.mup_st1_isd_installed.get(&ue_v4),
            Some(&dt4),
            "the v4 UE prefix is steered into the End.DT4 SID"
        );
        assert_eq!(
            vrf.mup_st1_isd_installed.get(&ue_v6),
            Some(&dt6),
            "the v6 UE prefix is steered into the End.DT6 SID"
        );

        // The ISD drops to DT4-only → the v6 UE cannot be serviced: its
        // entry is withdrawn, the v4 one stays put.
        vrf.local_rib.mup.get_mut(&rd).unwrap().selected.insert(
            isd_prefix.clone(),
            isd_rib(vec![Srv6SidInfo::new(dt4, 0, SRV6_BEHAVIOR_END_DT4, None)]),
        );
        vrf.reconcile_mup_st1_isd();
        assert_eq!(vrf.mup_st1_isd_installed.get(&ue_v4), Some(&dt4));
        assert_eq!(
            vrf.mup_st1_isd_installed.get(&ue_v6),
            None,
            "a DT4-only ISD must not carry an IPv6 UE prefix"
        );
    }

    #[tokio::test]
    async fn inbox_drop_closes_event_loop() {
        // If every sender to the inbound channel is dropped, the
        // VRF task exits anyway — defensive cleanup so a buggy
        // caller that forgets to send `Shutdown` still doesn't
        // leak the task.
        let (global_tx, _global_rx) = unbounded_channel::<BgpGlobalMsg>();
        let ctx = test_ctx_for_vrf(11, "vrf-test2");
        let (_rib_tx, rib_rx) = mpsc::unbounded_channel();
        let (mut vrf, inbox) = BgpVrf::new(
            "vrf-test2".to_string(),
            ctx,
            Ipv4Addr::UNSPECIFIED,
            65000,
            /* label */ 16,
            global_tx,
            rib_rx,
        );

        drop(inbox);

        tokio::time::timeout(Duration::from_secs(2), vrf.event_loop())
            .await
            .expect("event_loop exits when inbox is dropped");
    }

    #[tokio::test]
    async fn vrf_emit_export_sends_export_msg_via_exporter() {
        // The free-function hook called from `route_update_ipv4`'s
        // post-best-path arm pushes an Export with the winner's
        // prefix + attr + label.
        let (tx, mut rx) = unbounded_channel::<BgpGlobalMsg>();
        let exporter = VrfExporter {
            med: MedPolicy::default(),
            name: "vrf-hook".to_string(),
            tx,
            label: 42,
            reexport: Reexport::default(),
            domains: None,
            policies: Default::default(),
        };
        let prefix: ipnet::Ipv4Net = "10.0.0.0/24".parse().unwrap();
        let attr = bgp_packet::BgpAttr::default();

        vrf_emit_export(&exporter, prefix, &attr, ExportTo::Both, true);

        let msg = rx.try_recv().expect("Export pushed");
        match msg {
            BgpGlobalMsg::Export {
                vrf,
                prefix: p,
                attr: a,
                label,
                to,
                via_ibgp,
            } => {
                assert!(via_ibgp);
                assert_eq!(to, ExportTo::Both);
                assert_eq!(vrf, "vrf-hook");
                assert_eq!(p, prefix);
                assert_eq!(a, attr);
                assert_eq!(label, 42, "exporter's label is stamped onto Export");
            }
            other => panic!("expected Export, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn vrf_emit_withdraw_sends_withdraw_export_msg() {
        let (tx, mut rx) = unbounded_channel::<BgpGlobalMsg>();
        let exporter = VrfExporter {
            med: MedPolicy::default(),
            name: "vrf-hook2".to_string(),
            tx,
            label: 17,
            reexport: Reexport::default(),
            domains: None,
            policies: Default::default(),
        };
        let prefix: ipnet::Ipv4Net = "10.0.0.0/24".parse().unwrap();

        vrf_emit_withdraw(&exporter, prefix, ExportTo::Both);

        let msg = rx.try_recv().expect("WithdrawExport pushed");
        match msg {
            BgpGlobalMsg::WithdrawExport { vrf, prefix: p, to } => {
                assert_eq!(to, ExportTo::Both);
                assert_eq!(vrf, "vrf-hook2");
                assert_eq!(p, prefix);
            }
            other => panic!("expected WithdrawExport, got {other:?}"),
        }
    }

    /// A PFCP Modification that only moves the GTP tunnel (handover: new
    /// gNB endpoint / TEID) rebuilds the *same* ST1 NLRI key — RD+Prefix
    /// alone keys an ST1 (§3.2.1) — so the repeat `MupOriginate` must
    /// re-export in place with NO `WithdrawMupExport`: peers replace via
    /// implicit withdraw and the UE prefix never flaps mid-handover. A
    /// modification after which the ST no longer builds still withdraws
    /// the prior export explicitly.
    #[tokio::test]
    async fn mup_handover_reexports_in_place_without_withdraw() {
        use crate::bgp::vrf_config::MupSrv6Direction;
        use crate::mup_c::session::MupSession;
        use std::net::IpAddr;

        fn session(endpoint: Option<&str>, teid: u32) -> MupSession {
            MupSession {
                seid: 7,
                cp_seid: 0x1111,
                peer: "10.0.0.2:8805".parse().unwrap(),
                ue_ipv4: Some("192.0.2.5".parse().unwrap()),
                ue_ipv6: None,
                teid,
                endpoint: endpoint.map(|e| e.parse().unwrap()),
                core_teid: 0,
                core_endpoint: None,
                network_instance: Some("internet".to_string()),
                qfi: Some(9),
            }
        }

        let (global_tx, mut global_rx) = unbounded_channel::<BgpGlobalMsg>();
        let ctx = test_ctx_for_vrf(12, "vrf-ho");
        let (_rib_tx, rib_rx) = mpsc::unbounded_channel();
        let (mut vrf, _inbox) = BgpVrf::new(
            "vrf-ho".to_string(),
            ctx,
            Ipv4Addr::UNSPECIFIED,
            65000,
            /* label */ 16,
            global_tx,
            rib_rx,
        );

        // Establishment: one export, nothing withdrawn.
        vrf.process_global_msg(BgpVrfMsg::MupOriginate {
            session: session(Some("10.0.1.1"), 0x100),
            bindings: vec![(MupSrv6Direction::Encapsulation, None)],
        });
        let first = global_rx.try_recv().expect("establishment exports");
        let BgpGlobalMsg::MupExport {
            prefix: key,
            st1: Some(st1),
            ..
        } = first
        else {
            panic!("expected MupExport, got {first:?}");
        };
        assert_eq!(st1.teid, 0x100);
        assert!(
            global_rx.try_recv().is_err(),
            "establishment sends exactly one message"
        );

        // Handover: same seid + UE prefix, new endpoint/TEID.
        vrf.process_global_msg(BgpVrfMsg::MupOriginate {
            session: session(Some("10.0.2.1"), 0x200),
            bindings: vec![(MupSrv6Direction::Encapsulation, None)],
        });
        let second = global_rx.try_recv().expect("handover re-exports");
        let BgpGlobalMsg::MupExport {
            prefix: rekey,
            st1: Some(moved),
            ..
        } = second
        else {
            panic!("handover must re-export in place, got {second:?}");
        };
        assert_eq!(rekey, key, "handover keeps the RD-free ST1 key");
        assert_eq!(moved.teid, 0x200);
        assert_eq!(moved.endpoint, "10.0.2.1".parse::<IpAddr>().unwrap());
        assert!(
            global_rx.try_recv().is_err(),
            "no WithdrawMupExport around the handover re-export"
        );

        // The access tunnel drops out of the session → the ST1 no longer
        // builds → the prior export is withdrawn explicitly.
        vrf.process_global_msg(BgpVrfMsg::MupOriginate {
            session: session(None, 0),
            bindings: vec![(MupSrv6Direction::Encapsulation, None)],
        });
        let third = global_rx.try_recv().expect("unbuildable ST withdraws");
        let BgpGlobalMsg::WithdrawMupExport { prefix: gone, .. } = third else {
            panic!("expected WithdrawMupExport, got {third:?}");
        };
        assert_eq!(gone, key);
        assert!(global_rx.try_recv().is_err());
        assert!(
            vrf.mup_originated.is_empty(),
            "nothing is tracked once the session exports no ST"
        );
    }

    /// A VRF binding BOTH directions (single-N6 UPF, issue #1947) receives
    /// one `MupOriginate` carrying both bindings and exports the session's
    /// T1ST and T2ST together under its own RD. A handover that only moves
    /// the access tunnel withdraws nothing (both keys unchanged), and
    /// unbinding one direction (the next dispatch carries only the other)
    /// withdraws exactly that direction's export while the survivor
    /// re-exports.
    #[tokio::test]
    async fn mup_dual_direction_vrf_originates_and_reconciles_both_sts() {
        use crate::bgp::vrf_config::MupSrv6Direction;
        use crate::mup_c::session::MupSession;

        fn session(endpoint: &str, teid: u32) -> MupSession {
            MupSession {
                seid: 9,
                cp_seid: 0x2222,
                peer: "10.0.0.2:8805".parse().unwrap(),
                ue_ipv4: Some("192.0.2.5".parse().unwrap()),
                ue_ipv6: None,
                teid,
                endpoint: Some(endpoint.parse().unwrap()),
                core_teid: 0x9000,
                core_endpoint: Some("10.0.12.2".parse().unwrap()),
                network_instance: Some("internet".to_string()),
                qfi: Some(9),
            }
        }
        let both = || {
            vec![
                (MupSrv6Direction::Encapsulation, None),
                (MupSrv6Direction::Decapsulation, None),
            ]
        };
        fn recv_exports(
            rx: &mut tokio::sync::mpsc::UnboundedReceiver<BgpGlobalMsg>,
            n: usize,
        ) -> Vec<bgp_packet::MupPrefix> {
            let mut prefixes = Vec::new();
            for _ in 0..n {
                match rx.try_recv().expect("expected another MupExport") {
                    BgpGlobalMsg::MupExport { prefix, .. } => prefixes.push(prefix),
                    other => panic!("expected MupExport, got {other:?}"),
                }
            }
            assert!(rx.try_recv().is_err(), "no extra messages");
            prefixes
        }

        let (global_tx, mut global_rx) = unbounded_channel::<BgpGlobalMsg>();
        let ctx = test_ctx_for_vrf(13, "vrf-dual");
        let (_rib_tx, rib_rx) = mpsc::unbounded_channel();
        let (mut vrf, _inbox) = BgpVrf::new(
            "vrf-dual".to_string(),
            ctx,
            Ipv4Addr::UNSPECIFIED,
            65000,
            /* label */ 16,
            global_tx,
            rib_rx,
        );

        // Establishment: BOTH the T1ST and the T2ST export, nothing withdrawn.
        vrf.process_global_msg(BgpVrfMsg::MupOriginate {
            session: session("10.0.1.1", 0x100),
            bindings: both(),
        });
        let first = recv_exports(&mut global_rx, 2);
        assert!(
            first
                .iter()
                .any(|p| matches!(p, bgp_packet::MupPrefix::T1st { .. })),
            "dual-direction VRF exports the downlink T1ST"
        );
        assert!(
            first
                .iter()
                .any(|p| matches!(p, bgp_packet::MupPrefix::T2st { .. })),
            "dual-direction VRF exports the uplink T2ST"
        );
        assert_eq!(
            vrf.mup_originated.get(&9).map(Vec::len),
            Some(2),
            "both STs tracked under the one seid"
        );

        // Handover: the access tunnel moves, the core tunnel stays. Both
        // NLRI keys are unchanged (an ST1 keys on RD+Prefix alone), so both
        // re-export in place with NO withdraw — the old single-direction
        // bookkeeping would have withdrawn the sibling ST here.
        vrf.process_global_msg(BgpVrfMsg::MupOriginate {
            session: session("10.0.2.1", 0x200),
            bindings: both(),
        });
        recv_exports(&mut global_rx, 2);

        // Unbind st1 (the next dispatch carries only the st2 binding): the
        // T1ST is withdrawn explicitly, the T2ST re-exports.
        vrf.process_global_msg(BgpVrfMsg::MupOriginate {
            session: session("10.0.2.1", 0x200),
            bindings: vec![(MupSrv6Direction::Decapsulation, None)],
        });
        let mut saw_withdraw_t1 = false;
        let mut saw_export_t2 = false;
        while let Ok(msg) = global_rx.try_recv() {
            match msg {
                BgpGlobalMsg::WithdrawMupExport { prefix, .. } => {
                    assert!(matches!(prefix, bgp_packet::MupPrefix::T1st { .. }));
                    saw_withdraw_t1 = true;
                }
                BgpGlobalMsg::MupExport { prefix, .. } => {
                    assert!(matches!(prefix, bgp_packet::MupPrefix::T2st { .. }));
                    saw_export_t2 = true;
                }
                other => panic!("unexpected message {other:?}"),
            }
        }
        assert!(saw_withdraw_t1, "unbound st1's T1ST withdrawn");
        assert!(saw_export_t2, "surviving st2's T2ST re-exported");
        assert_eq!(
            vrf.mup_originated.get(&9).map(Vec::len),
            Some(1),
            "only the surviving direction stays tracked"
        );
    }

    /// Editing a per-VRF neighbor's inbound prefix-set on an already-
    /// established CE session must re-apply it to routes already stored
    /// in Adj-RIB-In (soft-in) without bouncing the session.
    ///
    /// Setup: a peer Established with IPv4 unicast negotiated and a v4
    /// route stored in Adj-RIB-In that the current inbound prefix-set
    /// (bound-but-unresolved ⇒ deny-all) rejects, so Loc-RIB is empty. A
    /// `PolicyRx::PrefixSet` then resolves the set to one that permits the
    /// route; `process_policy_msg` must replay Adj-RIB-In through the new
    /// policy so the route lands in the VRF Loc-RIB while the peer stays
    /// Established.
    #[tokio::test]
    async fn process_policy_msg_soft_in_reapplies_without_bouncing_session() {
        use crate::bgp::config::peer_policy_ident;
        use crate::bgp::peer::{Peer, State};
        use crate::bgp::policy::InOut;
        use crate::bgp::route::BgpRibType;
        use crate::bgp::shard::msg::{ShardMsg, ShardUpdateV4};
        use crate::policy::prefix::set::{PrefixSet, PrefixSetEntry};
        use crate::policy::{PolicyRx, PolicyType};
        use bgp_packet::{Afi, AfiSafi, BgpAttr, BgpNexthop, CapMultiProtocol, Ipv4Nlri, Safi};
        use std::net::IpAddr;

        let (global_tx, _global_rx) = unbounded_channel::<BgpGlobalMsg>();
        let ctx = test_ctx_for_vrf(50, "vrf-softin");
        let (_rib_tx, rib_rx) = mpsc::unbounded_channel();
        let (mut vrf, _inbox) = BgpVrf::new(
            "vrf-softin".to_string(),
            ctx,
            Ipv4Addr::UNSPECIFIED,
            65000,
            /* label */ 16,
            global_tx,
            rib_rx,
        );

        // An Established CE peer with IPv4 unicast negotiated.
        let addr: IpAddr = Ipv4Addr::new(10, 0, 0, 2).into();
        let v4u = AfiSafi::new(Afi::Ip, Safi::Unicast);
        let (peer_tx, _peer_rx) = mpsc::channel::<Message>(4);
        let peer_ctx = test_ctx_for_vrf(50, "vrf-softin");
        let mut peer = Peer::new(
            0,
            65000,
            Ipv4Addr::new(1, 1, 1, 1),
            65001,
            addr,
            None,
            peer_tx,
            peer_ctx,
        );
        peer.state = State::Established;
        {
            let key = CapMultiProtocol::new(&Afi::Ip, &Safi::Unicast);
            let entry = peer
                .cap_map
                .entries
                .get_mut(&key)
                .expect("v4 unicast family pre-seeded in CapAfiMap");
            entry.send = true;
            entry.recv = true;
        }
        // Inbound prefix-set bound by name but not yet resolved ⇒ the
        // filter path treats it as deny-all.
        peer.prefix_set_slot(v4u, InOut::Input).name = Some("ce-in".to_string());
        vrf.peers.insert(addr, peer);
        let peer_idx = vrf.peers.get(&addr).expect("peer inserted").ident;

        // Seed Adj-RIB-In with a v4 route the deny-all currently rejects
        // (decision = None ⇒ stored in Adj-RIB-In, kept out of Loc-RIB).
        let prefix: ipnet::Ipv4Net = "10.9.0.0/24".parse().unwrap();
        let attr = BgpAttr {
            nexthop: Some(BgpNexthop::Ipv4("10.0.0.2".parse().unwrap())),
            ..Default::default()
        };
        vrf.shard.handle(ShardMsg::UpdateV4(ShardUpdateV4 {
            ident: peer_idx,
            rd: None,
            nlri: Ipv4Nlri { id: 0, prefix },
            peer_router_id: Ipv4Addr::new(10, 0, 0, 2),
            typ: BgpRibType::EBGP,
            from_client: false,
            peer_addr: None,
            attr,
            label: None,
            nexthop: None,
            enhe_egress: None,
            stale: false,
            nexthop_reachable: true,
            igp_metric: 0,
            vrf_transit_only: false,
            decision: None,
            compute_policy: false,
            aspa: crate::rpki::AspaState::Unverified,
            signalled: None,
        }));
        assert_eq!(
            vrf.shard.adj_in(peer_idx).unwrap().v4.0.len(),
            1,
            "route stored in Adj-RIB-In"
        );
        assert!(
            vrf.shard.v4.0.is_empty(),
            "deny-all keeps the route out of Loc-RIB"
        );

        // The policy actor resolves the inbound prefix-set to one that
        // permits the stored route — the edit an operator makes on a live
        // session. `process_policy_msg` writes the slot and replays.
        let mut permit = PrefixSet::default();
        permit.insert(prefix.into(), PrefixSetEntry::default());
        vrf.process_policy_msg(PolicyRx::PrefixSet {
            name: "ce-in".to_string(),
            ident: peer_policy_ident(peer_idx, Some(v4u)),
            policy_type: PolicyType::PrefixSetIn,
            prefix_set: Some(permit),
        });

        // Soft-in replayed the stored route through the new policy: it now
        // wins in Loc-RIB, and the session was never bounced.
        assert_eq!(
            vrf.shard.v4.0.len(),
            1,
            "soft-in landed the previously-denied route in Loc-RIB"
        );
        assert!(
            vrf.peers
                .get(&addr)
                .expect("peer still present")
                .state
                .is_established(),
            "the CE session stayed Established across the policy edit"
        );
    }

    /// Editing an inbound prefix-set to **deny** a CE route that was
    /// previously accepted and exported to VPNv4 must withdraw the stale
    /// VPNv4 advertisement, not just drop it from the VRF Loc-RIB.
    ///
    /// The soft-in replay carries `vrf_export: Some(..)` (a real
    /// `VrfExporter`, matching the FSM `process_msg` path) so the deny
    /// branch's `route_ipv4_withdraw` fires `vrf_emit_withdraw`. With
    /// `None` the withdraw is suppressed and the remote PE keeps forwarding
    /// to a route the ingress PE no longer has.
    #[tokio::test]
    async fn soft_in_deny_edit_withdraws_vpnv4_export() {
        use crate::bgp::config::peer_policy_ident;
        use crate::bgp::peer::{Peer, State};
        use crate::bgp::policy::InOut;
        use crate::bgp::route::BgpRibType;
        use crate::bgp::shard::msg::{ShardMsg, ShardUpdateV4};
        use crate::policy::prefix::set::{PrefixSet, PrefixSetEntry};
        use crate::policy::{PolicyRx, PolicyType};
        use bgp_packet::{Afi, AfiSafi, BgpAttr, BgpNexthop, CapMultiProtocol, Ipv4Nlri, Safi};
        use std::net::IpAddr;

        let (global_tx, mut global_rx) = unbounded_channel::<BgpGlobalMsg>();
        let ctx = test_ctx_for_vrf(52, "vrf-deny");
        let (_rib_tx, rib_rx) = mpsc::unbounded_channel();
        let (mut vrf, _inbox) = BgpVrf::new(
            "vrf-deny".to_string(),
            ctx,
            Ipv4Addr::UNSPECIFIED,
            65000,
            /* label */ 18,
            global_tx,
            rib_rx,
        );

        let addr: IpAddr = Ipv4Addr::new(10, 0, 0, 2).into();
        let v4u = AfiSafi::new(Afi::Ip, Safi::Unicast);
        let (peer_tx, _peer_rx) = mpsc::channel::<Message>(4);
        let peer_ctx = test_ctx_for_vrf(52, "vrf-deny");
        let mut peer = Peer::new(
            0,
            65000,
            Ipv4Addr::new(1, 1, 1, 1),
            65001,
            addr,
            None,
            peer_tx,
            peer_ctx,
        );
        peer.state = State::Established;
        {
            let key = CapMultiProtocol::new(&Afi::Ip, &Safi::Unicast);
            let entry = peer
                .cap_map
                .entries
                .get_mut(&key)
                .expect("v4 unicast family pre-seeded in CapAfiMap");
            entry.send = true;
            entry.recv = true;
        }
        peer.prefix_set_slot(v4u, InOut::Input).name = Some("ce-in".to_string());
        vrf.peers.insert(addr, peer);
        let peer_idx = vrf.peers.get(&addr).expect("peer inserted").ident;

        let prefix: ipnet::Ipv4Net = "10.9.0.0/24".parse().unwrap();
        let attr = BgpAttr {
            nexthop: Some(BgpNexthop::Ipv4("10.0.0.2".parse().unwrap())),
            ..Default::default()
        };
        vrf.shard.handle(ShardMsg::UpdateV4(ShardUpdateV4 {
            ident: peer_idx,
            rd: None,
            nlri: Ipv4Nlri { id: 0, prefix },
            peer_router_id: Ipv4Addr::new(10, 0, 0, 2),
            typ: BgpRibType::EBGP,
            from_client: false,
            peer_addr: None,
            attr,
            label: None,
            nexthop: None,
            enhe_egress: None,
            stale: false,
            nexthop_reachable: true,
            igp_metric: 0,
            vrf_transit_only: false,
            decision: None,
            compute_policy: false,
            aspa: crate::rpki::AspaState::Unverified,
            signalled: None,
        }));

        // Resolve the inbound set to PERMIT so the route lands in Loc-RIB
        // (the accepted-and-exported starting state).
        let mut permit = PrefixSet::default();
        permit.insert(prefix.into(), PrefixSetEntry::default());
        vrf.process_policy_msg(PolicyRx::PrefixSet {
            name: "ce-in".to_string(),
            ident: peer_policy_ident(peer_idx, Some(v4u)),
            policy_type: PolicyType::PrefixSetIn,
            prefix_set: Some(permit),
        });
        assert_eq!(
            vrf.shard.v4.0.len(),
            1,
            "permit landed the route in Loc-RIB"
        );
        // Drain anything the accept replay emitted; we assert only on the
        // deny edit below.
        while global_rx.try_recv().is_ok() {}

        // Now the operator edits the set to DENY the route (resolved but
        // empty ⇒ nothing permitted).
        vrf.process_policy_msg(PolicyRx::PrefixSet {
            name: "ce-in".to_string(),
            ident: peer_policy_ident(peer_idx, Some(v4u)),
            policy_type: PolicyType::PrefixSetIn,
            prefix_set: Some(PrefixSet::default()),
        });
        assert!(
            vrf.shard.v4.0.is_empty(),
            "deny-on-edit removed the route from the VRF Loc-RIB"
        );

        // The soft-in deny must also withdraw the stale VPNv4 export.
        let mut saw_withdraw = false;
        while let Ok(msg) = global_rx.try_recv() {
            if let BgpGlobalMsg::WithdrawExport { prefix: p, .. } = msg
                && p == prefix
            {
                saw_withdraw = true;
            }
        }
        assert!(
            saw_withdraw,
            "deny-on-edit emitted a VPNv4 WithdrawExport for the dropped route"
        );

        // Permitted again, it is exported again.
        // (Its next hop is on no subnet here, so do not ask for it.)
        vrf.local_rib.vrf_nexthops = None;
        let mut permit = PrefixSet::default();
        permit.insert(prefix.into(), PrefixSetEntry::default());
        vrf.process_policy_msg(PolicyRx::PrefixSet {
            name: "ce-in".to_string(),
            ident: peer_policy_ident(peer_idx, Some(v4u)),
            policy_type: PolicyType::PrefixSetIn,
            prefix_set: Some(permit),
        });
        let mut saw_export = false;
        while let Ok(msg) = global_rx.try_recv() {
            saw_export |= matches!(msg, BgpGlobalMsg::Export { prefix: p, .. } if p == prefix);
        }
        assert!(saw_export, "permit-on-edit exports the route");
        assert!(
            vrf.peers
                .get(&addr)
                .expect("peer still present")
                .state
                .is_established(),
            "the CE session stayed Established across the deny edit"
        );
    }

    /// An outbound prefix-set that resolves **before** the session
    /// establishes must still rebuild the cached `out_policy` snapshot.
    /// `sync_ctx()` reads the snapshot at first advertise and nothing
    /// rebuilds it at establishment, so a pre-establishment resolution
    /// that returns early would silently advertise without the filter.
    #[tokio::test]
    async fn out_policy_resolves_before_establishment() {
        use crate::bgp::config::peer_policy_ident;
        use crate::bgp::peer::Peer;
        use crate::bgp::policy::InOut;
        use crate::policy::prefix::set::{PrefixSet, PrefixSetEntry};
        use crate::policy::{PolicyRx, PolicyType};
        use bgp_packet::{Afi, AfiSafi, Safi};
        use std::net::IpAddr;

        let (global_tx, _global_rx) = unbounded_channel::<BgpGlobalMsg>();
        let ctx = test_ctx_for_vrf(53, "vrf-outpre");
        let (_rib_tx, rib_rx) = mpsc::unbounded_channel();
        let (mut vrf, _inbox) = BgpVrf::new(
            "vrf-outpre".to_string(),
            ctx,
            Ipv4Addr::UNSPECIFIED,
            65000,
            /* label */ 19,
            global_tx,
            rib_rx,
        );

        // Peer NOT established.
        let addr: IpAddr = Ipv4Addr::new(10, 0, 0, 3).into();
        let v4u = AfiSafi::new(Afi::Ip, Safi::Unicast);
        let (peer_tx, _peer_rx) = mpsc::channel::<Message>(4);
        let peer_ctx = test_ctx_for_vrf(53, "vrf-outpre");
        let mut peer = Peer::new(
            0,
            65000,
            Ipv4Addr::new(1, 1, 1, 1),
            65001,
            addr,
            None,
            peer_tx,
            peer_ctx,
        );
        assert!(
            !peer.state.is_established(),
            "precondition: peer has not established yet"
        );
        peer.prefix_set_slot(v4u, InOut::Output).name = Some("ce-out".to_string());
        vrf.peers.insert(addr, peer);
        let peer_idx = vrf.peers.get(&addr).expect("peer inserted").ident;

        assert!(
            vrf.peers
                .get(&addr)
                .unwrap()
                .out_policy
                .prefix_set
                .prefix_set
                .is_none(),
            "precondition: cached out_policy has no resolved prefix-set yet"
        );

        // The outbound prefix-set resolves while the peer is still down.
        let mut permit = PrefixSet::default();
        let prefix: ipnet::Ipv4Net = "10.9.0.0/24".parse().unwrap();
        permit.insert(prefix.into(), PrefixSetEntry::default());
        vrf.process_policy_msg(PolicyRx::PrefixSet {
            name: "ce-out".to_string(),
            ident: peer_policy_ident(peer_idx, Some(v4u)),
            policy_type: PolicyType::PrefixSetOut,
            prefix_set: Some(permit),
        });

        // The cached snapshot was rebuilt even though the peer never came
        // up (finding 1) — otherwise egress ignores the filter.
        let peer = vrf.peers.get(&addr).expect("peer still present");
        assert_eq!(
            peer.out_policy.prefix_set.name.as_deref(),
            Some("ce-out"),
            "out_policy resolved the bound outbound prefix-set name"
        );
        assert!(
            peer.out_policy.prefix_set.prefix_set.is_some(),
            "out_policy snapshot rebuilt from the resolved set pre-establishment"
        );
    }

    /// Editing an outbound prefix-set on an established CE session must
    /// re-advertise (soft-out) without bouncing the session and without
    /// touching the VPNv4 export — soft-out only re-advertises to CE
    /// peers, so its `BgpTop` keeps `vrf_export: None`.
    #[tokio::test]
    async fn soft_out_reapply_keeps_session_without_vpnv4_export() {
        use crate::bgp::config::peer_policy_ident;
        use crate::bgp::peer::{Peer, State};
        use crate::bgp::policy::InOut;
        use crate::policy::prefix::set::{PrefixSet, PrefixSetEntry};
        use crate::policy::{PolicyRx, PolicyType};
        use bgp_packet::{Afi, AfiSafi, CapMultiProtocol, Safi};
        use std::net::IpAddr;

        let (global_tx, mut global_rx) = unbounded_channel::<BgpGlobalMsg>();
        let ctx = test_ctx_for_vrf(54, "vrf-softout");
        let (_rib_tx, rib_rx) = mpsc::unbounded_channel();
        let (mut vrf, _inbox) = BgpVrf::new(
            "vrf-softout".to_string(),
            ctx,
            Ipv4Addr::UNSPECIFIED,
            65000,
            /* label */ 20,
            global_tx,
            rib_rx,
        );

        let addr: IpAddr = Ipv4Addr::new(10, 0, 0, 4).into();
        let v4u = AfiSafi::new(Afi::Ip, Safi::Unicast);
        let (peer_tx, _peer_rx) = mpsc::channel::<Message>(4);
        let peer_ctx = test_ctx_for_vrf(54, "vrf-softout");
        let mut peer = Peer::new(
            0,
            65000,
            Ipv4Addr::new(1, 1, 1, 1),
            65001,
            addr,
            None,
            peer_tx,
            peer_ctx,
        );
        peer.state = State::Established;
        {
            let key = CapMultiProtocol::new(&Afi::Ip, &Safi::Unicast);
            let entry = peer
                .cap_map
                .entries
                .get_mut(&key)
                .expect("v4 unicast family pre-seeded in CapAfiMap");
            entry.send = true;
            entry.recv = true;
        }
        peer.prefix_set_slot(v4u, InOut::Output).name = Some("ce-out".to_string());
        vrf.peers.insert(addr, peer);
        let peer_idx = vrf.peers.get(&addr).expect("peer inserted").ident;

        // Resolve the outbound prefix-set → soft-out on the live session.
        let mut permit = PrefixSet::default();
        let prefix: ipnet::Ipv4Net = "10.9.0.0/24".parse().unwrap();
        permit.insert(prefix.into(), PrefixSetEntry::default());
        vrf.process_policy_msg(PolicyRx::PrefixSet {
            name: "ce-out".to_string(),
            ident: peer_policy_ident(peer_idx, Some(v4u)),
            policy_type: PolicyType::PrefixSetOut,
            prefix_set: Some(permit),
        });

        let peer = vrf.peers.get(&addr).expect("peer still present");
        assert!(
            peer.out_policy.prefix_set.prefix_set.is_some(),
            "soft-out rebuilt the cached outbound snapshot"
        );
        assert!(
            peer.state.is_established(),
            "the CE session stayed Established across the outbound edit"
        );
        assert!(
            global_rx.try_recv().is_err(),
            "soft-out must not touch the VPNv4 export (vrf_export stays None)"
        );
    }

    /// The keepalive and hold timers of a VRF CE peer must fire into
    /// the per-VRF priority lane (`ptx`), not the normal lane a CE
    /// ingest backlog occupies — the VRF mirror of the global
    /// `keepalive_and_hold_timers_fire_into_priority_channel`. The
    /// peer arrives through the real runtime `AddPeer` path, so this
    /// also exercises the `insert_started_peer` wiring end-to-end.
    #[tokio::test]
    async fn vrf_peer_timers_fire_into_priority_channel() {
        use crate::bgp::peer::Event;
        use crate::bgp::timer;
        use bgp_packet::{BGP_HEADER_LEN, BgpCap, BgpHeader, BgpType, OpenPacket};

        let (global_tx, _global_rx) = unbounded_channel::<BgpGlobalMsg>();
        let ctx = test_ctx_for_vrf(53, "vrf-liveness");
        let (_rib_tx, rib_rx) = mpsc::unbounded_channel();
        let (mut vrf, _inbox) = BgpVrf::new(
            "vrf-liveness".to_string(),
            ctx,
            Ipv4Addr::new(1, 1, 1, 1),
            65000,
            /* label */ 16,
            global_tx,
            rib_rx,
        );

        let a: std::net::IpAddr = "192.0.2.9".parse().unwrap();
        let (remote_as, config, knobs) = super::super::spawn::resolve_vrf_peer_config(
            &a,
            &crate::bgp::vrf_config::BgpVrfNeighborConfig {
                remote_as: Some(65001),
                ..Default::default()
            },
            &std::collections::BTreeMap::new(),
        )
        .expect("neighbor with remote-as resolves");
        vrf.process_global_msg(BgpVrfMsg::AddPeer {
            addr: a,
            remote_as,
            config: Box::new(config),
            knobs: Box::new(knobs),
            policy_refs: std::collections::BTreeMap::new(),
        });

        let _guard = {
            let peer = vrf.peers.get_mut(&a).expect("peer added at runtime");
            // `insert_started_peer` armed the idle-hold timer, which
            // fires `Event::Start` on the NORMAL lane by design; park
            // it so the final nothing-on-`rx` assert only sees the
            // liveness routing.
            peer.timer.idle_hold_timer = None;
            // Negotiate hold 3s / keepalive 1s via the real arming path
            // (`Timer` has whole-second granularity, so 1s keepalive is
            // the fastest a real fire can happen).
            let header = BgpHeader::new(BgpType::Open, BGP_HEADER_LEN + 10);
            let open = OpenPacket::new(
                header,
                65001,
                3,
                &Ipv4Addr::new(2, 2, 2, 2),
                BgpCap::default(),
            );
            timer::update_open_timers(peer, &open);
            // The guard re-arm variant must ride the same lane.
            timer::start_hold_timer_ms(peer, 10)
        };

        let deadline = Duration::from_secs(3);
        let ka = tokio::time::timeout(deadline, async {
            loop {
                if let Some(Message::Event(_, Event::KeepaliveTimerExpires)) = vrf.prx.recv().await
                {
                    return;
                }
            }
        })
        .await;
        assert!(ka.is_ok(), "keepalive timer must use the priority lane");
        let hold = tokio::time::timeout(deadline, async {
            loop {
                if let Some(Message::Event(_, Event::HoldTimerExpires)) = vrf.prx.recv().await {
                    return;
                }
            }
        })
        .await;
        assert!(hold.is_ok(), "hold-timer re-arm must use the priority lane");
        assert!(
            vrf.rx.try_recv().is_err(),
            "liveness timers must not land on the normal lane"
        );
    }

    /// Both production entry points — spawn-time materialize and the
    /// runtime `AddPeer` handler — build CE peers through the single
    /// `insert_started_peer` funnel, which must hand every peer the
    /// VRF task's priority-lane sender. A future path that bypasses it
    /// leaves `ptx` on its `Peer::new` default (a `tx` clone: the
    /// lanes collapse) and silently reintroduces timer starvation, so
    /// assert the wiring directly.
    #[tokio::test]
    async fn insert_started_peer_wires_priority_lane() {
        let (global_tx, _global_rx) = unbounded_channel::<BgpGlobalMsg>();
        let ctx = test_ctx_for_vrf(54, "vrf-ptx-wire");
        let (_rib_tx, rib_rx) = mpsc::unbounded_channel();
        let (mut vrf, _inbox) = BgpVrf::new(
            "vrf-ptx-wire".to_string(),
            ctx,
            Ipv4Addr::UNSPECIFIED,
            65000,
            /* label */ 16,
            global_tx,
            rib_rx,
        );

        let a: std::net::IpAddr = "192.0.2.10".parse().unwrap();
        let (remote_as, config, knobs) = super::super::spawn::resolve_vrf_peer_config(
            &a,
            &crate::bgp::vrf_config::BgpVrfNeighborConfig {
                remote_as: Some(65001),
                ..Default::default()
            },
            &std::collections::BTreeMap::new(),
        )
        .expect("neighbor with remote-as resolves");
        super::super::spawn::insert_started_peer(
            &mut vrf,
            &a,
            remote_as,
            config,
            &knobs,
            &std::collections::BTreeMap::new(),
        );

        let peer = vrf.peers.get(&a).expect("peer inserted");
        assert!(
            peer.ptx.same_channel(&vrf.ptx),
            "peer liveness timers must ride this VRF task's priority lane"
        );
        assert!(
            peer.tx.same_channel(&vrf.tx),
            "peer events must ride this VRF task's normal lane"
        );
        assert!(
            !peer.ptx.same_channel(&peer.tx),
            "the lanes must be distinct, not the Peer::new collapsed default"
        );
    }

    /// A VRF for the import tests, plus a transport that names where it
    /// came from (its gateway and label).
    fn import_test_vrf(name: &str, table_id: u32) -> BgpVrf {
        let (global_tx, _global_rx) = unbounded_channel::<BgpGlobalMsg>();
        let (_rib_tx, rib_rx) = mpsc::unbounded_channel();
        BgpVrf::new(
            name.to_string(),
            test_ctx_for_vrf(table_id, name),
            Ipv4Addr::new(192, 0, 2, 254),
            65000,
            /* label */ 16,
            global_tx,
            rib_rx,
        )
        .0
    }

    /// The transport the FIB install finds for `prefix`'s current winner.
    fn winner_transport_v4(
        vrf: &mut BgpVrf,
        prefix: ipnet::Ipv4Net,
    ) -> Option<Vec<crate::rib::nht::ResolvedNexthop>> {
        let winner = vrf.shard.select_best_path(prefix).into_iter().next();
        crate::bgp::route::vrf_winner_transport_v4(
            Some(&vrf.import_transport_v4),
            prefix,
            winner.as_ref(),
        )
        .map(|t| t.to_vec())
    }

    /// IPv6 twin of [`winner_transport_v4`].
    fn winner_transport_v6(
        vrf: &mut BgpVrf,
        prefix: ipnet::Ipv6Net,
    ) -> Option<Vec<crate::rib::nht::ResolvedNexthop>> {
        let winner = vrf.shard.select_best_path_v6(prefix).into_iter().next();
        crate::bgp::route::vrf_winner_transport_v6(
            Some(&vrf.import_transport_v6),
            prefix,
            winner.as_ref(),
        )
        .map(|t| t.to_vec())
    }

    pub(in crate::bgp::vrf) fn transport(
        gw: &str,
        label: u32,
    ) -> Vec<crate::rib::nht::ResolvedNexthop> {
        vec![crate::rib::nht::ResolvedNexthop {
            addr: gw.parse().unwrap(),
            ifindex: 2,
            labels: vec![label],
            segs: Vec::new(),
            seg_encap: None,
        }]
    }

    /// One origin RD can carry a prefix both as VPNv4 and as an EVPN Type-5
    /// (a zebra-rs PE exports both under its VRF's RD). They are two
    /// candidates, not one row the last import overwrites: withdrawing
    /// either leaves the other installed with its own transport, and on a
    /// full tie the EVPN copy wins whichever arrived first.
    #[tokio::test]
    async fn vpn_and_evpn_imports_of_one_rd_are_separate_candidates() {
        let rd: bgp_packet::RouteDistinguisher = "65001:100".parse().unwrap();
        let prefix: ipnet::Ipv4Net = "10.1.0.0/24".parse().unwrap();
        let vpn = transport("192.0.2.1", 1001);
        let evpn = transport("192.0.2.2", 1002);
        for (evpn_first, gone, kept, kept_transport) in [
            (false, ImportSource::Evpn, ImportSource::Vpn, &vpn),
            (true, ImportSource::Evpn, ImportSource::Vpn, &vpn),
            (false, ImportSource::Vpn, ImportSource::Evpn, &evpn),
            (true, ImportSource::Vpn, ImportSource::Evpn, &evpn),
        ] {
            let case = format!("evpn_first={evpn_first}, withdraw {gone:?}");
            let mut vrf = import_test_vrf("vrf-import-src", 52);
            let order = if evpn_first {
                [(ImportSource::Evpn, &evpn), (ImportSource::Vpn, &vpn)]
            } else {
                [(ImportSource::Vpn, &vpn), (ImportSource::Evpn, &evpn)]
            };
            for (source, t) in order {
                vrf.handle_import_v4(
                    rd,
                    source,
                    prefix,
                    bgp_packet::BgpAttr::new(),
                    100,
                    t,
                    false,
                );
            }
            assert_eq!(vrf.shard.v4.candidates(prefix).len(), 2, "{case}");
            assert_eq!(
                winner_transport_v4(&mut vrf, prefix).as_ref(),
                Some(&evpn),
                "{case}"
            );

            vrf.handle_withdraw_import(rd, gone, prefix);
            assert_eq!(vrf.shard.v4.candidates(prefix).len(), 1, "{case}");
            assert_eq!(
                winner_transport_v4(&mut vrf, prefix).as_ref(),
                Some(kept_transport),
                "{case}"
            );

            vrf.handle_withdraw_import(rd, kept, prefix);
            assert!(vrf.shard.select_best_path(prefix).is_empty(), "{case}");
            assert!(vrf.import_transport_v4.is_empty(), "{case}");
        }
    }

    /// IPv6 twin of
    /// [`vpn_and_evpn_imports_of_one_rd_are_separate_candidates`].
    #[tokio::test]
    async fn vpn_and_evpn_imports_of_one_rd_are_separate_candidates_v6() {
        let rd: bgp_packet::RouteDistinguisher = "65001:100".parse().unwrap();
        let prefix: ipnet::Ipv6Net = "2001:db8:1::/64".parse().unwrap();
        let vpn = transport("192.0.2.1", 1001);
        let evpn = transport("192.0.2.2", 1002);
        let mut vrf = import_test_vrf("vrf-import-src6", 53);
        vrf.handle_import_v6(
            rd,
            ImportSource::Vpn,
            prefix,
            bgp_packet::BgpAttr::new(),
            100,
            &vpn,
            false,
        );
        vrf.handle_import_v6(
            rd,
            ImportSource::Evpn,
            prefix,
            bgp_packet::BgpAttr::new(),
            100,
            &evpn,
            false,
        );
        assert_eq!(vrf.shard.v6.candidates(prefix).len(), 2);
        assert_eq!(winner_transport_v6(&mut vrf, prefix), Some(evpn));

        vrf.handle_withdraw_import_v6(rd, ImportSource::Evpn, prefix);
        assert_eq!(vrf.shard.v6.candidates(prefix).len(), 1);
        assert_eq!(winner_transport_v6(&mut vrf, prefix), Some(vpn));

        vrf.handle_withdraw_import_v6(rd, ImportSource::Vpn, prefix);
        assert!(vrf.shard.select_best_path_v6(prefix).is_empty());
        assert!(vrf.import_transport_v6.is_empty());
    }

    /// Two origin RDs keep two rows per source too (review finding #4):
    /// each (RD, source) gets its own candidate id, and
    /// `existing_import_id` returns the same one.
    #[tokio::test]
    async fn import_ids_are_distinct_per_rd_and_source() {
        let rd1: bgp_packet::RouteDistinguisher = "65001:100".parse().unwrap();
        let rd2: bgp_packet::RouteDistinguisher = "65002:100".parse().unwrap();
        let mut vrf = import_test_vrf("vrf-import-ids", 54);
        let ids = [
            (
                rd1,
                ImportSource::Vpn,
                vrf.import_id(rd1, ImportSource::Vpn),
            ),
            (
                rd2,
                ImportSource::Evpn,
                vrf.import_id(rd2, ImportSource::Evpn),
            ),
            (
                rd1,
                ImportSource::Evpn,
                vrf.import_id(rd1, ImportSource::Evpn),
            ),
            (
                rd2,
                ImportSource::Vpn,
                vrf.import_id(rd2, ImportSource::Vpn),
            ),
        ];
        let distinct: std::collections::BTreeSet<u32> = ids.iter().map(|&(_, _, id)| id).collect();
        assert_eq!(distinct.len(), 4);
        for (rd, source, id) in ids {
            assert!(id >= IMPORT_ID_BASE);
            assert_eq!(vrf.existing_import_id(rd, source), Some(id));
        }
        let rd3: bgp_packet::RouteDistinguisher = "65003:100".parse().unwrap();
        assert_eq!(vrf.existing_import_id(rd3, ImportSource::Vpn), None);
    }

    /// A VRF for the export tests, with the receiver of its messages to
    /// the global task.
    pub(in crate::bgp) fn export_test_vrf(
        name: &str,
        table_id: u32,
    ) -> (BgpVrf, UnboundedReceiver<BgpGlobalMsg>) {
        let (global_tx, global_rx) = unbounded_channel::<BgpGlobalMsg>();
        let (_rib_tx, rib_rx) = mpsc::unbounded_channel();
        let (vrf, _inbox) = BgpVrf::new(
            name.to_string(),
            test_ctx_for_vrf(table_id, name),
            Ipv4Addr::new(192, 0, 2, 254),
            65000,
            /* label */ 16,
            global_tx,
            rib_rx,
        );
        (vrf, global_rx)
    }

    /// What the VRF exported since the last call, as `(kind, prefix, MED,
    /// carries a route target)`.
    fn exports(
        rx: &mut UnboundedReceiver<BgpGlobalMsg>,
    ) -> Vec<(&'static str, String, Option<u32>, bool)> {
        let has_rt = |attr: &bgp_packet::BgpAttr| {
            attr.ecom
                .as_ref()
                .is_some_and(|ecom| ecom.0.iter().any(|v| v.low_type == 0x02))
        };
        let mut out = Vec::new();
        while let Ok(msg) = rx.try_recv() {
            match msg {
                BgpGlobalMsg::Export { prefix, attr, .. } => out.push((
                    "export",
                    prefix.to_string(),
                    attr.med.as_ref().map(|m| m.med),
                    has_rt(&attr),
                )),
                BgpGlobalMsg::ExportV6 { prefix, attr, .. } => out.push((
                    "export",
                    prefix.to_string(),
                    attr.med.as_ref().map(|m| m.med),
                    has_rt(&attr),
                )),
                BgpGlobalMsg::WithdrawExport { prefix, .. } => {
                    out.push(("withdraw", prefix.to_string(), None, false))
                }
                BgpGlobalMsg::WithdrawExportV6 { prefix, .. } => {
                    out.push(("withdraw", prefix.to_string(), None, false))
                }
                _ => {}
            }
        }
        out
    }

    /// An imported route as another PE sent it: MED 77 and the route
    /// target it matched on.
    fn imported_attr() -> bgp_packet::BgpAttr {
        let mut attr = bgp_packet::BgpAttr::new();
        attr.med = Some(bgp_packet::Med::new(77));
        attr.ecom = Some(bgp_packet::ExtCommunity::from([
            bgp_packet::ExtCommunityValue {
                high_type: 0x00,
                low_type: 0x02,
                val: [0xfd, 0xe9, 0x00, 0x00, 0x00, 0x64], // RT:65001:100
            },
        ]));
        attr
    }

    /// A VRF exports its own route for a prefix, never an imported one.
    /// When the own route goes and only another PE's route is left, the
    /// export is withdrawn, not replaced by that route under this VRF's
    /// RD; the import's own withdrawal then has nothing to undo. Before,
    /// the import was re-originated here and outlived its origin.
    #[tokio::test]
    async fn an_imported_survivor_is_not_re_exported() {
        let rd: bgp_packet::RouteDistinguisher = "65001:1".parse().unwrap();
        let prefix: ipnet::Ipv4Net = "10.5.0.0/24".parse().unwrap();
        let p = prefix.to_string();
        for redistributed in [false, true] {
            let case = if redistributed {
                "redistribute connected"
            } else {
                "network"
            };
            let (mut vrf, mut rx) = export_test_vrf("vrf-export-own", 55);
            let own_med = if redistributed {
                vrf.redist_inject_v4(crate::rib::RibType::Connected, prefix, 5);
                Some(5)
            } else {
                vrf.originate_self_network_v4(prefix);
                Some(0) // `BgpAttr::new`'s MED
            };
            assert_eq!(
                exports(&mut rx),
                vec![("export", p.clone(), own_med, false)],
                "{case}"
            );

            let t = transport("192.0.2.1", 1001);
            vrf.handle_import_v4(
                rd,
                ImportSource::Vpn,
                prefix,
                imported_attr(),
                100,
                &t,
                false,
            );
            assert_eq!(
                exports(&mut rx),
                vec![],
                "{case}: an import exports nothing"
            );

            if redistributed {
                vrf.redist_withdraw_v4(crate::rib::RibType::Connected, prefix);
            } else {
                vrf.withdraw_self_network_v4(prefix);
            }
            assert!(vrf.shard.select_best_path(prefix)[0].vrf_imported, "{case}");
            assert_eq!(
                exports(&mut rx),
                vec![("withdraw", p.clone(), None, false)],
                "{case}"
            );

            vrf.handle_withdraw_import(rd, ImportSource::Vpn, prefix);
            assert_eq!(exports(&mut rx), vec![], "{case}");
        }
    }

    /// IPv6 twin of [`an_imported_survivor_is_not_re_exported`].
    #[tokio::test]
    async fn an_imported_survivor_is_not_re_exported_v6() {
        let rd: bgp_packet::RouteDistinguisher = "65001:1".parse().unwrap();
        let prefix: ipnet::Ipv6Net = "2001:db8:5::/64".parse().unwrap();
        let p = prefix.to_string();
        let (mut vrf, mut rx) = export_test_vrf("vrf-export-own6", 56);
        vrf.originate_self_network_v6(prefix);
        assert_eq!(
            exports(&mut rx),
            vec![("export", p.clone(), Some(0), false)]
        );

        let t = transport("192.0.2.1", 1001);
        vrf.handle_import_v6(
            rd,
            ImportSource::Vpn,
            prefix,
            imported_attr(),
            100,
            &t,
            false,
        );
        assert_eq!(exports(&mut rx), vec![]);

        vrf.withdraw_self_network_v6(prefix);
        assert!(vrf.shard.select_best_path_v6(prefix)[0].vrf_imported);
        assert_eq!(exports(&mut rx), vec![("withdraw", p.clone(), None, false)]);

        vrf.handle_withdraw_import_v6(rd, ImportSource::Vpn, prefix);
        assert_eq!(exports(&mut rx), vec![]);
    }

    /// An `inter-as-hybrid` VRF re-exports what it imports (Inter-AS
    /// Option AB), so an imported survivor is exported — without the route
    /// targets it matched on, as the hybrid import path sends it.
    #[tokio::test]
    async fn a_hybrid_vrf_re_exports_an_imported_survivor() {
        let rd: bgp_packet::RouteDistinguisher = "65001:1".parse().unwrap();
        let prefix: ipnet::Ipv4Net = "10.5.0.0/24".parse().unwrap();
        let p = prefix.to_string();
        let (mut vrf, mut rx) = export_test_vrf("vrf-export-hybrid", 57);
        vrf.reexport.inter_as_hybrid = true;
        vrf.originate_self_network_v4(prefix);
        let t = transport("192.0.2.1", 1001);
        vrf.handle_import_v4(
            rd,
            ImportSource::Vpn,
            prefix,
            imported_attr(),
            100,
            &t,
            false,
        );
        exports(&mut rx);

        vrf.withdraw_self_network_v4(prefix);
        assert_eq!(
            exports(&mut rx),
            vec![("export", p.clone(), Some(77), false)]
        );
    }

    // ---- `update-source <interface>` on a per-VRF neighbor -----------------

    /// A VRF task with one CE neighbor 192.0.2.1 (eBGP) whose resolved
    /// knobs say `update-source ce-lo`, and a BFD client to observe.
    fn vrf_with_source_ce_lo(
        table_id: u32,
        bfd: bool,
    ) -> (
        BgpVrf,
        std::net::IpAddr,
        mpsc::UnboundedReceiver<crate::bfd::inst::ClientReq>,
    ) {
        use crate::bgp::update_source::UpdateSource;
        let (global_tx, _global_rx) = unbounded_channel::<BgpGlobalMsg>();
        let ctx = test_ctx_for_vrf(table_id, "vrf-src");
        let (_rib_tx, rib_rx) = mpsc::unbounded_channel();
        let (mut vrf, _inbox) = BgpVrf::new(
            "vrf-src".to_string(),
            ctx,
            Ipv4Addr::UNSPECIFIED,
            65000,
            /* label */ 16,
            global_tx,
            rib_rx,
        );
        let (bfd_tx, bfd_rx) = mpsc::unbounded_channel();
        vrf.set_bfd_client(Some(bfd_tx));

        let a: std::net::IpAddr = "192.0.2.1".parse().unwrap();
        let mut n = crate::bgp::vrf_config::BgpVrfNeighborConfig {
            remote_as: Some(65001),
            ..Default::default()
        };
        n.config.knobs_explicit.update_source = Some(UpdateSource::Interface("ce-lo".to_string()));
        n.config.bfd.enable = bfd.then_some(true);
        let (ra, cfg, knobs) = super::super::spawn::resolve_vrf_peer_config(
            &a,
            &n,
            &std::collections::BTreeMap::new(),
        )
        .unwrap();
        vrf.process_global_msg(BgpVrfMsg::AddPeer {
            addr: a,
            remote_as: ra,
            config: Box::new(cfg),
            knobs: Box::new(knobs),
            policy_refs: std::collections::BTreeMap::new(),
        });
        (vrf, a, bfd_rx)
    }

    fn vrf_link(index: u32, name: &str) -> crate::rib::api::RibRx {
        crate::rib::api::RibRx::LinkAdd(crate::bgp::update_source::test_link(index, name))
    }

    fn vrf_addr(net: &str, ifindex: u32) -> crate::rib::link::LinkAddr {
        crate::rib::link::LinkAddr {
            addr: net.parse().unwrap(),
            ifindex,
            fib: true,
            ..Default::default()
        }
    }

    /// (effective address, interface) of the neighbor's source.
    fn vrf_source_of(
        vrf: &BgpVrf,
        a: &std::net::IpAddr,
    ) -> (Option<std::net::IpAddr>, Option<String>) {
        let transport = &vrf.peers.get(a).unwrap().config.transport;
        (transport.update_source, transport.update_source_if.clone())
    }

    /// A per-VRF neighbor's `update-source <interface>` follows the
    /// interface as the RIB reports this VRF's links and addresses: no
    /// source, and no dial, until the interface gives an address; the
    /// address then; none again when it goes.
    #[tokio::test]
    async fn vrf_update_source_interface_follows_the_vrf_interface() {
        use crate::rib::api::RibRx;
        let (mut vrf, a, _bfd_rx) = vrf_with_source_ce_lo(21, false);
        let named = |source: Option<&str>| {
            (
                source.map(|s| s.parse().unwrap()),
                Some("ce-lo".to_string()),
            )
        };

        // Added before the RIB said anything of the VRF's interfaces.
        assert_eq!(vrf_source_of(&vrf, &a), named(None));
        assert!(vrf.peers.get(&a).unwrap().update_source_pending());

        vrf.process_rib_msg(vrf_link(7, "ce-lo"));
        assert_eq!(vrf_source_of(&vrf, &a), named(None));
        // Another interface's address, and one of the other family.
        vrf.process_rib_msg(vrf_link(8, "ce1"));
        vrf.process_rib_msg(RibRx::AddrAdd(vrf_addr("192.0.2.2/30", 8)));
        vrf.process_rib_msg(RibRx::AddrAdd(vrf_addr("2001:db8::7/128", 7)));
        assert_eq!(vrf_source_of(&vrf, &a), named(None));

        vrf.process_rib_msg(RibRx::AddrAdd(vrf_addr("10.255.0.1/32", 7)));
        assert_eq!(vrf_source_of(&vrf, &a), named(Some("10.255.0.1")));
        assert!(!vrf.peers.get(&a).unwrap().update_source_pending());

        vrf.process_rib_msg(RibRx::AddrDel(vrf_addr("10.255.0.1/32", 7)));
        assert_eq!(vrf_source_of(&vrf, &a), named(None));
        vrf.process_rib_msg(RibRx::AddrAdd(vrf_addr("10.255.0.3/32", 7)));
        assert_eq!(vrf_source_of(&vrf, &a), named(Some("10.255.0.3")));

        // The interface leaves the VRF (or is deleted).
        vrf.process_rib_msg(RibRx::LinkDel(7));
        assert_eq!(vrf_source_of(&vrf, &a), named(None));
    }

    /// A neighbor added when the interface is already known is resolved
    /// as it is added, and a reconfigure — which swaps the whole config
    /// and puts the statement back as a name — resolves it again.
    #[tokio::test]
    async fn vrf_update_source_interface_resolves_at_add_and_reconfigure() {
        use crate::bgp::update_source::UpdateSource;
        use crate::rib::api::RibRx;
        let (mut vrf, _a, _bfd_rx) = vrf_with_source_ce_lo(22, false);
        vrf.process_rib_msg(vrf_link(7, "ce-lo"));
        vrf.process_rib_msg(RibRx::AddrAdd(vrf_addr("10.255.0.1/32", 7)));
        vrf.process_rib_msg(vrf_link(9, "ce-lo2"));
        vrf.process_rib_msg(RibRx::AddrAdd(vrf_addr("10.255.0.9/32", 9)));

        // A second neighbor, added now.
        let b: std::net::IpAddr = "192.0.2.5".parse().unwrap();
        let neighbor = |ifname: &str, hold: u16| {
            let mut n = crate::bgp::vrf_config::BgpVrfNeighborConfig {
                remote_as: Some(65001),
                ..Default::default()
            };
            n.config.knobs_explicit.update_source =
                Some(UpdateSource::Interface(ifname.to_string()));
            n.config.timer.hold_time = Some(hold);
            super::super::spawn::resolve_vrf_peer_config(&b, &n, &std::collections::BTreeMap::new())
                .unwrap()
        };
        let (ra, cfg, knobs) = neighbor("ce-lo", 90);
        vrf.process_global_msg(BgpVrfMsg::AddPeer {
            addr: b,
            remote_as: ra,
            config: Box::new(cfg),
            knobs: Box::new(knobs),
            policy_refs: std::collections::BTreeMap::new(),
        });
        assert_eq!(
            vrf_source_of(&vrf, &b),
            (
                Some("10.255.0.1".parse().unwrap()),
                Some("ce-lo".to_string())
            )
        );

        // An unrelated knob changes: the source is the same again.
        let (ra, cfg, knobs) = neighbor("ce-lo", 30);
        vrf.process_global_msg(BgpVrfMsg::ReconfigurePeer {
            addr: b,
            remote_as: ra,
            config: Box::new(cfg),
            knobs: Box::new(knobs),
            policy_refs: std::collections::BTreeMap::new(),
        });
        assert_eq!(
            vrf_source_of(&vrf, &b),
            (
                Some("10.255.0.1".parse().unwrap()),
                Some("ce-lo".to_string())
            )
        );

        // The statement names another interface.
        let (ra, cfg, knobs) = neighbor("ce-lo2", 30);
        vrf.process_global_msg(BgpVrfMsg::ReconfigurePeer {
            addr: b,
            remote_as: ra,
            config: Box::new(cfg),
            knobs: Box::new(knobs),
            policy_refs: std::collections::BTreeMap::new(),
        });
        assert_eq!(
            vrf_source_of(&vrf, &b),
            (
                Some("10.255.0.9".parse().unwrap()),
                Some("ce-lo2".to_string())
            )
        );
    }

    /// A name a per-VRF neighbor inherits from a neighbor-group is read
    /// in the neighbor's own VRF, as its own statement is.
    #[tokio::test]
    async fn vrf_update_source_interface_inherited_from_a_group() {
        use crate::bgp::neighbor_group::NeighborGroup;
        use crate::bgp::update_source::UpdateSource;
        use crate::rib::api::RibRx;
        let (mut vrf, _a, _bfd_rx) = vrf_with_source_ce_lo(25, false);
        vrf.process_rib_msg(vrf_link(7, "ce-lo"));
        vrf.process_rib_msg(RibRx::AddrAdd(vrf_addr("10.255.0.1/32", 7)));

        let mut group = NeighborGroup {
            remote_as: Some(65001),
            ..Default::default()
        };
        group.knobs.update_source = Some(UpdateSource::Interface("ce-lo".to_string()));
        let groups = std::collections::BTreeMap::from([("CE".to_string(), group)]);

        let b: std::net::IpAddr = "192.0.2.5".parse().unwrap();
        let mut n = crate::bgp::vrf_config::BgpVrfNeighborConfig::default();
        n.config.neighbor_group = Some("CE".to_string());
        let (ra, cfg, knobs) = super::super::spawn::resolve_vrf_peer_config(&b, &n, &groups)
            .expect("the group gives the remote-as");
        vrf.process_global_msg(BgpVrfMsg::AddPeer {
            addr: b,
            remote_as: ra,
            config: Box::new(cfg),
            knobs: Box::new(knobs),
            policy_refs: std::collections::BTreeMap::new(),
        });
        assert_eq!(
            vrf_source_of(&vrf, &b),
            (
                Some("10.255.0.1".parse().unwrap()),
                Some("ce-lo".to_string())
            )
        );
    }

    /// A held per-VRF neighbor is started the moment the interface gives
    /// its address.
    #[tokio::test]
    async fn vrf_update_source_interface_address_starts_a_held_neighbor() {
        use crate::bgp::peer::{Event, State};
        use crate::rib::api::RibRx;
        let (mut vrf, a, _bfd_rx) = vrf_with_source_ce_lo(23, false);
        vrf.process_rib_msg(vrf_link(7, "ce-lo"));
        let peer = vrf.peers.get_mut(&a).unwrap();
        peer.state = State::Active;
        let ident = peer.ident;
        while vrf.rx.try_recv().is_ok() {}

        vrf.process_rib_msg(RibRx::AddrAdd(vrf_addr("10.255.0.1/32", 7)));
        let started: Vec<usize> = std::iter::from_fn(|| vrf.rx.try_recv().ok())
            .filter_map(|msg| match msg {
                Message::Event(i, Event::Start) => Some(i),
                _ => None,
            })
            .collect();
        assert_eq!(started, vec![ident]);
    }

    /// A key that changes under a session the VRF holds is one request
    /// to BFD, which works out what it takes. Here the interface gives
    /// another source address: that is another session, and BFD replaces
    /// it. (A change of interface alone it moves in place.)
    #[tokio::test]
    async fn vrf_bfd_key_change_is_one_request() {
        use crate::bfd::inst::ClientReq;
        use crate::rib::api::RibRx;
        let (mut vrf, a, mut bfd_rx) = vrf_with_source_ce_lo(25, true);
        vrf.process_rib_msg(vrf_link(7, "ce-lo"));
        vrf.process_rib_msg(RibRx::AddrAdd(vrf_addr("10.255.0.3/32", 7)));
        let first = match bfd_rx
            .try_recv()
            .expect("subscribe from the interface address")
        {
            ClientReq::Subscribe { key, .. } => key,
            other => panic!("expected Subscribe, got {other:?}"),
        };
        assert_eq!(
            first.local,
            "10.255.0.3".parse::<std::net::IpAddr>().unwrap()
        );

        // A lower address on the interface is the one it gives now.
        vrf.process_rib_msg(RibRx::AddrAdd(vrf_addr("10.255.0.1/32", 7)));

        match bfd_rx.try_recv().expect("the re-key") {
            ClientReq::Rekey { old, new, .. } => {
                assert_eq!(old, first);
                assert_eq!(new.local, "10.255.0.1".parse::<std::net::IpAddr>().unwrap());
                assert_eq!(new.remote, a);
                assert!(!old.differs_only_by_interface(&new));
            }
            other => panic!("expected Rekey, got {other:?}"),
        }
        assert!(bfd_rx.try_recv().is_err(), "one request, nothing more");
    }

    // ---- the interface of a per-VRF neighbor's BFD session -----------------

    /// A VRF task with no neighbor yet, and a BFD client to observe.
    fn vrf_for_bfd(
        table_id: u32,
        name: &str,
    ) -> (BgpVrf, mpsc::UnboundedReceiver<crate::bfd::inst::ClientReq>) {
        let (global_tx, _global_rx) = unbounded_channel::<BgpGlobalMsg>();
        let ctx = test_ctx_for_vrf(table_id, name);
        let (_rib_tx, rib_rx) = mpsc::unbounded_channel();
        let (mut vrf, _inbox) = BgpVrf::new(
            name.to_string(),
            ctx,
            Ipv4Addr::UNSPECIFIED,
            65000,
            /* label */ 16,
            global_tx,
            rib_rx,
        );
        let (bfd_tx, bfd_rx) = mpsc::unbounded_channel();
        vrf.set_bfd_client(Some(bfd_tx));
        (vrf, bfd_rx)
    }

    /// Add CE neighbor `ce` (eBGP) with `bfd enabled true`.
    fn add_bfd_ce(vrf: &mut BgpVrf, ce: &str) -> std::net::IpAddr {
        let a: std::net::IpAddr = ce.parse().unwrap();
        let mut n = crate::bgp::vrf_config::BgpVrfNeighborConfig {
            remote_as: Some(65001),
            ..Default::default()
        };
        n.config.bfd.enable = Some(true);
        let (ra, cfg, knobs) = super::super::spawn::resolve_vrf_peer_config(
            &a,
            &n,
            &std::collections::BTreeMap::new(),
        )
        .unwrap();
        vrf.process_global_msg(BgpVrfMsg::AddPeer {
            addr: a,
            remote_as: ra,
            config: Box::new(cfg),
            knobs: Box::new(knobs),
            policy_refs: std::collections::BTreeMap::new(),
        });
        a
    }

    /// The one request the VRF has sent BFD, as `(old key, new key)`:
    /// a `Subscribe` has no old key.
    fn bfd_request(
        bfd_rx: &mut mpsc::UnboundedReceiver<crate::bfd::inst::ClientReq>,
    ) -> (
        Option<crate::bfd::session::SessionKey>,
        crate::bfd::session::SessionKey,
    ) {
        use crate::bfd::inst::ClientReq;
        let request = match bfd_rx.try_recv().expect("a request to BFD") {
            ClientReq::Subscribe { key, .. } => (None, key),
            ClientReq::Rekey { old, new, .. } => (Some(old), new),
            other => panic!("expected Subscribe or Rekey, got {other:?}"),
        };
        assert!(bfd_rx.try_recv().is_err(), "one request, nothing more");
        request
    }

    /// A CE's BFD session is asked for on the interface the CE is
    /// connected on. Sent from a socket that is in no VRF, a packet
    /// with no interface would be routed by the default table, where
    /// the CE is not: the session never came up.
    #[tokio::test]
    async fn vrf_bfd_is_on_the_interface_the_ce_is_connected_on() {
        use crate::rib::api::RibRx;
        let (mut vrf, mut bfd_rx) = vrf_for_bfd(26, "vrf-bfd");
        vrf.process_rib_msg(vrf_link(9, "ce1"));
        vrf.process_rib_msg(RibRx::AddrAdd(vrf_addr("192.0.2.1/30", 9)));
        assert!(bfd_rx.try_recv().is_err(), "no neighbor yet");

        let ce = add_bfd_ce(&mut vrf, "192.0.2.2");

        let (old, key) = bfd_request(&mut bfd_rx);
        assert_eq!(old, None);
        assert_eq!(key.remote, ce);
        assert!(key.local.is_unspecified());
        assert!(!key.multihop);
        assert_eq!(key.ifindex, 9);
    }

    /// A neighbor configured before the RIB reported its interface has
    /// a session on none. The address event gives it the interface, and
    /// only that changes: BFD moves the session in place. An event that
    /// changes nothing for the neighbor sends nothing.
    #[tokio::test]
    async fn vrf_bfd_follows_the_ces_interface() {
        use crate::rib::api::RibRx;
        let (mut vrf, mut bfd_rx) = vrf_for_bfd(27, "vrf-bfd");
        add_bfd_ce(&mut vrf, "192.0.2.2");
        let (_, first) = bfd_request(&mut bfd_rx);
        assert_eq!(first.ifindex, 0);

        vrf.process_rib_msg(vrf_link(9, "ce1"));
        assert!(bfd_rx.try_recv().is_err(), "a link without an address");
        vrf.process_rib_msg(RibRx::AddrAdd(vrf_addr("192.0.2.1/30", 9)));
        let (old, on_link) = bfd_request(&mut bfd_rx);
        assert_eq!(old, Some(first));
        assert!(first.differs_only_by_interface(&on_link));
        assert_eq!(on_link.ifindex, 9);

        // Another interface of the VRF, another network.
        vrf.process_rib_msg(vrf_link(11, "ce2"));
        vrf.process_rib_msg(RibRx::AddrAdd(vrf_addr("198.51.100.1/30", 11)));
        assert!(bfd_rx.try_recv().is_err(), "nothing changed for the CE");

        // The CE's network moves to that interface.
        vrf.process_rib_msg(RibRx::AddrAdd(vrf_addr("192.0.2.1/30", 11)));
        let (old, moved) = bfd_request(&mut bfd_rx);
        assert_eq!(old, Some(on_link));
        assert_eq!(moved.ifindex, 11);

        // That interface leaves the VRF: the network is still on the
        // first one.
        vrf.process_rib_msg(RibRx::LinkDel(11));
        let (old, back) = bfd_request(&mut bfd_rx);
        assert_eq!(old, Some(moved));
        assert_eq!(back, on_link);

        // And the address goes from the first: on no interface again.
        vrf.process_rib_msg(RibRx::AddrDel(vrf_addr("192.0.2.1/30", 9)));
        let (old, none) = bfd_request(&mut bfd_rx);
        assert_eq!(old, Some(on_link));
        assert_eq!(none, first);
    }

    /// An IPv6 CE as well: it had no interface in any case before.
    #[tokio::test]
    async fn vrf_bfd_of_an_ipv6_ce_is_on_its_interface() {
        use crate::rib::api::RibRx;
        let (mut vrf, mut bfd_rx) = vrf_for_bfd(28, "vrf-bfd");
        vrf.process_rib_msg(vrf_link(9, "ce1"));
        vrf.process_rib_msg(RibRx::AddrAdd(vrf_addr("2001:db8:1::1/64", 9)));
        // Every interface has a link-local in fe80::/64, which names none.
        vrf.process_rib_msg(RibRx::AddrAdd(vrf_addr("fe80::1/64", 9)));

        let ce = add_bfd_ce(&mut vrf, "2001:db8:1::2");

        let (_, key) = bfd_request(&mut bfd_rx);
        assert_eq!(key.remote, ce);
        assert_eq!(key.ifindex, 9);
    }

    /// Two VRFs with one subnet, and a CE of one address in each: a BFD
    /// session each, told apart by the interface alone. With no
    /// interface both asked for the same session.
    #[tokio::test]
    async fn two_vrfs_with_one_subnet_have_a_bfd_session_each() {
        use crate::rib::api::RibRx;
        let mut keys = Vec::new();
        for (table_id, name, ifindex, ifname) in [(29, "vrf-a", 9, "ce1"), (30, "vrf-b", 11, "ce2")]
        {
            let (mut vrf, mut bfd_rx) = vrf_for_bfd(table_id, name);
            vrf.process_rib_msg(vrf_link(ifindex, ifname));
            vrf.process_rib_msg(RibRx::AddrAdd(vrf_addr("192.0.2.1/30", ifindex)));
            add_bfd_ce(&mut vrf, "192.0.2.2");
            keys.push(bfd_request(&mut bfd_rx).1);
        }
        assert_ne!(keys[0], keys[1]);
        assert!(keys[0].differs_only_by_interface(&keys[1]));
        assert_eq!((keys[0].ifindex, keys[1].ifindex), (9, 11));
    }

    /// Reconciling a session that is as asked sends BFD nothing: it is
    /// done for every neighbor at each link and address event. New
    /// parameters for the same session are still sent.
    #[tokio::test]
    async fn vrf_bfd_reconcile_sends_only_a_change() {
        use crate::bfd::inst::ClientReq;
        use crate::bfd::session::EchoMode;
        let (mut vrf, mut bfd_rx) = vrf_for_bfd(31, "vrf-bfd");
        let ce = add_bfd_ce(&mut vrf, "192.0.2.2");
        let (_, key) = bfd_request(&mut bfd_rx);
        let ident = vrf.peers.get(&ce).unwrap().ident;

        vrf.bfd_reconcile(ident);
        assert!(bfd_rx.try_recv().is_err(), "nothing changed");

        vrf.peers.get_mut(&ce).unwrap().config.bfd.echo_mode = Some(EchoMode::Transmit);
        vrf.bfd_reconcile(ident);
        match bfd_rx.try_recv().expect("the new parameters") {
            ClientReq::Subscribe {
                key: again, params, ..
            } => {
                assert_eq!(again, key);
                assert_eq!(params.echo_mode, EchoMode::Transmit);
            }
            other => panic!("expected Subscribe, got {other:?}"),
        }
        assert!(bfd_rx.try_recv().is_err());
    }

    // ---- the interface a session names when it comes up --------------------

    /// The CE's dial completes on a connection sourced from `local`, a
    /// loopback address standing for an interface address of the VRF.
    /// Through `process_msg`, as in a running task: the peer is in
    /// OpenSent. Returns the far end to hold.
    async fn vrf_dial_completes(
        vrf: &mut BgpVrf,
        ce: std::net::IpAddr,
        local: &str,
    ) -> tokio::net::TcpStream {
        use crate::bgp::peer::{Event, State};
        let listener = tokio::net::TcpListener::bind((local, 0)).await.unwrap();
        let far = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (near, _) = listener.accept().await.unwrap();
        let peer = vrf.peers.get_mut(&ce).unwrap();
        peer.state = State::Connect;
        let ident = peer.ident;
        vrf.process_msg(Message::Event(ident, Event::Connected(near)));
        let peer = vrf.peers.get(&ce).unwrap();
        assert_eq!(peer.state, State::OpenSent);
        assert_eq!(
            peer.param.local_addr.map(|a| a.ip()),
            Some(local.parse().unwrap()),
        );
        far
    }

    /// The CE's OPEN and KEEPALIVE arrive on the connection that is in
    /// OpenSent: the session establishes, through `process_msg`.
    fn vrf_session_establishes(vrf: &mut BgpVrf, ce: std::net::IpAddr) {
        use crate::bgp::peer::{Event, State};
        use bgp_packet::{BGP_HEADER_LEN, BgpCap, BgpHeader, BgpType, OpenPacket};
        let peer = vrf.peers.get(&ce).unwrap();
        let (ident, conn) = (peer.ident, peer.primary_conn_id.unwrap());
        let header = BgpHeader::new(BgpType::Open, BGP_HEADER_LEN + 10);
        let open = OpenPacket::new(
            header,
            65001,
            180,
            &Ipv4Addr::new(2, 2, 2, 2),
            BgpCap::default(),
        );
        vrf.process_msg(Message::Event(ident, Event::BGPOpen(conn, open)));
        assert_eq!(vrf.peers.get(&ce).unwrap().state, State::OpenConfirm);
        vrf.process_msg(Message::Event(ident, Event::KeepAliveMsg(conn)));
        assert_eq!(vrf.peers.get(&ce).unwrap().state, State::Established);
    }

    /// A CE on no connected network of the VRF: its loopback, reached by
    /// a static route. No subnet names its interface, and the BFD
    /// session is asked for on none, where in a VRF it cannot send. The
    /// BGP session to it is sourced from the interface it leaves on, and
    /// once it is up that names the link: BFD moves the session there in
    /// place. A connection that has not established names nothing.
    #[tokio::test]
    async fn vrf_bfd_of_a_ce_on_no_connected_network_follows_the_session() {
        use crate::rib::api::RibRx;
        let (mut vrf, mut bfd_rx) = vrf_for_bfd(33, "vrf-bfd");
        vrf.process_rib_msg(vrf_link(9, "ce1"));
        vrf.process_rib_msg(RibRx::AddrAdd(vrf_addr("127.0.0.9/32", 9)));
        let ce = add_bfd_ce(&mut vrf, "10.255.0.2");
        let (_, first) = bfd_request(&mut bfd_rx);
        assert_eq!(first.ifindex, 0, "no subnet covers the CE");

        let _far = vrf_dial_completes(&mut vrf, ce, "127.0.0.9").await;
        assert!(bfd_rx.try_recv().is_err(), "not established yet");

        vrf_session_establishes(&mut vrf, ce);
        let (old, on_link) = bfd_request(&mut bfd_rx);
        assert_eq!(old, Some(first));
        assert!(first.differs_only_by_interface(&on_link));
        assert_eq!(on_link.ifindex, 9);
        assert!(
            vrf.peers.get(&ce).unwrap().session_local_routed,
            "dialed, with no update-source: the kernel chose the address",
        );
    }

    /// The interface stays the session's when the session ends: a BFD
    /// session that moved off it then would have nowhere to send from
    /// until the next one is up. A session that comes up from another
    /// interface moves it, and the interface's address going takes it
    /// away.
    #[tokio::test]
    async fn vrf_bfd_keeps_the_interface_of_the_last_session() {
        use crate::bgp::peer::Event;
        use crate::rib::api::RibRx;
        let (mut vrf, mut bfd_rx) = vrf_for_bfd(34, "vrf-bfd");
        vrf.process_rib_msg(vrf_link(9, "ce1"));
        vrf.process_rib_msg(RibRx::AddrAdd(vrf_addr("127.0.0.9/32", 9)));
        vrf.process_rib_msg(vrf_link(11, "ce2"));
        vrf.process_rib_msg(RibRx::AddrAdd(vrf_addr("127.0.0.11/32", 11)));
        let ce = add_bfd_ce(&mut vrf, "10.255.0.2");
        let (_, first) = bfd_request(&mut bfd_rx);
        let ident = vrf.peers.get(&ce).unwrap().ident;

        let _far = vrf_dial_completes(&mut vrf, ce, "127.0.0.9").await;
        vrf_session_establishes(&mut vrf, ce);
        let (_, on_ce1) = bfd_request(&mut bfd_rx);
        assert_eq!(on_ce1.ifindex, 9);

        vrf.process_msg(Message::Event(ident, Event::Stop));
        assert!(!vrf.peers.get(&ce).unwrap().state.is_established());
        assert!(bfd_rx.try_recv().is_err(), "the session ended: no move");

        let _far = vrf_dial_completes(&mut vrf, ce, "127.0.0.11").await;
        assert!(bfd_rx.try_recv().is_err(), "not established yet");
        vrf_session_establishes(&mut vrf, ce);
        let (old, on_ce2) = bfd_request(&mut bfd_rx);
        assert_eq!(old, Some(on_ce1));
        assert_eq!(on_ce2.ifindex, 11);

        vrf.process_rib_msg(RibRx::AddrDel(vrf_addr("127.0.0.11/32", 11)));
        let (old, none) = bfd_request(&mut bfd_rx);
        assert_eq!(old, Some(on_ce2));
        assert_eq!(none, first);
    }

    /// A CE on a connected network has its interface from the start, and
    /// its session is sourced from that interface: coming up changes
    /// nothing, and BFD is sent nothing. Nor is it for a message of a
    /// session that is up already.
    #[tokio::test]
    async fn vrf_bfd_of_a_connected_ce_is_not_touched_at_established() {
        use crate::bgp::peer::Event;
        use crate::rib::api::RibRx;
        let (mut vrf, mut bfd_rx) = vrf_for_bfd(35, "vrf-bfd");
        vrf.process_rib_msg(vrf_link(9, "ce1"));
        vrf.process_rib_msg(RibRx::AddrAdd(vrf_addr("127.0.0.9/24", 9)));
        let ce = add_bfd_ce(&mut vrf, "127.0.0.200");
        let (_, key) = bfd_request(&mut bfd_rx);
        assert_eq!(key.ifindex, 9);

        let _far = vrf_dial_completes(&mut vrf, ce, "127.0.0.9").await;
        vrf_session_establishes(&mut vrf, ce);
        assert!(bfd_rx.try_recv().is_err(), "the same interface");

        let peer = vrf.peers.get(&ce).unwrap();
        let (ident, conn) = (peer.ident, peer.primary_conn_id.unwrap());
        vrf.process_msg(Message::Event(ident, Event::KeepAliveMsg(conn)));
        assert!(bfd_rx.try_recv().is_err());
    }

    /// A CE on one interface of the VRF, with `update-source` the
    /// address of another: the session is sourced from that address and
    /// still leaves by the CE's own link. Coming up does not take the
    /// BFD session to the interface of the source
    /// ([`Peer::session_local_routed`]).
    #[tokio::test]
    async fn vrf_bfd_of_a_ce_sourced_from_another_interface_stays_on_its_link() {
        use crate::rib::api::RibRx;
        let (mut vrf, mut bfd_rx) = vrf_for_bfd(36, "vrf-bfd");
        vrf.process_rib_msg(vrf_link(9, "ce1"));
        vrf.process_rib_msg(RibRx::AddrAdd(vrf_addr("127.0.0.9/24", 9)));
        vrf.process_rib_msg(vrf_link(11, "ce2"));
        vrf.process_rib_msg(RibRx::AddrAdd(vrf_addr("127.1.0.11/32", 11)));
        let ce = add_bfd_ce(&mut vrf, "127.0.0.200");
        let (_, key) = bfd_request(&mut bfd_rx);
        assert_eq!(key.ifindex, 9);
        let ce2_addr: std::net::IpAddr = "127.1.0.11".parse().unwrap();
        vrf.peers
            .get_mut(&ce)
            .unwrap()
            .config
            .transport
            .update_source = Some(ce2_addr);
        let ident = vrf.peers.get(&ce).unwrap().ident;
        vrf.bfd_reconcile(ident);
        let (_, sourced) = bfd_request(&mut bfd_rx);
        assert_eq!(sourced.local, ce2_addr);
        assert_eq!(sourced.ifindex, 9, "the source alone names no interface");

        let _far = vrf_dial_completes(&mut vrf, ce, "127.1.0.11").await;
        vrf_session_establishes(&mut vrf, ce);
        assert!(!vrf.peers.get(&ce).unwrap().session_local_routed);
        assert!(bfd_rx.try_recv().is_err(), "the CE is on ce1");
    }

    /// The per-VRF BFD session is sourced from the interface's address:
    /// none while the interface gives no address, one from the address
    /// when it does, none again when it goes.
    #[tokio::test]
    async fn vrf_bfd_waits_for_the_update_source_interface() {
        use crate::bfd::inst::ClientReq;
        use crate::rib::api::RibRx;
        let (mut vrf, a, mut bfd_rx) = vrf_with_source_ce_lo(24, true);
        assert!(bfd_rx.try_recv().is_err(), "no session without the source");

        vrf.process_rib_msg(vrf_link(7, "ce-lo"));
        assert!(bfd_rx.try_recv().is_err());
        vrf.process_rib_msg(RibRx::AddrAdd(vrf_addr("10.255.0.1/32", 7)));
        let key = match bfd_rx
            .try_recv()
            .expect("subscribe from the interface address")
        {
            ClientReq::Subscribe { key, .. } => key,
            other => panic!("expected Subscribe, got {other:?}"),
        };
        assert_eq!(key.local, "10.255.0.1".parse::<std::net::IpAddr>().unwrap());
        assert_eq!(key.remote, a);

        vrf.process_rib_msg(RibRx::AddrDel(vrf_addr("10.255.0.1/32", 7)));
        match bfd_rx
            .try_recv()
            .expect("unsubscribe when the address goes")
        {
            ClientReq::Unsubscribe { key: gone, .. } => assert_eq!(gone, key),
            other => panic!("expected Unsubscribe, got {other:?}"),
        }
        assert!(
            bfd_rx.try_recv().is_err(),
            "and no wildcard session in its place"
        );
    }

    // ---- BMP: the sessions of the VRF's neighbors --------------------------

    /// The route distinguisher 65000:7, as a VPN route carries it.
    const BMP_RD: [u8; 8] = [0, 0, 0xfd, 0xe8, 0, 0, 0, 7];

    type BmpQueue = mpsc::Receiver<crate::bgp::bmp::event::Fed>;

    /// The address a station is told the CE by: the far end of the
    /// connection the session runs on. Here that is a listener on the
    /// loopback, which stands for the CE.
    fn bmp_ce_end() -> std::net::IpAddr {
        "127.0.0.1".parse().unwrap()
    }

    /// A VRF whose neighbors a station is told with the route
    /// distinguisher 65000:7, and the CE neighbor 10.255.0.2 in it.
    fn vrf_for_bmp(table_id: u32, name: &str) -> (BgpVrf, std::net::IpAddr) {
        use crate::bgp::bmp::{Bmp, BmpScope};
        let (mut vrf, bfd_rx) = vrf_for_bfd(table_id, name);
        Box::leak(Box::new(bfd_rx));
        vrf.bmp = Bmp::of_a_vrf("vrf-a", Some(BmpScope::Rd(BMP_RD)));
        vrf.assume_nexthops_resolve();
        let ce = add_bfd_ce(&mut vrf, "10.255.0.2");
        (vrf, ce)
    }

    /// The default instance tells the VRF that it reports to the target
    /// `c1`, whose session `session` is open. Returns the queue of that
    /// session.
    fn vrf_bmp_follows(vrf: &mut BgpVrf, session: u64) -> BmpQueue {
        use crate::bgp::bmp::{BmpVrfMsg, TargetSeed};
        let (tx, rx) = mpsc::channel(16);
        let (seed, ctl_rx) = TargetSeed::without_task("c1", 1, Some((session, tx)));
        Box::leak(Box::new(ctl_rx));
        vrf.process_global_msg(BgpVrfMsg::Bmp(BmpVrfMsg::Targets(vec![seed])));
        rx
    }

    /// The CE's OPEN and KEEPALIVE arrive as the reader of a connection
    /// hands them on — the octets of the OPEN first, which is what a
    /// Peer Up carries — and the session establishes. Returns the
    /// neighbor's ident, its connection and the octets of its OPEN.
    fn vrf_ce_establishes(
        vrf: &mut BgpVrf,
        ce: std::net::IpAddr,
    ) -> (usize, crate::bgp::peer::ConnId, bytes::Bytes) {
        use crate::bgp::peer::{Event, State};
        use bgp_packet::{BGP_HEADER_LEN, BgpCap, BgpHeader, BgpType, OpenPacket};
        let peer = vrf.peers.get(&ce).unwrap();
        let (ident, conn) = (peer.ident, peer.primary_conn_id.unwrap());
        let open = || {
            OpenPacket::new(
                BgpHeader::new(BgpType::Open, BGP_HEADER_LEN + 10),
                65001,
                180,
                &Ipv4Addr::new(2, 2, 2, 2),
                BgpCap::default(),
            )
        };
        let octets = bytes::BytesMut::from(open()).freeze();
        vrf.process_msg(Message::Event(
            ident,
            Event::BGPOpenRaw(conn, octets.clone()),
        ));
        vrf.process_msg(Message::Event(ident, Event::BGPOpen(conn, open())));
        vrf.process_msg(Message::Event(ident, Event::KeepAliveMsg(conn)));
        assert_eq!(vrf.peers.get(&ce).unwrap().state, State::Established);
        (ident, conn, octets)
    }

    /// [`vrf_bmp_follows`] a target that is shown what the neighbors
    /// sent of IPv4 unicast and what policy left of it.
    fn vrf_bmp_follows_shown(vrf: &mut BgpVrf, session: u64) -> BmpQueue {
        use crate::bgp::bmp::BmpView;
        vrf_bmp_follows_views(vrf, session, &[BmpView::PrePolicy, BmpView::PostPolicy])
    }

    /// [`vrf_bmp_follows`] a target that is shown `views` of IPv4
    /// unicast.
    fn vrf_bmp_follows_views(
        vrf: &mut BgpVrf,
        session: u64,
        views: &[crate::bgp::bmp::BmpView],
    ) -> BmpQueue {
        use crate::bgp::bmp::{BmpFamily, BmpVrfMsg, TargetSeed};
        let (tx, rx) = mpsc::channel(16);
        let (mut seed, ctl_rx) = TargetSeed::without_task("c1", 1, Some((session, tx)));
        Box::leak(Box::new(ctl_rx));
        let shown = seed.config.afi_safi.entry(BmpFamily::Ipv4).or_default();
        for view in views {
            shown.set(*view, true);
        }
        vrf.process_global_msg(BgpVrfMsg::Bmp(BmpVrfMsg::Targets(vec![seed])));
        rx
    }

    /// The CE sends an UPDATE, as the reader of its connection hands it
    /// on: `prefix` announced with the AS path 65001, or withdrawn.
    fn vrf_ce_sends(vrf: &mut BgpVrf, ident: usize, prefix: &str, announce: bool) {
        vrf.process_msg(ce_update(ident, prefix, announce));
    }

    /// The UPDATE of [`vrf_ce_sends`], as the message the VRF's task is
    /// handed.
    fn ce_update(ident: usize, prefix: &str, announce: bool) -> Message {
        use crate::bgp::peer::Event;
        use bgp_packet::{As4Path, BgpAttr, BgpNexthop, Ipv4Nlri, Origin, UpdatePacket};
        use std::str::FromStr;
        let nlri = Ipv4Nlri {
            id: 0,
            prefix: prefix.parse().unwrap(),
        };
        let mut packet = UpdatePacket::new();
        if announce {
            packet.bgp_attr = Some(BgpAttr {
                origin: Some(Origin::Igp),
                aspath: Some(As4Path::from_str("65001").unwrap()),
                nexthop: Some(BgpNexthop::Ipv4(Ipv4Addr::new(10, 255, 0, 2))),
                ..Default::default()
            });
            packet.ipv4_update.push(nlri);
        } else {
            packet.ipv4_withdraw.push(nlri);
        }
        Message::Event(ident, Event::UpdateMsg(packet))
    }

    /// Everything the VRF has put on the queue, each as `pre` or `post`
    /// (which of the neighbor's two RIBs), `out` (what the neighbor is
    /// sent) or `loc` (the VRF's Loc-RIB), then `+prefix`, `-prefix` or
    /// `eor`; `up`, `down` and `stats <routes>` for the rest, after
    /// `loc` when it is of the Loc-RIB.
    fn bmp_fed_all(rx: &mut BmpQueue) -> Vec<String> {
        let mut all = Vec::new();
        while let Ok(fed) = rx.try_recv() {
            all.push(bmp_said(fed.event));
        }
        all
    }

    /// One thing of the queue, as [`bmp_fed_all`] writes it.
    fn bmp_said(event: crate::bgp::bmp::BmpEvent) -> String {
        use crate::bgp::bmp::{BmpEvent, BmpPeerId};
        let rib = |peer: BmpPeerId, post_policy: bool, out: bool| match (peer, post_policy) {
            (BmpPeerId::LocRib, _) => "loc",
            (_, true) if out => "out",
            (_, true) => "post",
            (_, false) => "pre",
        };
        match event {
            BmpEvent::PeerUp(up) if up.id == BmpPeerId::LocRib => "loc up".to_string(),
            BmpEvent::PeerUp(_) => "up".to_string(),
            BmpEvent::PeerDown {
                id: BmpPeerId::LocRib,
                ..
            } => "loc down".to_string(),
            BmpEvent::PeerDown { .. } => "down".to_string(),
            BmpEvent::Route(route) => format!(
                "{} {}{}",
                rib(route.peer, route.post_policy, route.out),
                if route.attr.is_some() { '+' } else { '-' },
                route.nlri.prefix()
            ),
            BmpEvent::EndOfRib {
                peer,
                post_policy,
                out,
                ..
            } => format!("{} eor", rib(peer, post_policy, out)),
            BmpEvent::Stats { peer, stats, .. } => {
                let routes = stats.iter().find_map(|stat| match (peer, stat) {
                    (BmpPeerId::Neighbor(_), bmp_packet::Stat::AdjRibIn(routes)) => {
                        Some(format!("stats {routes}"))
                    }
                    (BmpPeerId::LocRib, bmp_packet::Stat::LocRib(routes)) => {
                        Some(format!("loc stats {routes}"))
                    }
                    _ => None,
                });
                routes.expect("the routes of the RIB")
            }
            BmpEvent::InstanceGone => "gone".to_string(),
        }
    }

    /// The one thing the VRF has put on the queue.
    fn bmp_fed(rx: &mut BmpQueue) -> crate::bgp::bmp::BmpEvent {
        let fed = rx.try_recv().expect("the VRF reports");
        assert!(rx.try_recv().is_err(), "and one thing only");
        fed.event
    }

    /// A session of a neighbor of the VRF that reaches Established is a
    /// Peer Up on the targets the VRF reports to: peer type 1, the VRF's
    /// route distinguisher, and the two OPENs of the session. One that
    /// ends is a Peer Down, with the NOTIFICATION the neighbor sent.
    #[tokio::test]
    async fn vrf_bmp_reports_a_session_that_begins_and_ends() {
        use crate::bgp::bmp::{BmpEvent, BmpPeerId};
        use crate::bgp::peer::Event;
        use bgp_packet::{NotificationPacket, NotifyCode};
        use std::sync::atomic::Ordering;
        let (mut vrf, ce) = vrf_for_bmp(41, "vrf-bmp-a");
        let mut rx = vrf_bmp_follows(&mut vrf, 1);
        assert!(vrf.bmp.is_active());
        assert!(rx.try_recv().is_err(), "no session of a neighbor yet");

        let _far = vrf_dial_completes(&mut vrf, ce, "127.0.0.1").await;
        assert!(rx.try_recv().is_err(), "not established yet");
        let (ident, conn, theirs) = vrf_ce_establishes(&mut vrf, ce);

        let BmpEvent::PeerUp(up) = bmp_fed(&mut rx) else {
            panic!("a Peer Up");
        };
        assert_eq!(up.id, BmpPeerId::Neighbor(ident));
        let header = &up.up.peer;
        assert_eq!(header.peer_type, bmp_packet::PeerType::RdInstance);
        assert_eq!(header.distinguisher, BMP_RD);
        assert_eq!(header.address, bmp_ce_end());
        assert_eq!(header.asn, 65001);
        assert_eq!(header.bgp_id, Ipv4Addr::new(2, 2, 2, 2));
        assert_eq!(up.up.received_open.as_bytes(), &theirs[..]);
        assert_eq!(up.up.sent_open.as_bytes()[18], 1, "the VRF's own OPEN");
        assert_eq!(vrf.bmp.peers_up().load(Ordering::Relaxed), 1);

        // A KEEPALIVE is nothing to report.
        vrf.process_msg(Message::Event(ident, Event::KeepAliveMsg(conn)));
        assert!(rx.try_recv().is_err());

        let cease = NotificationPacket::new(NotifyCode::Cease, 2, vec![1, 2, 3]);
        vrf.process_msg(Message::Event(ident, Event::NotifMsg(conn, cease)));
        let BmpEvent::PeerDown { id, down } = bmp_fed(&mut rx) else {
            panic!("a Peer Down");
        };
        assert_eq!(id, BmpPeerId::Neighbor(ident));
        assert_eq!(down.peer.peer_type, bmp_packet::PeerType::RdInstance);
        assert_eq!(down.peer.distinguisher, BMP_RD);
        assert_eq!(down.peer.address, bmp_ce_end());
        let bmp_packet::PeerDownReason::RemoteNotification(pdu) = &down.reason else {
            panic!("the neighbor's NOTIFICATION: {:?}", down.reason);
        };
        // Length 24, type 3 (NOTIFICATION), Cease, subcode 2, the data.
        assert_eq!(&pdu.as_bytes()[16..], &[0, 24, 3, 6, 2, 1, 2, 3]);
        assert_eq!(vrf.bmp.peers_up().load(Ordering::Relaxed), 0);
    }

    /// A VRF that is told to report while its sessions are up reports
    /// every one of them; told to stop, it takes each back as no longer
    /// monitored (reason 5) and keeps no record of them. While it
    /// reports to nobody, a session is nothing to it.
    #[tokio::test]
    async fn vrf_bmp_reports_the_sessions_that_are_up_when_it_is_told_to() {
        use crate::bgp::bmp::{BmpEvent, BmpVrfMsg};
        let (mut vrf, ce) = vrf_for_bmp(42, "vrf-bmp-b");
        let _far = vrf_dial_completes(&mut vrf, ce, "127.0.0.1").await;
        let (ident, _, _) = vrf_ce_establishes(&mut vrf, ce);
        assert!(!vrf.bmp.is_active());
        assert!(vrf.bmp.peers.is_empty(), "nobody to report it to");

        let mut rx = vrf_bmp_follows(&mut vrf, 1);
        let BmpEvent::PeerUp(up) = bmp_fed(&mut rx) else {
            panic!("a Peer Up");
        };
        assert_eq!(up.up.peer.address, bmp_ce_end());
        assert_eq!(up.up.peer.distinguisher, BMP_RD);
        assert!(vrf.bmp.peers.contains_key(&ident));

        vrf.process_global_msg(BgpVrfMsg::Bmp(BmpVrfMsg::Targets(Vec::new())));
        let BmpEvent::PeerDown { down, .. } = rx.try_recv().expect("a Peer Down").event else {
            panic!("a Peer Down");
        };
        assert_eq!(down.reason, bmp_packet::PeerDownReason::PeerDeconfigured);
        assert_eq!(down.peer.address, bmp_ce_end());
        // Then the VRF is gone from the session, with nothing left of it
        // for that to end.
        assert!(matches!(bmp_fed(&mut rx), BmpEvent::InstanceGone));
        assert!(!vrf.bmp.is_active());
        assert!(vrf.bmp.peers.is_empty());

        // Told again: the same session, announced again.
        let mut rx = vrf_bmp_follows(&mut vrf, 1);
        assert!(matches!(bmp_fed(&mut rx), BmpEvent::PeerUp(_)));
    }

    /// A neighbor taken out of the VRF's configuration while its session
    /// is up is reported down: the router closed the session, without a
    /// NOTIFICATION.
    #[tokio::test]
    async fn vrf_bmp_reports_a_removed_neighbor_down() {
        use crate::bgp::bmp::BmpEvent;
        let (mut vrf, ce) = vrf_for_bmp(43, "vrf-bmp-c");
        let mut rx = vrf_bmp_follows(&mut vrf, 1);
        let _far = vrf_dial_completes(&mut vrf, ce, "127.0.0.1").await;
        vrf_ce_establishes(&mut vrf, ce);
        assert!(matches!(bmp_fed(&mut rx), BmpEvent::PeerUp(_)));

        vrf.process_global_msg(BgpVrfMsg::RemovePeer { addr: ce });
        assert!(vrf.peers.get(&ce).is_none());
        let BmpEvent::PeerDown { down, .. } = bmp_fed(&mut rx) else {
            panic!("a Peer Down");
        };
        assert_eq!(down.peer.address, bmp_ce_end());
        assert_eq!(
            down.reason,
            bmp_packet::PeerDownReason::LocalNoNotification { fsm_event: 2 }
        );
        assert!(vrf.bmp.peers.is_empty());
    }

    /// What a target's task says about its session reaches the VRF
    /// through the default instance: a session that closed is no longer
    /// fed, and one that opens is told every session of the VRF.
    #[tokio::test]
    async fn vrf_bmp_is_told_of_the_sessions_of_a_target() {
        use crate::bgp::bmp::{BmpEvent, BmpNotice, BmpVrfMsg};
        let (mut vrf, ce) = vrf_for_bmp(44, "vrf-bmp-d");
        let mut rx = vrf_bmp_follows(&mut vrf, 1);
        let _far = vrf_dial_completes(&mut vrf, ce, "127.0.0.1").await;
        vrf_ce_establishes(&mut vrf, ce);
        assert!(matches!(bmp_fed(&mut rx), BmpEvent::PeerUp(_)));

        let down = BmpNotice::Down {
            target: "c1".to_string(),
            id: 1,
            session: 1,
            reason: "the monitoring station closed the connection".to_string(),
        };
        vrf.process_global_msg(BgpVrfMsg::Bmp(BmpVrfMsg::Notice(down)));
        assert!(!vrf.bmp.targets["c1"].is_up());
        assert_eq!(vrf.bmp.peers.len(), 1, "the VRF's own session goes on");

        let (tx, mut next) = mpsc::channel(16);
        let up = BmpNotice::Up {
            target: "c1".to_string(),
            id: 1,
            session: 2,
            tx,
        };
        vrf.process_global_msg(BgpVrfMsg::Bmp(BmpVrfMsg::Notice(up)));
        assert_eq!(vrf.bmp.targets["c1"].session(), Some(2));
        let BmpEvent::PeerUp(up) = bmp_fed(&mut next) else {
            panic!("a Peer Up");
        };
        assert_eq!(up.up.peer.address, bmp_ce_end());
        assert!(rx.try_recv().is_err(), "nothing on the session that closed");
    }

    /// A VRF with no route distinguisher and no kernel table has nothing
    /// to tell its neighbors from another VRF's by. It reports to no
    /// target, even told to.
    #[tokio::test]
    async fn vrf_bmp_reports_nothing_of_a_vrf_nothing_names() {
        let (mut vrf, bfd_rx) = vrf_for_bfd(45, "vrf-bmp-e");
        Box::leak(Box::new(bfd_rx));
        assert_eq!(vrf.bmp.scope, None, "until the task is started");
        let ce = add_bfd_ce(&mut vrf, "10.255.0.2");
        let mut rx = vrf_bmp_follows(&mut vrf, 1);
        assert!(!vrf.bmp.is_active());
        let _far = vrf_dial_completes(&mut vrf, ce, "127.0.0.1").await;
        vrf_ce_establishes(&mut vrf, ce);
        assert!(rx.try_recv().is_err());
        assert!(vrf.bmp.peers.is_empty());
        // Nor is the session put on record, whoever asks for that: there
        // is no name to make its Peer Up with.
        assert!(vrf.bmp.collect_peers(&vrf.peers).is_empty());
        assert!(vrf.bmp.peers.is_empty());
    }

    /// What a neighbor of the VRF sends reaches the targets that are
    /// shown the Adj-RIBs-In, at the end of the turn of the loop that
    /// took it in: first as it was received, then as policy left it. A
    /// round of Statistics Reports that is due says how many routes the
    /// neighbor has sent.
    #[tokio::test]
    async fn vrf_bmp_reports_what_a_neighbor_sends() {
        use crate::bgp::bmp::{BmpFamily, BmpNotice, BmpVrfMsg};
        let (mut vrf, ce) = vrf_for_bmp(46, "vrf-bmp-f");
        assert!(!vrf.shard.bmp_received.is_enabled(BmpFamily::Ipv4));
        let mut rx = vrf_bmp_follows_shown(&mut vrf, 1);
        // The tables note from here on what the target is shown.
        assert!(vrf.shard.bmp_received.is_enabled(BmpFamily::Ipv4));
        assert!(!vrf.shard.bmp_received.is_enabled(BmpFamily::Ipv6));
        assert!(vrf.shard.v4.5.is_recording());
        assert!(!vrf.shard.v6.5.is_recording());
        assert!(
            !vrf.shard.v4.4.is_enabled(),
            "the target is not shown the Loc-RIB"
        );

        let _far = vrf_dial_completes(&mut vrf, ce, "127.0.0.1").await;
        let (ident, _conn, _) = vrf_ce_establishes(&mut vrf, ce);
        assert_eq!(bmp_fed_all(&mut rx), ["up"]);

        vrf_ce_sends(&mut vrf, ident, "10.1.0.0/24", true);
        vrf_ce_sends(&mut vrf, ident, "10.2.0.0/24", true);
        assert!(rx.try_recv().is_err(), "told at the end of the turn");
        vrf.bmp_upkeep();
        assert_eq!(
            bmp_fed_all(&mut rx),
            [
                "pre +10.1.0.0/24",
                "pre +10.2.0.0/24",
                "post +10.1.0.0/24",
                "post +10.2.0.0/24"
            ]
        );
        vrf.bmp_upkeep();
        assert!(rx.try_recv().is_err(), "once");

        // A round of Statistics Reports is due on the session.
        let due = |id, session| {
            BgpVrfMsg::Bmp(BmpVrfMsg::Notice(BmpNotice::StatsDue {
                target: "c1".to_string(),
                id,
                session,
            }))
        };
        vrf.process_global_msg(due(1, 1));
        assert_eq!(bmp_fed_all(&mut rx), ["stats 2"]);
        // One of another session, or of another target of that name, is
        // not.
        vrf.process_global_msg(due(1, 2));
        vrf.process_global_msg(due(2, 1));
        assert!(rx.try_recv().is_err());

        vrf_ce_sends(&mut vrf, ident, "10.1.0.0/24", false);
        vrf.bmp_upkeep();
        assert_eq!(
            bmp_fed_all(&mut rx),
            ["pre -10.1.0.0/24", "post -10.1.0.0/24"]
        );
        vrf.process_global_msg(due(1, 1));
        assert_eq!(bmp_fed_all(&mut rx), ["stats 1"]);

        // The session ends: one Peer Down, and not a withdrawal for each
        // route that goes with it.
        vrf.process_msg(Message::Event(ident, crate::bgp::peer::Event::Stop));
        vrf.bmp_upkeep();
        assert_eq!(bmp_fed_all(&mut rx), ["down"]);

        // The VRF stops reporting: the tables note nothing more.
        vrf.process_global_msg(BgpVrfMsg::Bmp(BmpVrfMsg::Targets(Vec::new())));
        assert!(!vrf.shard.bmp_received.is_enabled(BmpFamily::Ipv4));
        assert!(!vrf.shard.v4.5.is_recording());
    }

    /// A VRF reports what its own neighbors are sent (RFC 8671), from
    /// the Adj-RIBs-Out its task holds: a route when it is put in a
    /// neighbor's table, a withdraw when it is taken out, both at the
    /// end of the turn and once; the routes the neighbor is sent in its
    /// Statistics Report; and nothing but the Peer Down when the
    /// session ends. The tables note exactly while a target is shown
    /// them.
    #[tokio::test]
    async fn vrf_bmp_reports_what_a_neighbor_is_sent() {
        use crate::bgp::bmp::{BmpEvent, BmpNotice, BmpView, BmpVrfMsg};
        use bmp_packet::Stat;
        let (mut vrf, ce) = vrf_for_bmp(57, "vrf-bmp-o");
        let _far = vrf_dial_completes(&mut vrf, ce, "127.0.0.1").await;
        assert!(!vrf.peers.get(&ce).unwrap().adj_out.v4.is_watched());
        let mut rx = vrf_bmp_follows_views(&mut vrf, 1, &[BmpView::OutPost]);
        // The tables of the VRF's neighbors note from here on, the one
        // of the family the target is shown.
        assert!(vrf.peers.get(&ce).unwrap().adj_out.v4.is_watched());
        assert!(!vrf.peers.get(&ce).unwrap().adj_out.v6.is_watched());
        assert!(
            !vrf.shard
                .bmp_received
                .is_enabled(crate::bgp::bmp::BmpFamily::Ipv4),
            "the target is not shown what the neighbors sent"
        );

        let (ident, _conn, _) = vrf_ce_establishes(&mut vrf, ce);
        vrf.bmp_upkeep();
        assert_eq!(bmp_fed_all(&mut rx), ["up"]);

        let first: ipnet::Ipv4Net = "10.9.0.0/24".parse().unwrap();
        let second: ipnet::Ipv4Net = "10.9.1.0/24".parse().unwrap();
        vrf.originate_self_network_v4(first);
        vrf.originate_self_network_v4(second);
        assert!(rx.try_recv().is_err(), "told at the end of the turn");
        vrf.bmp_upkeep();
        assert_eq!(
            bmp_fed_all(&mut rx),
            ["out +10.9.0.0/24", "out +10.9.1.0/24"]
        );
        vrf.bmp_upkeep();
        assert!(rx.try_recv().is_err(), "once");

        // A round of Statistics Reports: the two routes the neighbor is
        // sent, of the one family its session carries, and so in all.
        let due = BgpVrfMsg::Bmp(BmpVrfMsg::Notice(BmpNotice::StatsDue {
            target: "c1".to_string(),
            id: 1,
            session: 1,
        }));
        vrf.process_global_msg(due);
        let BmpEvent::Stats { stats, .. } = bmp_fed(&mut rx) else {
            panic!("a Statistics Report");
        };
        assert!(stats.contains(&Stat::AdjRibOutPost(2)), "{stats:?}");
        assert!(
            stats.contains(&Stat::AdjRibOutPostFamily {
                afi: 1,
                safi: 1,
                routes: 2
            }),
            "{stats:?}"
        );

        vrf.withdraw_self_network_v4(first);
        vrf.bmp_upkeep();
        assert_eq!(bmp_fed_all(&mut rx), ["out -10.9.0.0/24"]);

        // The session ends: one Peer Down, and not a withdrawal for the
        // route that goes with it.
        vrf.process_msg(Message::Event(ident, crate::bgp::peer::Event::Stop));
        vrf.bmp_upkeep();
        assert_eq!(bmp_fed_all(&mut rx), ["down"]);

        // The VRF stops reporting: the tables note nothing more.
        vrf.process_global_msg(BgpVrfMsg::Bmp(BmpVrfMsg::Targets(Vec::new())));
        assert!(!vrf.peers.get(&ce).unwrap().adj_out.v4.is_watched());
    }

    /// A VRF that is told to report to a target whose session is open
    /// sends it what its neighbors have been sent so far: after the
    /// Peer Ups, each neighbor's routes and an End-of-RIB. What the
    /// neighbor is sent from then on is a change.
    #[tokio::test]
    async fn vrf_bmp_dumps_what_the_neighbors_are_sent() {
        use crate::bgp::bmp::{BmpView, Ribs};
        let (mut vrf, ce) = vrf_for_bmp(58, "vrf-bmp-p");
        let _far = vrf_dial_completes(&mut vrf, ce, "127.0.0.1").await;
        let (_ident, _conn, _) = vrf_ce_establishes(&mut vrf, ce);
        vrf.originate_self_network_v4("10.9.0.0/24".parse().unwrap());
        vrf.originate_self_network_v4("10.9.1.0/24".parse().unwrap());
        vrf.bmp_upkeep();
        assert!(vrf.bmp.tick_rx.try_recv().is_err(), "nothing to dump yet");

        let mut rx = vrf_bmp_follows_views(&mut vrf, 1, &[BmpView::OutPost]);
        assert_eq!(bmp_fed_all(&mut rx), ["up"]);
        let mut ticks = 0;
        while vrf.bmp.targets["c1"].dump_running() {
            vrf.bmp.tick_rx.try_recv().expect("the dump wakes the loop");
            let ribs = Ribs::new(&vrf.shard, &vrf.local_rib, &vrf.peers);
            vrf.bmp.dump_tick(ribs, None);
            ticks += 1;
            assert!(ticks < 10, "the dump does not end");
        }
        assert_eq!(
            bmp_fed_all(&mut rx),
            ["out +10.9.0.0/24", "out +10.9.1.0/24", "out eor"]
        );
        // What was in the table when the VRF joined the session was
        // dumped, and is no change.
        vrf.bmp_upkeep();
        assert!(rx.try_recv().is_err());
        vrf.originate_self_network_v4("10.9.2.0/24".parse().unwrap());
        vrf.bmp_upkeep();
        assert_eq!(bmp_fed_all(&mut rx), ["out +10.9.2.0/24"]);
    }

    /// A VRF that is told to report to a target whose session is open
    /// sends it the routes its neighbors have sent so far: after the
    /// Peer Ups, each neighbor's routes and its End-of-RIB, for what was
    /// received and for what policy left. The dump takes its wake-ups
    /// from the VRF's own loop.
    #[tokio::test]
    async fn vrf_bmp_dumps_the_routes_of_the_sessions_that_are_up() {
        let (mut vrf, ce) = vrf_for_bmp(47, "vrf-bmp-g");
        let _far = vrf_dial_completes(&mut vrf, ce, "127.0.0.1").await;
        let (ident, _conn, _) = vrf_ce_establishes(&mut vrf, ce);
        vrf_ce_sends(&mut vrf, ident, "10.1.0.0/24", true);
        vrf_ce_sends(&mut vrf, ident, "10.2.0.0/24", true);
        vrf.bmp_upkeep();
        assert!(vrf.bmp.tick_rx.try_recv().is_err(), "nothing to dump yet");

        let mut rx = vrf_bmp_follows_shown(&mut vrf, 1);
        assert_eq!(bmp_fed_all(&mut rx), ["up"]);
        let mut ticks = 0;
        while vrf.bmp.targets["c1"].dump_running() {
            vrf.bmp.tick_rx.try_recv().expect("the dump wakes the loop");
            vrf.bmp.dump_tick(&vrf.shard, None);
            ticks += 1;
            assert!(ticks < 10, "the dump does not end");
        }
        assert_eq!(
            bmp_fed_all(&mut rx),
            [
                "pre +10.1.0.0/24",
                "pre +10.2.0.0/24",
                "pre eor",
                "post +10.1.0.0/24",
                "post +10.2.0.0/24",
                "post eor"
            ]
        );
        // What the neighbor sends from here on is a change.
        vrf_ce_sends(&mut vrf, ident, "10.3.0.0/24", true);
        vrf.bmp_upkeep();
        assert_eq!(
            bmp_fed_all(&mut rx),
            ["pre +10.3.0.0/24", "post +10.3.0.0/24"]
        );
    }

    /// The VRF's own loop does both by itself: it takes the wake-ups
    /// of the dump until every RIB is closed — the Adj-RIBs-In of its
    /// neighbors, then its Loc-RIB — and each of its turns ends with
    /// what the turn changed told.
    #[tokio::test]
    async fn vrf_bmp_loop_runs_the_dump_and_tells_what_each_turn_changed() {
        use crate::bgp::bmp::{Bmp, BmpScope, BmpView};
        let patience = Duration::from_secs(10);
        // As `vrf_for_bmp`, with the inbox kept: the loop ends when it
        // is told to, and not before.
        let (global_tx, _global_rx) = unbounded_channel::<BgpGlobalMsg>();
        let (_rib_tx, rib_rx) = mpsc::unbounded_channel();
        let (mut vrf, inbox) = BgpVrf::new(
            "vrf-bmp-h".to_string(),
            test_ctx_for_vrf(48, "vrf-bmp-h"),
            Ipv4Addr::new(10, 0, 0, 7),
            65000,
            /* label */ 16,
            global_tx,
            rib_rx,
        );
        let (bfd_tx, _bfd_rx) = mpsc::unbounded_channel();
        vrf.set_bfd_client(Some(bfd_tx));
        vrf.bmp = Bmp::of_a_vrf("vrf-a", Some(BmpScope::Rd(BMP_RD)));
        vrf.assume_nexthops_resolve();
        let ce = add_bfd_ce(&mut vrf, "10.255.0.2");
        let _far = vrf_dial_completes(&mut vrf, ce, "127.0.0.1").await;
        let (ident, _conn, _) = vrf_ce_establishes(&mut vrf, ce);
        vrf_ce_sends(&mut vrf, ident, "10.1.0.0/24", true);
        vrf.bmp_upkeep();
        let mut rx = vrf_bmp_follows_views(
            &mut vrf,
            1,
            &[BmpView::PrePolicy, BmpView::PostPolicy, BmpView::LocRib],
        );

        // The station's end of the queue, while the loop runs: once the
        // dump has closed every RIB the neighbor sends one more route,
        // and once that is told of the last RIB the VRF is stopped.
        let tx = vrf.tx.clone();
        let station = async move {
            let mut seen: Vec<String> = Vec::new();
            for (until, then) in [("loc eor", 0), ("loc +10.3.0.0/24", 1)] {
                while seen.last().map(String::as_str) != Some(until) {
                    let fed = tokio::time::timeout(patience, rx.recv())
                        .await
                        .unwrap_or_else(|_| panic!("{until} is not told; so far {seen:?}"))
                        .expect("the VRF holds the queue");
                    seen.push(bmp_said(fed.event));
                }
                if then == 0 {
                    tx.send(ce_update(ident, "10.3.0.0/24", true))
                        .await
                        .expect("the loop runs");
                } else {
                    inbox.send(BgpVrfMsg::Shutdown).expect("the loop runs");
                }
            }
            seen
        };
        let (seen, ended) = tokio::join!(
            station,
            tokio::time::timeout(patience * 2, vrf.event_loop())
        );
        ended.expect("the loop ends when it is told to");
        assert_eq!(
            seen,
            [
                "up",
                "loc up",
                "pre +10.1.0.0/24",
                "pre eor",
                "post +10.1.0.0/24",
                "post eor",
                "loc +10.1.0.0/24",
                "loc eor",
                "pre +10.3.0.0/24",
                "post +10.3.0.0/24",
                "loc +10.3.0.0/24"
            ]
        );
    }

    /// The VRF's own Loc-RIB reaches the targets that are shown it, as
    /// a peer of its own: the VRF's name, its route distinguisher, its
    /// AS and its `router-id`. What the VRF selects — a route of a
    /// neighbor, or one it imports from the VPN table — is told at the
    /// end of the turn that selected it, and counted in a round of
    /// Statistics Reports. The Loc-RIB ends when the VRF stops
    /// reporting.
    #[tokio::test]
    async fn vrf_bmp_reports_its_loc_rib() {
        use crate::bgp::bmp::{BmpEvent, BmpNotice, BmpPeerId, BmpView, BmpVrfMsg};
        let (mut vrf, ce) = vrf_for_bmp(49, "vrf-bmp-i");
        vrf.router_id = Ipv4Addr::new(10, 0, 0, 7);
        assert!(!vrf.shard.v4.4.is_enabled());
        let mut rx = vrf_bmp_follows_views(&mut vrf, 1, &[BmpView::LocRib]);
        // The table notes from here on what it selects of IPv4.
        assert!(vrf.shard.v4.4.is_enabled());
        assert!(!vrf.shard.v6.4.is_enabled());
        assert!(!vrf.shard.v4.5.is_recording());

        // The session is open: the Loc-RIB is announced at once.
        let BmpEvent::PeerUp(up) = bmp_fed(&mut rx) else {
            panic!("the Peer Up of the VRF's Loc-RIB");
        };
        assert_eq!(up.id, BmpPeerId::LocRib);
        let header = &up.up.peer;
        assert_eq!(header.peer_type, bmp_packet::PeerType::LocRibInstance);
        assert_eq!(header.distinguisher, BMP_RD);
        assert_eq!(
            header.address,
            "0.0.0.0".parse::<std::net::IpAddr>().unwrap()
        );
        assert_eq!(header.asn, 65000);
        assert_eq!(header.bgp_id, Ipv4Addr::new(10, 0, 0, 7));
        assert_eq!(
            up.up.tlvs,
            [bmp_packet::PeerUpTlv::VrfTableName("vrf-a".to_string())]
        );
        // Its dump is of a table that has nothing yet.
        vrf.bmp.tick_rx.try_recv().expect("the dump wakes the loop");
        vrf.bmp.dump_tick(&vrf.shard, None);
        assert_eq!(bmp_fed_all(&mut rx), ["loc eor"]);

        let _far = vrf_dial_completes(&mut vrf, ce, "127.0.0.1").await;
        let (ident, _conn, _) = vrf_ce_establishes(&mut vrf, ce);
        assert_eq!(bmp_fed_all(&mut rx), ["up"]);

        // A route of the neighbor is selected; so is one imported from
        // the VPN table, whose next hop the VRF makes itself.
        vrf_ce_sends(&mut vrf, ident, "10.1.0.0/24", true);
        let rd: bgp_packet::RouteDistinguisher = "65000:7".parse().unwrap();
        let imported: ipnet::Ipv4Net = "10.9.0.0/24".parse().unwrap();
        vrf.handle_import_v4(
            rd,
            ImportSource::Vpn,
            imported,
            bgp_packet::BgpAttr::new(),
            100,
            &[],
            false,
        );
        assert!(rx.try_recv().is_err(), "told at the end of the turn");
        vrf.bmp_upkeep();
        let mut told = Vec::new();
        while let Ok(fed) = rx.try_recv() {
            if let BmpEvent::Route(route) = &fed.event
                && route.nlri.prefix() == ipnet::IpNet::V4(imported)
            {
                let attr = route.attr.as_ref().expect("announced");
                assert_eq!(
                    attr.nexthop,
                    Some(bgp_packet::BgpNexthop::Ipv4(Ipv4Addr::new(10, 0, 0, 7)))
                );
            }
            told.push(bmp_said(fed.event));
        }
        assert_eq!(told, ["loc +10.1.0.0/24", "loc +10.9.0.0/24"]);
        vrf.bmp_upkeep();
        assert!(rx.try_recv().is_err(), "once");

        // A round of Statistics Reports: the neighbor's, then the
        // Loc-RIB's — two routes selected, one of them the neighbor's.
        let due = BgpVrfMsg::Bmp(BmpVrfMsg::Notice(BmpNotice::StatsDue {
            target: "c1".to_string(),
            id: 1,
            session: 1,
        }));
        vrf.process_global_msg(due);
        assert_eq!(bmp_fed_all(&mut rx), ["stats 1", "loc stats 2"]);

        vrf_ce_sends(&mut vrf, ident, "10.1.0.0/24", false);
        vrf.bmp_upkeep();
        assert_eq!(bmp_fed_all(&mut rx), ["loc -10.1.0.0/24"]);

        // The VRF stops reporting: its neighbor is taken back, the
        // Loc-RIB goes with the handle, and the table notes no more.
        vrf.process_global_msg(BgpVrfMsg::Bmp(BmpVrfMsg::Targets(Vec::new())));
        assert_eq!(bmp_fed_all(&mut rx), ["down", "gone"]);
        assert!(!vrf.shard.v4.4.is_enabled());
    }

    /// A session that opens while the VRF reports to its target is told
    /// the VRF's Loc-RIB then: the Peer Up after those of the neighbors,
    /// and the table from its first route.
    #[tokio::test]
    async fn vrf_bmp_announces_its_loc_rib_on_a_session_that_opens() {
        use crate::bgp::bmp::{BmpFamily, BmpNotice, BmpView, BmpVrfMsg, TargetSeed};
        let (mut vrf, ce) = vrf_for_bmp(50, "vrf-bmp-j");
        vrf.router_id = Ipv4Addr::new(10, 0, 0, 7);
        // The target has no session yet.
        let (mut seed, ctl_rx) = TargetSeed::without_task("c1", 1, None);
        Box::leak(Box::new(ctl_rx));
        seed.config
            .afi_safi
            .entry(BmpFamily::Ipv4)
            .or_default()
            .set(BmpView::LocRib, true);
        vrf.process_global_msg(BgpVrfMsg::Bmp(BmpVrfMsg::Targets(vec![seed])));
        assert!(vrf.shard.v4.4.is_enabled());
        let _far = vrf_dial_completes(&mut vrf, ce, "127.0.0.1").await;
        let (ident, _conn, _) = vrf_ce_establishes(&mut vrf, ce);
        vrf_ce_sends(&mut vrf, ident, "10.1.0.0/24", true);
        vrf.bmp_upkeep();
        assert!(vrf.bmp.targets["c1"].loc_rib().is_none());

        let (tx, mut rx) = mpsc::channel(16);
        let up = BmpNotice::Up {
            target: "c1".to_string(),
            id: 1,
            session: 1,
            tx,
        };
        vrf.process_global_msg(BgpVrfMsg::Bmp(BmpVrfMsg::Notice(up)));
        assert_eq!(bmp_fed_all(&mut rx), ["up", "loc up"]);
        let mut ticks = 0;
        while vrf.bmp.targets["c1"].dump_running() {
            vrf.bmp.tick_rx.try_recv().expect("the dump wakes the loop");
            vrf.bmp.dump_tick(&vrf.shard, None);
            ticks += 1;
            assert!(ticks < 10, "the dump does not end");
        }
        assert_eq!(bmp_fed_all(&mut rx), ["loc +10.1.0.0/24", "loc eor"]);
    }
}
