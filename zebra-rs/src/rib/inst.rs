use super::api::{FdbEntry, RibRx};
use super::client::{ClientRegistry, ProtoId, RibInbound};
use super::entry::RibEntry;
use super::link::{LinkConfig, link_config_exec};
use super::{
    Block, BlockBuilder, BlockConfig, BridgeBuilder, BridgeConfig, DEFAULT_BLOCK_NAME, GroupTrait,
    Link, Locator, LocatorBuilder, LocatorConfig, MacAddr, MplsConfig, Nexthop, NexthopMap,
    NexthopUni, ReplSegBuilder, ReplSegConfig, RibSrRx, RibType, Sid, SidBehavior, SidContext,
    SidOwner, StaticConfig, V4, V6, Vlan, VlanBuilder, VlanConfig, Vrf, VrfBuilder, VrfIdAllocator,
    VrfRibTables, VrfStaticConfig, Vxlan, VxlanBuilder, VxlanConfig,
};

use crate::config::{Args, path_from_command};
use crate::config::{ConfigChannel, ConfigOp, ConfigRequest, DisplayRequest, ShowChannel};
use crate::context::{Timer, TimerType};
use crate::fib::sysctl::sysctl_enable;
use crate::fib::{FibChannel, FibHandle, FibMessage, FibNeighbor, FibNexthop};
use crate::fib::{fib_dump, fib_resync};
use crate::rib::resolve::{Resolve, ResolveOpt, rib_resolve, rib_resolve_v6};
use crate::rib::route::{
    AddrRecoveryState, ipv4_nexthop_sync, ipv6_nexthop_sync, nexthop_orphan_gc,
};
use crate::rib::{Bridge, RibEntries};
use crate::spf::ilm_hold::SID_MOVE_HOLD;
use crate::spf::label_block::LabelBlock;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use prefix_trie::PrefixMap;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};
use tokio::sync::oneshot;

pub type ShowCallback = fn(&Rib, Args, bool) -> String;

/// One PE in an Ethernet Segment nexthop group (RFC 7432 §8.4 aliasing) —
/// the per-EVI encapsulation that PE's per-EVI Ethernet A-D route named,
/// in the shape cradle's `EsNhgMember` takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EsNhgMember {
    /// The PE's `End.DT2U` SID for the bridge domain (EVPN over SRv6).
    Srv6(std::net::Ipv6Addr),
    /// The PE's VTEP; tunnels with the bridge domain's VNI (EVPN over VXLAN).
    Vxlan(IpAddr),
    /// The PE's address and its EVI service label (EVPN over MPLS).
    Mpls { pe: IpAddr, label: u32 },
}

/// The remote endpoint of an EVPN VPWS cross-connect ([`Message::XconnectAdd`])
/// — what AC-ingress frames are encapsulated toward, per the encapsulation
/// the remote PE signalled on its Type-1 route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XconnectRemote {
    /// The remote `End.DX2`/`End.DX2V` L2-Service SID (RFC 9252 §6.3).
    Srv6(Ipv6Addr),
    /// The remote VTEP and its advertised VNI (RFC 8365 §6: the VNI rides
    /// the Type-1's label field, the VTEP — IPv4 or IPv6 underlay — is
    /// the route's next hop).
    Vxlan { vtep: IpAddr, vni: u32 },
    /// The remote PE and the MPLS service label it advertised (RFC 7432
    /// base encapsulation — the Type-1's label field, imposed under
    /// whatever transport LSP reaches the PE).
    Mpls { pe: IpAddr, label: u32 },
}

pub enum Message {
    LinkUp {
        ifindex: u32,
    },
    LinkDown {
        ifindex: u32,
    },
    /// A zebra-rs component (the DHCP client) puts a dynamic address on
    /// an interface, or refreshes its lifetimes: `Rib::addr_dyn_add`.
    /// Only the RIB task reaches the kernel's address table, so other
    /// tasks ask for it this way.
    AddrDynAdd {
        ifindex: u32,
        addr: IpNet,
        origin: super::link::AddrOrigin,
        opts: crate::fib::AddrOpts,
    },
    /// The component gives the address up: `Rib::addr_dyn_del`.
    AddrDynDel {
        ifindex: u32,
        addr: IpNet,
        origin: super::link::AddrOrigin,
    },
    Ipv4Add {
        prefix: Ipv4Net,
        rib: RibEntry,
    },
    Ipv4Del {
        prefix: Ipv4Net,
        rib: RibEntry,
    },
    Ipv6Add {
        prefix: Ipv6Net,
        rib: RibEntry,
    },
    Ipv6Del {
        prefix: Ipv6Net,
        rib: RibEntry,
    },
    /// Static-route install/withdraw into a named VRF's table. The VRF
    /// name (not the kernel `table_id`) is carried so the message
    /// survives a VRF whose table isn't up yet — `process_msg` resolves
    /// it via `self.vrfs`, and the `VrfAdd` reconcile re-emits it.
    Ipv4AddVrf {
        vrf: String,
        prefix: Ipv4Net,
        rib: RibEntry,
    },
    Ipv4DelVrf {
        vrf: String,
        prefix: Ipv4Net,
        rib: RibEntry,
    },
    Ipv6AddVrf {
        vrf: String,
        prefix: Ipv6Net,
        rib: RibEntry,
    },
    Ipv6DelVrf {
        vrf: String,
        prefix: Ipv6Net,
        rib: RibEntry,
    },
    IlmAdd {
        label: u32,
        ilm: IlmEntry,
    },
    IlmDel {
        label: u32,
        ilm: IlmEntry,
    },
    /// An IGP instance's local-label pool gave `label` back. Sent on the
    /// instance's own channel, behind its ILM installs, so the RIB judges
    /// it against them: the label is free at once if the instance has no
    /// ILM entry at it, else once that entry is withdrawn.
    LocalLabelRelease {
        label: u32,
    },
    /// An IGP instance's pool claimed a label another instance holds:
    /// tell the holder to let it go (`LabelSpace::take_revoked`).
    LocalLabelClaimed,
    /// IS-IS publishes a per-algorithm IPv4 route snapshot. RIB
    /// shadows it in `flex_algo_routes` and re-broadcasts via
    /// `RibRx::FlexAlgoRouteAdd`. No FIB install — per-algo IPv4
    /// would collide with algo-0 in the kernel; forwarding goes
    /// through the algo-N MPLS LFIB which IS-IS already installs.
    FlexAlgoRouteAdd {
        route: crate::rib::api::FlexAlgoRoute,
    },
    /// Inverse of `FlexAlgoRouteAdd`. Either the prefix is no longer
    /// reachable in algo-N, or the algo itself has been removed from
    /// the configuration.
    FlexAlgoRouteDel {
        algo: u8,
        prefix: Ipv4Net,
    },
    /// SRv6 twin of `FlexAlgoRouteAdd`: IS-IS publishes a per-algo
    /// (prefix → node End SID) snapshot. RIB re-broadcasts it via
    /// `RibRx::FlexAlgoSrv6RouteAdd` for the colour-aware resolver. No
    /// FIB install here — the per-algo locator routes are installed by
    /// IS-IS; this is the steering metadata BGP needs to H.Encap a
    /// coloured service route toward the destination node's End SID.
    FlexAlgoSrv6RouteAdd {
        route: crate::rib::api::FlexAlgoSrv6Route,
    },
    FlexAlgoSrv6RouteDel {
        algo: u8,
        prefix: ipnet::IpNet,
    },
    BridgeAdd {
        name: String,
        config: BridgeConfig,
    },
    BridgeDel {
        name: String,
    },
    VlanAdd {
        name: String,
        config: VlanConfig,
    },
    VlanDel {
        name: String,
    },
    BlockAdd {
        name: String,
        config: BlockConfig,
    },
    BlockDel {
        name: String,
    },
    LocatorAdd {
        name: String,
        config: LocatorConfig,
    },
    LocatorDel {
        name: String,
    },
    /// RFC 9524 Replication segment (operator `replication-segment` config):
    /// register the local `End.Replicate` SID and tee its branch set to
    /// cradle's `REPL_SEG`. `ReplSegAdd` replaces any prior segment of `name`.
    ReplSegAdd {
        name: String,
        config: ReplSegConfig,
    },
    ReplSegDel {
        name: String,
    },
    /// One-time per-protocol registration of the SR return channel. The
    /// channel carries `RibSrRx` updates for any block / locator the
    /// protocol later watches.
    SrSubscribe {
        proto: String,
        tx: UnboundedSender<RibSrRx>,
    },
    /// Register interest in a named block. Triggers an immediate push of
    /// the current `Rib::blocks.get(name)` value (Some or None) and any
    /// subsequent updates.
    SrBlockWatch {
        proto: String,
        name: String,
    },
    SrBlockUnwatch {
        proto: String,
        name: String,
    },
    SrLocatorWatch {
        proto: String,
        name: String,
    },
    SrLocatorUnwatch {
        proto: String,
        name: String,
    },
    /// Next-Hop Tracking: register interest in resolving `nh` against
    /// the table selected by `vrf_id` (0 = the global table, else a
    /// VRF's kernel table id). Triggers an immediate
    /// `RibRx::NexthopUpdate` back to `proto` and subsequent updates
    /// whenever the covering route changes. Registrations are
    /// deduplicated + refcounted per (vrf, nexthop) in `Rib::nht`.
    NexthopRegister {
        proto: String,
        nh: std::net::IpAddr,
        vrf_id: u32,
    },
    /// Fast-reroute switchover trigger (see
    /// `docs/design/nexthop-protect-kernel-failover.md`): the sender
    /// detected a primary-adjacency failure the kernel can't see (BFD
    /// down while the link stays up) at gateway `addr`. RIB rewires
    /// every protection indirection group whose primary rides that
    /// adjacency onto its repair — one atomic kernel group-replace
    /// per group, independent of prefix count. The sender's normal
    /// SPF reconvergence then supersedes the bridge.
    // Constructed by RibClient::protect_switch, whose own
    // expect(dead_code) (callers arrive later) roots it — and
    // the construction inside keeps this variant live with it.
    ProtectSwitch {
        addr: IpAddr,
        /// Optional activation acknowledgement used by IS-IS
        /// micro-loop avoidance. Legacy callers deliberately omit it.
        reply: Option<tokio::sync::oneshot::Sender<super::client::ProtectSwitchResult>>,
    },
    /// The inverse of [`Message::ProtectSwitch`]: the adjacency at
    /// `addr` is back (BFD Up while the link never went down). The
    /// switchover's ECMP leg eviction shrank kernel nexthop groups in
    /// place, and nothing else tells the RIB the leg returned — the
    /// eviction only drains via refcnt if reconvergence happens to
    /// rewrite the affected prefixes, which it does not when SPF's
    /// post-recovery result equals what the RIB already holds. Without
    /// this the group stays shrunk indefinitely: the RIB shows every
    /// leg while the kernel forwards over a subset.
    ProtectRestore {
        addr: IpAddr,
    },
    /// Drop `proto`'s interest in `nh`; the tracking entry is removed
    /// once its last watcher unregisters.
    NexthopUnregister {
        proto: String,
        nh: std::net::IpAddr,
        vrf_id: u32,
    },
    /// Return a label block `[start, start+size)` a protocol took from
    /// the shared [`super::label_space::LabelSpace`] (BGP's label chunks)
    /// to the pool, once every label in it is free. `proto_cleanup` is
    /// the backstop for a proto that exits without releasing.
    LabelBlockRelease {
        proto: String,
        start: u32,
        size: u32,
    },
    /// Register an allocated SRv6 SID. Owners (IS-IS, OSPF, BGP) push
    /// one of these whenever they carve a function out of a locator;
    /// the RIB stores it for `show segment-routing srv6 sid`.
    SidAdd {
        sid: Sid,
    },
    SidDel {
        addr: std::net::Ipv6Addr,
    },
    /// Install a mirror-context route for IS-IS egress protection: in
    /// `context_table`, route the protected egress's locator `prefix` to
    /// a seg6local End.DT46 that decaps into the local VRF named
    /// `vrf_name`. The RIB resolves `vrf_name` to its kernel table id and
    /// the seg6 device before pushing to the FIB; a not-yet-known VRF is
    /// skipped (a later reconcile re-sends it).
    MirrorRouteAdd {
        prefix: ipnet::Ipv6Net,
        context_table: u32,
        vrf_name: String,
    },
    MirrorRouteDel {
        prefix: ipnet::Ipv6Net,
        context_table: u32,
    },
    /// Reset the local node's Mirror SID egress-protection registrations:
    /// every `(protected_locator, mirror_sid)` a peer advertised. IS-IS
    /// recomputes the full set on each SPF and sends it here. The RIB
    /// matches a protected locator against its *own* End.DT46 service SIDs
    /// — so a SID inside a protected locator is redirected (via
    /// `End.B6.Encaps` to the Mirror SID) when its CE-facing VRF can no
    /// longer deliver (PE-CE link down), and restored when it recovers.
    /// This is egress *link* protection: the protected egress (PEA) acts
    /// as its own PLR.
    EgressProtectSet {
        protections: Vec<(ipnet::Ipv6Net, std::net::Ipv6Addr)>,
    },
    /// SR-MPLS Mirror Context egress link protection: the local node is
    /// protected — each `(context_label, protector_loopback)` says that on
    /// a PE-CE link failure its per-VRF VPN-label ILM should be swapped to
    /// push `context_label` toward `protector_loopback` (resolved to the
    /// transport LSP by the RIB). IS-IS recomputes the full set on each
    /// SPF. The RIB overrides the BGP-owned `DecapVrf` ILM for the failed
    /// VRF and restores it on recovery.
    EgressMplsProtectSet {
        protections: Vec<(u32, std::net::Ipv4Addr)>,
    },
    VxlanAdd {
        name: String,
        config: VxlanConfig,
    },
    VxlanDel {
        name: String,
    },
    VrfAdd {
        name: String,
    },
    VrfDel {
        name: String,
    },
    /// Replace the route-target sets for `name`. Emitted by
    /// `VrfBuilder::commit` on every commit cycle so the RIB
    /// state stays a snapshot of the staged config. Carries every
    /// (afi, kind) tuple in one message so the receiving end
    /// updates atomically — no risk of a half-updated state being
    /// observed by a subscriber that drains the channel between
    /// individual mutations.
    VrfRouteTargets {
        name: String,
        ipv4_import_rts: std::collections::BTreeSet<bgp_packet::RouteDistinguisher>,
        ipv4_export_rts: std::collections::BTreeSet<bgp_packet::RouteDistinguisher>,
        ipv6_import_rts: std::collections::BTreeSet<bgp_packet::RouteDistinguisher>,
        ipv6_export_rts: std::collections::BTreeSet<bgp_packet::RouteDistinguisher>,
        mup_import_rts: std::collections::BTreeSet<bgp_packet::RouteDistinguisher>,
        mup_export_rts: std::collections::BTreeSet<bgp_packet::RouteDistinguisher>,
        evpn_import_rts: std::collections::BTreeSet<bgp_packet::RouteDistinguisher>,
        evpn_export_rts: std::collections::BTreeSet<bgp_packet::RouteDistinguisher>,
    },
    /// Configured `vrf <name> router-id` snapshot from the VRF config
    /// builder, sent on commit after `VrfAdd` (same ordering contract
    /// as `VrfRouteTargets`). `None` means the leaf is absent —
    /// fall back to the derived per-VRF pick.
    VrfRouterId {
        name: String,
        router_id: Option<Ipv4Addr>,
    },
    /// Per-VRF RFC 3443 MPLS TTL model (`vrf <name> mpls ttl propagate`).
    /// `None` = inherit the global model. Emitted after `VrfAdd`.
    VrfMplsTtl {
        name: String,
        model: Option<TtlModel>,
    },
    /// Bind / unbind an interface to a VRF master device.
    /// `vrf == Some(name)` enslaves; `vrf == None` clears the binding
    /// (sets IFLA_MASTER = 0). The handler tolerates the interface or
    /// the VRF not yet existing in our tables and stages the intent in
    /// `pending_vrf_bind` so it fires when the missing piece arrives.
    LinkVrfBind {
        ifname: String,
        vrf: Option<String>,
    },
    /// Bind / unbind an interface to a bridge master device
    /// (`ip link set <ifname> master <bridge>` / `... nomaster`).
    /// `bridge == Some(name)` enslaves to that bridge; `None` detaches
    /// (sets IFLA_MASTER = 0). Like `LinkVrfBind`, the handler tolerates
    /// the interface or the bridge not yet existing in our tables and
    /// stages the intent in `pending_bridge_bind`, firing it when the
    /// missing kernel device appears via `link_add`.
    LinkBridgeBind {
        ifname: String,
        bridge: Option<String>,
    },
    /// Re-apply the VRF binding `pending_vrf_bind` records for `ifname`
    /// when this is handled. Queued by `link_add` and `VrfAdd` when a
    /// missing piece may have arrived; reading the intent at handling time
    /// keeps a binding withdrawn in between from coming back.
    LinkVrfReplay {
        ifname: String,
    },
    /// The bridge twin of `LinkVrfReplay`, for `pending_bridge_bind`.
    LinkBridgeReplay {
        ifname: String,
    },
    EvpnMacAdd(crate::rib::evpn::MacRoute),
    EvpnMacDel(crate::rib::evpn::MacRouteKey),
    KernelRouteExchange(bool),
    /// A remote PE joined/left a VNI's BUM flood set (EVPN Type-3 with an
    /// SRv6 `End.DT2M` SID, RFC 9252 §6.4) — teed to cradle as a BUM
    /// replication slot (per-copy MAC-in-SRv6 encap in the flood list).
    CradleReplAdd {
        vni: u32,
        sid: std::net::Ipv6Addr,
    },
    CradleReplDel {
        vni: u32,
        sid: std::net::Ipv6Addr,
    },
    /// The MPLS flavor (RFC 7432): a remote PE joined/left a bridge domain's
    /// BUM flood set, advertising `label` as the service label to impose on
    /// BUM toward it (the Type-3 PMSI's label field). Teed to cradle as a
    /// replication slot — per-copy MPLS encap in the flood list.
    CradleReplAddMpls {
        bd: u32,
        pe: IpAddr,
        label: u32,
    },
    CradleReplDelMpls {
        bd: u32,
        pe: IpAddr,
    },
    /// RFC 7432 §8.3 (EVPN over MPLS): a replication slot toward PE `pe`
    /// for bridge domain `bd` that serves Ethernet Segment `esi` alone —
    /// its copies carry `pe`'s ESI label for the segment (`esi_label`)
    /// under its BUM `label`, so `pe` withholds them from the segment.
    CradleReplAddMplsEs {
        bd: u32,
        pe: IpAddr,
        label: u32,
        esi: String,
        esi_label: u32,
    },
    CradleReplDelMplsEs {
        bd: u32,
        pe: IpAddr,
        esi: String,
    },
    /// EVPN E-Tree over MPLS (RFC 8317 §4.2): the leaf-label slot toward
    /// `pe` for bridge domain `bd` — BUM from local leaf ports only, each
    /// copy carrying `pe`'s `leaf_label` under its BUM `label`. cradle then
    /// keeps leaf BUM off the PE's other slots.
    CradleReplAddMplsLeaf {
        bd: u32,
        pe: IpAddr,
        label: u32,
        leaf_label: u32,
    },
    CradleReplDelMplsLeaf {
        bd: u32,
        pe: IpAddr,
    },
    /// EVPN E-Tree over MPLS (RFC 8317 §4.2): the leaf label this PE
    /// advertises, teed as `SetEtreeLeafLabel` for decap (0 = none).
    EtreeLeafLabel {
        label: u32,
    },
    /// EVPN E-Tree over SRv6 (RFC 8317, RFC 8986 §4.12): the leaf argument
    /// this PE advertises, teed as `SetEtreeLeafArg` for decap (0 = none).
    EtreeLeafArg {
        arg: u32,
    },
    /// EVPN E-Tree: the kernel bridge's guard on a leaf AC while cradle
    /// does not switch it (`FibHandle::bridge_port_etree_guard`), from the
    /// cradle supervisor.
    EtreeBridgePort {
        ifindex: u32,
        isolated: bool,
        blocked: Option<bool>,
    },
    /// EVPN E-Tree over SRv6: the leaf slot toward the PE whose End.DT2M
    /// SID for bridge domain `bd` is `sid` — BUM from local leaf ports only,
    /// sent to `leaf_sid` (that SID with the PE's leaf argument placed).
    CradleReplAddSrv6Leaf {
        bd: u32,
        sid: std::net::Ipv6Addr,
        leaf_sid: std::net::Ipv6Addr,
    },
    CradleReplDelSrv6Leaf {
        bd: u32,
        sid: std::net::Ipv6Addr,
    },
    /// EVPN E-Tree over VXLAN (RFC 8317, the V1+ scheme): the PE at VTEP
    /// `remote` is (`leaf_only`), or is no longer, leaf-only in bridge
    /// domain `bd` — its IMET carries the E-Tree EC with the Leaf flag.
    /// Teed as `SetEtreeRemote`.
    CradleEtreeRemote {
        bd: u32,
        remote: IpAddr,
        leaf_only: bool,
    },
    /// EVPN E-Tree over SRv6 (RFC 9819 §3.2): the PE whose End.DT2M SID is
    /// `sid` gets (`root_only`), or again may get, no leaf BUM, its leaf
    /// argument not being placeable. Teed as `SetEtreeRootOnly`.
    CradleEtreeRootOnly {
        sid: std::net::Ipv6Addr,
        root_only: bool,
    },
    /// MUP `dataplane gtp` uplink decap (`H.M.GTP4.D`): a GTP-U decap PDR teed
    /// to cradle — a G-PDU on (`dst`, `teid`), arriving on a port bound to VRF
    /// table `match_vrf` (0 = global), is stripped and its inner packet
    /// forwarded in VRF `table_id`. Cradle-only (the kernel has no GTP action).
    CradleGtpPdrAdd {
        dst: IpAddr,
        teid: u32,
        table_id: u32,
        match_vrf: u32,
    },
    CradleGtpPdrDel {
        dst: IpAddr,
        teid: u32,
        match_vrf: u32,
    },
    /// EVPN VPWS (RFC 8214): bind attachment circuit `ifname` to the
    /// remote PE's service endpoint — teed to cradle as an XCONNECT entry
    /// (every AC frame encapsulates toward it, no FDB) plus the local
    /// decap for the return direction: the `End.DX2`/`End.DX2V` LocalSid
    /// (`local_sid`) under SRv6, or the VNI→AC binding (`local_vni`) under
    /// VXLAN — at most one of the two is present, per this PE's EVPN
    /// encapsulation. A non-zero `vid` scopes the binding to that 802.1Q
    /// VID (End.DX2V over VLAN table `table`). No kernel counterpart —
    /// cradle is the L2 data plane.
    XconnectAdd {
        ifname: String,
        remote: XconnectRemote,
        local_sid: Option<std::net::Ipv6Addr>,
        local_vni: Option<u32>,
        /// The IPv4 VTEP this PE advertised as the service's next hop —
        /// teed as cradle's fabric-wide `SetVtepSource` (the VXLAN decap
        /// match and outer source) before the VXLAN xconnect lands.
        local_vtep: Option<IpAddr>,
        /// The MPLS service label this PE advertised — the E-Line's local
        /// decap identity under `encapsulation mpls` (pop-to-AC ILM), the
        /// `local_sid`/`local_vni` analog; at most one of the three.
        local_label: Option<u32>,
        vid: u16,
        table: u32,
    },
    XconnectDel {
        ifname: String,
        local_sid: Option<std::net::Ipv6Addr>,
        local_vni: Option<u32>,
        local_label: Option<u32>,
        vid: u16,
        table: u32,
    },
    /// EVPN multihoming (RFC 7432 §5): the local access port(s) of Ethernet
    /// Segment `esi` (colon-hex), teed to cradle as `SetEthernetSegment`
    /// (replace semantics). No kernel counterpart — multihoming is
    /// cradle-only; the kernel bridge backend stays single-homed.
    EsSet {
        esi: String,
        ports: Vec<String>,
        /// RFC 7432 §8.3 (MPLS): our ESI label for the segment, for decap
        /// (0 = none).
        esi_label: u32,
    },
    /// Forget Ethernet Segment `esi` in the cradle datapath.
    EsDel {
        esi: String,
    },
    /// This PE's Designated Forwarder role for segment `esi` in bridge
    /// domain `bd` (RFC 7432 §8.5), teed as `SetEsRole`: `df == false` is
    /// the non-DF BUM filter, `true` clears it.
    EsRole {
        esi: String,
        bd: u32,
        df: bool,
        /// Single-active redundancy (RFC 7432 §14.1.1): a non-DF port is a
        /// standby that blocks both directions, not only BUM.
        single_active: bool,
    },
    /// The other PEs on segment `esi` (their VTEP / overlay source
    /// addresses, from the Type-4 routes; replace semantics), teed as
    /// `SetEsPeers` — cradle's split-horizon / local-bias peer list
    /// (RFC 8365 §8.3.1).
    EsPeers {
        esi: String,
        vteps: Vec<IpAddr>,
    },
    /// The Ethernet Segment nexthop group for one bridge domain (RFC 7432
    /// §8.4 aliasing): every PE with a live per-ES A-D and a per-EVI A-D
    /// for `bd` on `esi`. Replace semantics; empty = no group. Teed as
    /// `SetEsNhg`; MACs on the segment in `bd` then install through the
    /// group (`FdbRemote.esi`) and one update moves them all (§8.2).
    EsNhg {
        esi: [u8; 10],
        bd: u32,
        /// Ordered: under `single_active` the first member is the primary
        /// (the DF, the PE advertising the segment's MACs) and the rest
        /// the backup path (RFC 7432 §14.1.1).
        members: Vec<EsNhgMember>,
        single_active: bool,
        /// The segment signals its roles and **no** attached PE claims to
        /// forward this bridge domain (every one advertises P=0/B=0). The
        /// members list is empty, but this is not the same as the group
        /// being deleted: a deleted group falls back to installing each MAC
        /// toward the PE that advertised it, which here would send traffic
        /// to a PE that explicitly declared itself non-designated. While
        /// this is set the segment's MACs are installed nowhere.
        blocked: bool,
    },
    /// MUP `dataplane gtp` downlink encap (`GTP4.E`): a GTP-U encap route teed
    /// to cradle — traffic to `prefix` in VRF `table_id` is wrapped in outer
    /// IPv4 + UDP(2152) + GTP-U(`teid`) toward `gtp_dst` (sourced from
    /// `gtp_src`) over the resolved v4 underlay `gw`/`oif`. Cradle-only.
    CradleGtpEncapAdd {
        prefix: ipnet::IpNet,
        table_id: u32,
        gtp_src: IpAddr,
        gtp_dst: IpAddr,
        teid: u32,
        gw: Option<IpAddr>,
        oif: u32,
    },
    CradleGtpEncapDel {
        prefix: ipnet::IpNet,
        table_id: u32,
    },
    /// A MAC the cradle eBPF datapath learned on a local L2 port (via the
    /// `WatchFdb` stream). Re-emitted to EVPN subscribers as a synthesized
    /// `RibRx::FdbAdd` — the cradle analogue of a kernel bridge FDB learn —
    /// so BGP originates a Type-2 for it.
    CradleFdbLearn {
        vni: u32,
        mac: MacAddr,
        /// The port the datapath learned it on, or 0 when cradle did not
        /// report one (an older cradle, or a learn it could not attribute).
        /// Zero flows through as "no port", which BGP reads as single-homed.
        ifindex: u32,
    },
    /// A cradle-learned MAC aged out (idle past `fdb_age_secs`) — withdraw
    /// its Type-2 by re-emitting the same synthesized entry as a
    /// `RibRx::FdbDel`.
    CradleFdbAge {
        vni: u32,
        mac: MacAddr,
    },
    /// The cradle engine (re)became ready — sent by the `system ebpf`
    /// supervisor task on every `EngineEvent::Up` (respawn after a crash,
    /// takeover of a dead adopted instance, or an external engine that
    /// started or restarted). A fresh engine has empty maps, so the tee
    /// replays its entire mirrored state (`CradleFib::replay`); without
    /// this the datapath would stay empty until natural route churn.
    ///
    /// `endpoint` is the engine which came up: a tee to it sends from now
    /// on. `resync` says that the supervisor began a resync with it
    /// (`fib::cradle::resync_begin`): the engine kept what an earlier
    /// zebra-rs programmed, and the RIB ends the resync when it has sent
    /// what it wants there ([`Rib::cradle_resync_end`]).
    CradleEngineUp {
        endpoint: String,
        resync: bool,
    },
    /// The tee was made anew by configuration and holds nothing: send it
    /// what the RIB has. The same replay as for [`Self::CradleEngineUp`],
    /// which says nothing of the engine.
    CradleTeeReplay,
    /// Re-tee every installed route to a freshly-(re)pointed FPM tee.
    /// A new tee starts with an empty mirror, so routes installed before
    /// `system fpm enabled` would otherwise never reach fpmsyncd until
    /// they happened to churn.
    FpmResync,
    MdbAdd {
        vni: u32,
        group: IpAddr,
        source: Option<IpAddr>,
        ifindex: u32,
        seq: u32,
    },
    MdbDel {
        vni: u32,
        group: IpAddr,
        source: Option<IpAddr>,
        ifindex: u32,
    },
    /// Install (`SmetInstall`) or remove (`SmetRemove`) a selective EVPN
    /// multicast forwarding entry from a received Type-6 SMET route:
    /// deliver `(source, group)` in `vni` toward the remote VTEP `dst`
    /// (the SMET originator). The RIB resolves `vni` to its local
    /// `(bridge, vxlan-port)` and programs the kernel bridge MDB.
    SmetInstall {
        vni: u32,
        group: IpAddr,
        source: Option<IpAddr>,
        dst: IpAddr,
    },
    SmetRemove {
        vni: u32,
        group: IpAddr,
        source: Option<IpAddr>,
        dst: IpAddr,
    },
    Shutdown {
        tx: oneshot::Sender<()>,
    },
    Resolve,

    /// Try the throw routes the kernel refused again
    /// (`FibHandle::sid_throws_retry`).
    SidThrowsRetry,
    /// A retired SRGB's hold ran out: reserve the SR blocks again
    /// without it.
    ReserveSrBlocks,
    /// Register a subscriber. Sent by
    /// [`crate::config::ConfigManager::subscribe_to_rib`] right after
    /// it has allocated a `ProtoId` and built the matching
    /// [`crate::rib::client::RibClient`]. RIB inserts the row in
    /// both the typed `client_registry` (keyed by `proto_id`) and
    /// the legacy `redists` map (keyed by proto name), then drives
    /// the link / addr / VXLAN / FDB / router-id initial-state
    /// replay before terminating with `RibRx::EoR`.
    Subscribe {
        proto_id: ProtoId,
        proto: String,
        tx: UnboundedSender<RibRx>,
        /// VRF the subscriber's installs should land in (kernel
        /// `rtm_table` id; `0` = default-VRF). Recorded on the
        /// `Subscriber` row so the inbound dispatcher can pick the
        /// right per-VRF table without a name-based lookup.
        vrf_id: u32,
        /// Receive link lifecycle events for every VRF, not just
        /// `vrf_id` (see `Subscriber::global_links`).
        global_links: bool,
    },

    // ---- redistribute subscription messages ----------------------
    //
    // Per-(proto, AFI, rtype) subscriptions. Subtype is a wildcard
    // set (empty = match every subtype under `rtype`). Self-route
    // filtering (route's rtype belonging to the subscriber's proto)
    // is enforced unconditionally by RIB before any other check.
    // No consumer wired yet — the walker / steady-state hook and the
    // per-protocol senders land in follow-ups.
    /// Walk the FIB for the current matching set, then keep delivering
    /// future deltas for `(proto, afi, rtype)` with subtype filtered
    /// by `subtypes`. Empty `subtypes` is wildcard. Triggers a bulk
    /// replay followed by a `BulkPhase::Eor` marker.
    RedistAdd {
        proto: String,
        afi: super::RedistAfi,
        rtype: RibType,
        subtypes: BTreeSet<super::RibSubType>,
    },
    /// Replace the previous `subtypes` set for the same
    /// `(proto, afi, rtype)` row. RIB diffs old vs new:
    ///   - removed subtypes → RouteDel of their matching prefixes;
    ///   - added subtypes → walk-and-replay of those prefixes.
    ///
    /// No-op on identical sets. Issuing RedistUpdate for a row that
    /// was never RedistAdd'd is treated as RedistAdd.
    RedistUpdate {
        proto: String,
        afi: super::RedistAfi,
        rtype: RibType,
        subtypes: BTreeSet<super::RibSubType>,
    },
    /// Tear down a redistribute subscription. RIB sends RouteDel for
    /// every currently-matched prefix (in chunks ending in
    /// `BulkPhase::Eor`) so the consumer can withdraw without having
    /// to remember its own per-filter state.
    RedistDel {
        proto: String,
        afi: super::RedistAfi,
        rtype: RibType,
    },
    /// Watch the default route (0.0.0.0/0 or ::/0) for
    /// `default-information originate` tracking: RIB replays the
    /// current default (if any, self-routes excluded) and keeps
    /// delivering RouteAdd/RouteDel for the default prefix from any
    /// source protocol.
    RedistDefaultAdd {
        proto: String,
        afi: super::RedistAfi,
    },
    /// Subscribe to `redistribute table <id>`: routes the kernel
    /// holds in the non-main, non-VRF routing table `table_id`
    /// (installed externally, e.g. `ip route ... table N`). RIB
    /// replays the table's current contents as
    /// `RibRx::TableRouteAdd` batches ending in `BulkPhase::Eor`,
    /// then streams deltas. v4-only today (FRR parity: only ospfd
    /// has a `table` redistribute source).
    RedistTableAdd {
        proto: String,
        table_id: u32,
    },
    /// Tear down a table subscription. RIB replays the table's
    /// current contents as `TableRouteDel` (ending in Eor) so the
    /// consumer can withdraw without duplicating per-table state.
    RedistTableDel {
        proto: String,
        table_id: u32,
    },
    /// Tear down a default-route watch. No Del replay: the default
    /// prefix may also be covered by an overlapping per-rtype
    /// subscription, so cache cleanup is the consumer's job.
    RedistDefaultDel {
        proto: String,
        afi: super::RedistAfi,
    },
    /// Tear down all RIB state owned by a protocol whose task is
    /// being despawned (`no router bgp` / `no router isis` / `no
    /// router ospf`). Withdraws every route / ILM whose `rtype`
    /// matches, drops the redist sender, and clears SR watchers
    /// registered under the proto name. Idempotent.
    ProtoCleanup {
        proto: String,
    },
    /// Withdraw what is left of the routes of `rtype` an earlier run of
    /// zebra-rs left in the kernel (`RibEntry::stale`) — in the sender's
    /// table, IPv6 when `v6`, else IPv4. The protocol sends it once its
    /// own routes are in: those replaced the leftovers they cover, and
    /// the rest lead nowhere now (RFC 3623 §2.3 (4)).
    SweepStale {
        rtype: RibType,
        v6: bool,
    },
    /// The startup grace period ended: withdraw the leftovers of an
    /// earlier run (statics, IS-IS, VRF BGP) no protocol has replaced.
    /// Sent once by the event loop, `leftover_sweep_time` after the dump.
    SweepLeftovers,
}

impl Message {
    /// Whether this message programs a forwarding entry into the kernel
    /// FIB/LFIB. Used by [`crate::rib::client::RibClient`] to drop only
    /// forwarding installs when a subscriber asks to stay out of the
    /// data path (BGP route reflector `no-fib-install`); withdrawals and
    /// every control-plane message return `false` so they still flow.
    pub fn is_fib_install(&self) -> bool {
        matches!(
            self,
            Message::Ipv4Add { .. }
                | Message::Ipv6Add { .. }
                | Message::Ipv4AddVrf { .. }
                | Message::Ipv6AddVrf { .. }
                | Message::IlmAdd { .. }
        )
    }
}

#[derive(Default, Debug, Clone, PartialEq)]
pub enum IlmType {
    #[default]
    None,
    Node(u32),
    Adjacency(u32),
    /// BGP/MPLS-VPN per-VRF decap (RFC 4364). The kernel pops
    /// the label and routes the inner packet through the VRF
    /// master device, which lands the lookup in
    /// `vrf_tables[table_id]`. `vrf_ifindex` is the kernel
    /// ifindex of the VRF master (e.g. `ip link show vrf-blue`);
    /// `table_id` is informational only (the netlink action
    /// keys off the Oif, not the table id), but the show path
    /// renders it for operators.
    DecapVrf {
        table_id: u32,
        vrf_ifindex: u32,
    },
    /// IS-IS SR-MPLS Mirror Context label (RFC 8679 egress protection):
    /// the protector (PEB) pops the context label a failed egress's PLR
    /// pushed and delivers the inner packet into the dual-homed VRF.
    /// Netlink-identical to [`IlmType::DecapVrf`] (pop + `Oif(vrf_ifindex)`
    /// so the inner packet lands in `vrf_tables[table_id]`) — a distinct
    /// variant only so show output and ILM selection can tell a context
    /// label from a BGP VPN label. The egress-link-protection model (the
    /// protected egress redirects and strips its own VPN label, like the
    /// SRv6 End.B6.Encaps path) means the protector only ever pops this
    /// one label; the two-label node-protection variant (a context label
    /// over the egress's VPN label) needs the Linux global-ILM
    /// approximation and is deferred.
    ContextLabel {
        table_id: u32,
        vrf_ifindex: u32,
    },
    /// BGP Labeled-Unicast transit swap (RFC 3107 / RFC 8277): the
    /// kernel swaps the incoming local label for the next-hop's outgoing
    /// label stack (`nexthop.mpls_label`) and forwards toward the
    /// resolved egress. The netlink action is the generic `NewDestination`
    /// swap (same path as Node/Adjacency); this variant only labels the
    /// owner for show output and ILM selection.
    Swap,
    /// EVPN-over-MPLS per-EVI decap (RFC 7432): pop the EVI service label
    /// and **bridge** the exposed Ethernet frame in bridge domain `bd`. The
    /// L2 counterpart of [`IlmType::DecapVrf`].
    ///
    /// Unlike every other variant this one is **never programmed into the
    /// kernel** — Linux has no action that pops an MPLS label and hands the
    /// frame to a bridge, which is exactly why EVPN-over-MPLS L2 was
    /// previously unsupported. It exists only to be teed to the cradle eBPF
    /// data plane (`MPLS_OP_POP_L2`), the same way the SRv6 `End.DT2U` /
    /// `End.DT2M` local SIDs skip netlink because the kernel has no
    /// seg6local action for them.
    DecapBd {
        bd: u32,
    },
}

/// All ILM candidates competing for a single incoming label. Mirrors
/// `RibEntries` for the IP table: every protocol that claims a label
/// contributes one entry, and `ilm_next` picks the best by admin
/// distance. At most one entry is `selected` and installed to the
/// kernel LFIB (the kernel holds a single AF_MPLS route per label).
pub type IlmEntries = Vec<IlmEntry>;

#[derive(Default, Debug, Clone)]
pub struct IlmEntry {
    pub rtype: RibType,
    pub ilm_type: IlmType,
    pub nexthop: Nexthop,
    /// Egress interface the operator named on a static label binding
    /// (`mpls label ... nexthop <gw> interface <name>`), resolved to the
    /// nexthop's ifindex by `Rib::ilm_add`. `None` for every other
    /// producer — IGP ILMs carry their adjacency ifindex directly, and an
    /// unnamed static nexthop deliberately stays oif-less (FIB-assisted
    /// pop). Single-nexthop bindings only; ECMP members ignore it.
    pub nexthop_ifname: Option<String>,
    /// Administrative distance, mirroring the IP RIB convention
    /// (static 1, OSPF 110, IS-IS 115, BGP 20). Set by
    /// `IlmEntry::new` from the owning `rtype`. Primary tie-break key
    /// for ILM RIB selection.
    pub distance: u8,
    /// Path metric, the second tie-break key (after distance, before
    /// rtype) in `ilm_next`. Defaults to 0; producers don't yet stamp
    /// a per-label cost onto the ILM, so today it only disambiguates
    /// same-distance candidates from the same protocol.
    pub metric: u32,
    /// True for the winning candidate at this label — the one
    /// installed to the kernel LFIB. Set by `Rib::ilm_select_sync`.
    pub selected: bool,
    /// The pop delivers locally: the nexthop egress is a loopback
    /// (a node's own prefix-SID / UHP entry), so whatever sits under
    /// the label is also ours. Stamped by `Rib::ilm_add` from the
    /// link table — producers install the loopback nexthop the
    /// kernel LFIB needs and don't set this themselves. The cradle
    /// tee keys on it: a local pop must NOT be teed with the
    /// loopback nexthop (the eBPF pop-and-forward would try to
    /// resolve an L2 neighbor on `lo` and punt); it becomes a
    /// nexthop-less pop so the data plane's chained-pop path
    /// continues into the label(s)/IP underneath.
    pub local_pop: bool,
    /// The subscription that installed this candidate, stamped by
    /// `Rib::process_inbound` from its envelope; `None` for the RIB's own
    /// (static label bindings). Candidates are keyed by owner as well as
    /// `rtype`, so one instance's withdrawal never removes another's:
    /// OSPFv2 and OSPFv3 both install as `RibType::Ospf`.
    pub owner: Option<crate::rib::client::ProtoId>,
    /// An ILM an earlier run of zebra-rs left in the kernel, found by the
    /// startup dump (`Rib::ilm_leftover`): already installed, under its
    /// protocol's `rtype`. Any live candidate installed at the label takes
    /// its place; one nobody replaces is swept (`Rib::ilm_sweep_leftovers`).
    pub stale: bool,
}

impl IlmEntry {
    pub fn new(rtype: RibType) -> Self {
        Self {
            rtype,
            ilm_type: IlmType::None,
            nexthop: Nexthop::default(),
            nexthop_ifname: None,
            distance: ilm_distance(rtype),
            metric: 0,
            selected: false,
            local_pop: false,
            owner: None,
            stale: false,
        }
    }
}

/// A kernel-reported unreachable route that is no earlier run's leftover:
/// another program's. A leftover is stale: a static route's from the
/// startup dump (`leftover_rtype`), a delegated prefix's because the
/// route record named it.
fn foreign_unreachable(route: &crate::fib::FibRoute) -> bool {
    !route.entry.stale && route.entry.nexthop.is_unreachable()
}

/// Default administrative distance for an ILM entry owned by `rtype`,
/// following the same FRR/Cisco convention as the IP RIB. BGP uses the
/// eBGP value (20); VPN decap labels are uniquely owned, so the
/// eBGP/iBGP split doesn't apply at the LFIB.
fn ilm_distance(rtype: RibType) -> u8 {
    match rtype {
        RibType::Kernel | RibType::Connected => 0,
        RibType::Static => 1,
        RibType::Ospf => 110,
        RibType::Isis => 115,
        RibType::Bgp => 20,
        RibType::Dhcp | RibType::DhcpClient | RibType::Ra => 254,
        RibType::Other(_) => 255,
    }
}

#[derive(Debug, Clone)]
pub struct MacEntry {
    /// Every overlay destination currently advertised for this MAC.
    ///
    /// More than one only under RFC 7432 §8.4 aliasing: several PEs
    /// attached to the same Ethernet Segment can each be a valid way to
    /// reach it. A MAC that is single-homed, or whose advertisements
    /// disagree about the segment, holds exactly one — see `mac_add` for
    /// the rule that decides between coexisting and replacing.
    ///
    /// Ordered, so "which destination do we install" is deterministic
    /// rather than dependent on arrival order.
    pub dests: BTreeSet<MacDest>,
    /// The Ethernet Segment every destination in `dests` sits on, or
    /// `None` when single-homed. The all-zero ESI is normalized to `None`
    /// on the way in — on the wire it means "no segment", and letting it
    /// through as a value would make unrelated single-homed MACs look
    /// like segment mates.
    pub esi: Option<[u8; 10]>,
    pub flags: u8,
    pub seq: u32,
    pub installed: bool,
    /// EVPN multihoming: `esi` is a segment this node is attached to and
    /// this is our access port on it — the MAC is reached over the port,
    /// not the overlay (RFC 7432 §8.4). Set by BGP, which alone knows the
    /// local segments; the overlay `dests` are still recorded for `show`.
    pub local_port: Option<String>,
    /// The kernel deleted the row a local learn had put in place of the
    /// one programmed from this entry (the host left this node), so the
    /// bridge has no row for the MAC: the next reprogram installs it even
    /// if the binding is unchanged (`Rib::mac_reprogram`). Not part of
    /// `programs_as`.
    pub kernel_row_lost: bool,
}

/// One overlay destination for a MAC. The three encapsulations are
/// mutually exclusive — a route supplies exactly one — so they are an
/// enum rather than three `Option`s that must not disagree.
///
/// `Ord` is derived and load-bearing: it gives `MacEntry::dests` a stable
/// order, which is what makes destination selection reproducible.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum MacDest {
    /// EVPN over VXLAN (RFC 8365): the remote VTEP.
    Vxlan { vtep: IpAddr },
    /// EVPN over SRv6 (RFC 9252): the remote PE's `End.DT2U` L2 service
    /// SID (the all-ones BUM sentinel rides `End.DT2M`).
    Srv6 { sid: std::net::Ipv6Addr },
    /// EVPN over MPLS (RFC 7432): the remote PE and its EVI service
    /// label, imposed under the transport LSP that reaches the PE.
    Mpls { pe: IpAddr, label: u32 },
}

impl MacEntry {
    /// The entry a first advertisement for this MAC creates.
    pub fn new(dest: Option<MacDest>, esi: Option<[u8; 10]>, flags: u8, seq: u32) -> Self {
        Self {
            dests: dest.into_iter().collect(),
            esi: normalize_esi(esi),
            flags,
            seq,
            installed: false,
            local_port: None,
            kernel_row_lost: false,
        }
    }

    /// Fold a further advertisement for the same MAC into this entry.
    /// Returns `false` when it was a stale mobility duplicate and ignored.
    ///
    /// RFC 7432 §7.7: a MAC advertised by another PE **on the same
    /// Ethernet Segment** has not moved — it is multihomed, and both PEs
    /// are valid ways to reach it (§8.4 aliasing). Sequence numbers do not
    /// arbitrate between segment mates, so the mobility guard deliberately
    /// does not apply to that case; treating it as a move is how a
    /// multihomed MAC ends up pinned to whichever PE advertised last.
    ///
    /// Anything else is a move — a different segment, or either side
    /// single-homed — where the highest sequence number wins outright and
    /// the previous destinations are replaced rather than joined.
    pub fn absorb(
        &mut self,
        dest: Option<MacDest>,
        esi: Option<[u8; 10]>,
        flags: u8,
        seq: u32,
    ) -> bool {
        let esi = normalize_esi(esi);
        if esi.is_some() && self.esi == esi {
            if let Some(dest) = dest {
                // A destination we already had leaves the installed state
                // alone; a new one means the FIB is now behind.
                self.installed &= !self.dests.insert(dest);
            }
            self.seq = self.seq.max(seq);
            self.flags = flags;
            return true;
        }
        if seq < self.seq {
            return false;
        }
        self.dests.clear();
        self.dests.extend(dest);
        self.esi = esi;
        self.flags = flags;
        self.seq = seq;
        self.installed = false;
        true
    }

    /// The destination the FIB installs: the first, which is well-defined
    /// because `dests` is ordered.
    pub fn installed_dest(&self) -> Option<MacDest> {
        self.dests.first().copied()
    }

    /// A sticky (static) MAC, RFC 7432 §7.7.
    fn is_sticky(&self) -> bool {
        self.flags & super::evpn::MAC_FLAG_STICKY != 0
    }

    /// Whether programming this entry would program the same thing as
    /// `other`.
    fn programs_as(&self, other: &MacEntry) -> bool {
        (
            &self.dests,
            self.esi,
            self.flags,
            self.seq,
            &self.local_port,
        ) == (
            &other.dests,
            other.esi,
            other.flags,
            other.seq,
            &other.local_port,
        )
    }
}

/// The all-zero ESI means "no Ethernet Segment", not a segment whose id
/// happens to be zero. Normalizing on the way in keeps unrelated
/// single-homed MACs from looking like segment mates to `absorb`.
fn normalize_esi(esi: Option<[u8; 10]>) -> Option<[u8; 10]> {
    esi.filter(|esi| esi != &[0u8; 10])
}

impl MacDest {
    /// The destination a `MacAdd` describes, or `None` for an entry with
    /// no overlay destination at all (a locally-learned MAC).
    ///
    /// Ordered by how the FIB dispatches: an SRv6 service SID wins over a
    /// VXLAN VTEP because the SID is what selects the cradle L2 tee, and
    /// a route carrying one is EVPN-over-SRv6 whatever else it carries.
    pub fn from_parts(
        tunnel_endpoint: Option<IpAddr>,
        srv6_sid: Option<std::net::Ipv6Addr>,
        mpls_label: Option<u32>,
    ) -> Option<Self> {
        match (srv6_sid, mpls_label, tunnel_endpoint) {
            (Some(sid), _, _) => Some(Self::Srv6 { sid }),
            (None, Some(label), Some(pe)) => Some(Self::Mpls { pe, label }),
            (None, _, Some(vtep)) => Some(Self::Vxlan { vtep }),
            (None, _, None) => None,
        }
    }

    /// Split back into the `(tunnel_endpoint, srv6_sid, mpls_label)` triple
    /// the FIB layer still takes.
    pub fn into_parts(self) -> (Option<IpAddr>, Option<std::net::Ipv6Addr>, Option<u32>) {
        match self {
            Self::Vxlan { vtep } => (Some(vtep), None, None),
            Self::Srv6 { sid } => (None, Some(sid), None),
            Self::Mpls { pe, label } => (Some(pe), None, Some(label)),
        }
    }
}

/// Composite key for `Rib::neighbors`. The kernel's neighbor table mixes
/// three address families behind one RTM_NEWNEIGH; the key distinguishes
/// them while staying naturally Ord/Hash so all three can live in one
/// BTreeMap.
///
/// - `Inet` covers `AF_INET` (ARP) and `AF_INET6` (NDP) — uniqueness is
///   `(ifindex, ip)`. The `IpAddr` discriminant carries the family.
/// - `Bridge` is a row of a bridge's FDB, reported with `NDA_MASTER`
///   naming the bridge. The bridge keeps one row per `(mac, vlan)`; the
///   port is the row's value, so a MAC moving to another port replaces
///   its row. The bridge device's own addresses are rows here too.
/// - `Device` is a row of a device's own FDB (`self`), reported without
///   `NDA_MASTER`: on a VXLAN device, a MAC's remote VTEP. The vxlan
///   driver keys an entry by `(mac, source VNI)`. A unicast entry has one
///   destination, the row's value, so a row re-pointed at another VTEP
///   replaces itself. An all-zero or multicast entry lists destinations
///   (ingress replication: one per remote VTEP), and the kernel reports
///   and deletes each on its own, so each is a row of its own: `remote`
///   names it, and is `None` for every other row. `src_vni` is
///   `NDA_SRC_VNI`, which only a device in metadata mode reports. A
///   vxlan row never carries a VLAN.
///
/// A MAC on a VXLAN port has a row in each table: `mac_add` installs
/// both, and they carry different flags.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum NeighborKey {
    Inet {
        ifindex: u32,
        addr: IpAddr,
    },
    Bridge {
        bridge: u32,
        mac: MacAddr,
        vlan: Option<u16>,
    },
    Device {
        ifindex: u32,
        mac: MacAddr,
        vlan: Option<u16>,
        src_vni: Option<u32>,
        remote: Option<FdbRemote>,
    },
}

/// One destination of a VXLAN device's all-zero or multicast FDB entry,
/// as the kernel reports it: the VTEP, plus the UDP port, VNI and
/// interface towards it when they are not the device's own. The vxlan
/// driver tells two destinations of an entry apart by all four
/// (`vxlan_fdb_find_rdst`). It leaves the port and VNI out of a report
/// when they equal the device's, and refuses to change either on a live
/// device, so a destination is reported the same way every time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct FdbRemote {
    pub dst: Option<IpAddr>,
    pub port: Option<u16>,
    pub vni: Option<u32>,
    pub via: Option<u32>,
}

impl FdbRemote {
    /// The destination `nbr` reports, if its MAC is one whose entry lists
    /// several: the all-zero MAC (unknown unicast and broadcast) or a
    /// multicast one. The kernel appends destinations to these entries
    /// only (`NLM_F_APPEND`); a unicast entry has one.
    fn of(mac: MacAddr, nbr: &FibNeighbor) -> Option<Self> {
        (mac.is_multicast() || mac.octets() == [0; 6]).then_some(Self {
            dst: nbr.dst,
            port: nbr.port,
            vni: nbr.vni,
            via: nbr.via,
        })
    }
}

/// RFC 3443 MPLS label-TTL processing model (`set mpls ttl propagate`).
/// `Pipe` (the default) hides the LSP from the payload; `Uniform` exposes the
/// LSP hop count end to end. Only the cradle eBPF data plane honors it today
/// (via `Nexthop.mpls_pipe_ttl` / `Ilm.ttl_uniform`); the kernel FIB ignores
/// it. Keep the `#[default]` in sync with the YANG `default "pipe"`.
#[derive(Debug, Default, PartialEq, Eq, Clone, Copy)]
pub enum TtlModel {
    #[default]
    Pipe,
    Uniform,
}

impl TtlModel {
    pub fn from_yang(s: &str) -> Option<Self> {
        match s {
            "pipe" => Some(Self::Pipe),
            "uniform" => Some(Self::Uniform),
            _ => None,
        }
    }

    /// `true` for pipe (seed the label TTL 255, preserve the inner IP TTL);
    /// `false` for uniform (seed from the inner TTL, write it back on pop).
    pub fn is_pipe(self) -> bool {
        matches!(self, Self::Pipe)
    }
}

pub struct Rib {
    /// The cradle `WatchFdb` subscriber task (datapath MAC learning →
    /// EVPN Type-2 origination); aborted and respawned when the
    /// `system cradle grpc-endpoint` endpoint changes.
    pub cradle_fdb_watch: Option<tokio::task::JoinHandle<()>>,
    /// The engine holds state of an earlier zebra-rs which it removes when
    /// the resync ends ([`Self::cradle_resync_end`]).
    pub cradle_resync_open: bool,
    /// The leftovers of an earlier run were swept (`sweep_leftovers`): what
    /// the RIB holds from here on is what it wants forwarded.
    pub leftovers_swept: bool,
    /// `system cradle enabled` — the eBPF tee's standalone switch, for an
    /// externally-run engine.
    pub cradle_enabled: bool,
    /// `system fpm enabled` — tee FIB installs to SONiC's fpmsyncd.
    pub fpm_enabled: bool,
    /// `system fpm address` / `system fpm port`. Both optional; the
    /// defaults (127.0.0.1:2620) are where fpmsyncd runs in SONiC's bgp
    /// container.
    pub fpm_address: Option<std::net::IpAddr>,
    pub fpm_port: Option<u16>,
    /// `system ebpf enabled` — the managed-engine switch. It **implies the
    /// tee**: the operator surface is this single knob, and a supervised
    /// engine without routes would be useless. The supervisor task owns
    /// the process; this flag only folds into `cradle_endpoint()`.
    pub ebpf_enabled: bool,
    /// `system cradle grpc-endpoint <endpoint>` override. When the tee is enabled
    /// but this is unset, the endpoint defaults to `unix:cradle/grpc`.
    pub cradle_grpc: Option<String>,
    /// `mpls ttl propagate {pipe|uniform}` — the RFC 3443 label-TTL model teed
    /// to cradle's MPLS imposition/disposition. Defaults to `Pipe`. This is the
    /// FORWARDED (transit) half — cradle only ever imposes forwarded traffic.
    pub mpls_ttl_propagate: TtlModel,
    /// `mpls ttl propagate-local {pipe|uniform}` — the RFC 3443 label-TTL model
    /// for LOCALLY-ORIGINATED traffic. Applied to the host kernel's own MPLS
    /// imposition (the lwtunnel MPLS encap routes zebra tees for the router's
    /// own packets) via the global `net.mpls.ip_ttl_propagate` sysctl; the
    /// cradle data plane never imposes local-origin traffic. Defaults to
    /// `Uniform` — the kernel default, so the PE's own traceroute sees the LSP.
    pub mpls_ttl_propagate_local: TtlModel,
    pub cm: ConfigChannel,
    pub show: ShowChannel,
    pub show_cb: HashMap<String, ShowCallback>,
    pub fib: FibChannel,
    pub fib_handle: FibHandle,
    /// Subscriber registry — the sole source of truth for protocol
    /// modules attached to RIB. Populated by `Rib::subscribe`,
    /// drained by `proto_cleanup`, walked by the inbound dispatcher
    /// and the outbound `api_*` push paths.
    pub client_registry: ClientRegistry,
    /// Sender half of the `RibInbound` channel — cloned by
    /// `ConfigManager` into every `RibClient` it hands out at
    /// subscribe time.
    pub inbound_tx: UnboundedSender<RibInbound>,
    /// Receive half polled in `event_loop`. Each `RibInbound` is
    /// unwrapped and forwarded to `process_msg` exactly like the
    /// legacy `rx` channel. The `from: ProtoId` field routes
    /// per-VRF installs through the inbound dispatcher.
    pub inbound_rx: UnboundedReceiver<RibInbound>,
    /// Per-proto redistribute subscription registry. Outer key is the
    /// subscriber's protocol name (matches `Subscriber::proto`); inner
    /// map is keyed by `(afi, rtype)` and holds the subtype filter set
    /// (empty = wildcard). Updated by RedistAdd / RedistUpdate /
    /// RedistDel; consulted by `redist::notify_v*_delta`, which
    /// resolves each row's sender through `client_registry`.
    pub redist_filters: HashMap<String, super::redist::FilterMap>,
    /// Default-prefix watch registry (`default-information originate`
    /// tracking): per-proto set of AFIs for which the subscriber wants
    /// RouteAdd/RouteDel deliveries for the default route only, any
    /// rtype (self-routes excluded). Updated by RedistDefaultAdd /
    /// RedistDefaultDel; consulted by `redist::notify_v*_delta`.
    pub redist_default_watch: HashMap<String, std::collections::BTreeSet<super::RedistAfi>>,
    /// `redistribute table <id>` watches: kernel table id -> the
    /// protocols subscribed to it (`Message::RedistTableAdd`).
    pub redist_table_watch: BTreeMap<u32, std::collections::BTreeSet<String>>,
    /// v4 routes the kernel holds in non-main, non-VRF tables,
    /// stored in the redistribute delivery shape. Populated from the
    /// netlink dump/monitor (previously these routes were dropped);
    /// consulted for `RedistTableAdd` replay and kept fresh so
    /// deltas notify `redist_table_watch` subscribers.
    pub table_routes_v4: BTreeMap<u32, BTreeMap<Ipv4Net, super::link_loss::TableRouteV4>>,
    pub links: BTreeMap<u32, Link>,
    /// The interfaces that had an IPv4 address and have none left. The
    /// kernel forwards nothing by a next hop there until one is added
    /// (`rib::link_loss`). One that never had an address is not here.
    pub ipv4_unaddressed: BTreeSet<u32>,
    /// The next-hop objects of other programs, and those an earlier run
    /// left, by id (`rib::nexthop_object`).
    pub kernel_nexthops: BTreeMap<u32, FibNexthop>,
    pub bridges: BTreeMap<String, Bridge>,
    /// Desired state for config-created 802.1Q VLAN sub-interfaces,
    /// keyed by device name. Populated by `Message::VlanAdd`, removed
    /// by `Message::VlanDel`. Durable across parent-link absence:
    /// `link_add` replays creation via `vlan_apply` when a parent
    /// (re)appears — the kernel cascades VLAN children away with a
    /// deleted parent, so on its return they must be made again.
    pub vlans: BTreeMap<String, Vlan>,
    pub vxlan: BTreeMap<String, Vxlan>,
    /// Applied VRFs, keyed by name. Populated when `Message::VrfAdd`
    /// is handled (allocator hands out a fresh table id, netlink
    /// creates the kernel `vrf` master, entry is recorded here).
    /// `Message::VrfDel` removes the entry and releases the id.
    pub vrfs: BTreeMap<String, Vrf>,
    /// Per-VRF routing tables, keyed by the same `table_id` the
    /// kernel uses. Each entry holds the IPv4 + IPv6 prefix tries
    /// and the MPLS ILM map for that VRF. Created on `VrfAdd`
    /// (empty), removed on `VrfDel`. The per-`ProtoId` inbound
    /// dispatcher writes into these when a VRF-attached protocol
    /// installs a route.
    pub vrf_tables: BTreeMap<u32, VrfRibTables>,
    pub vrf_id_alloc: VrfIdAllocator,
    /// The VRF devices the startup dump found, by name, each with its
    /// table: what an earlier run left. Every VRF device of the host is
    /// zebra-rs's own. One the configuration names is used as it is and
    /// leaves this map (`vrf_named`); one nothing has named by the
    /// leftover sweep is removed there (`vrf_leftovers_remove`). Its table
    /// is reserved in `vrf_id_alloc` for as long as it is listed.
    pub vrf_leftovers: BTreeMap<String, u32>,
    /// The VRF devices of this network namespace are another program's:
    /// zebra-rs makes none, removes none and changes nothing of their
    /// tables but the routes it installs. Set with `--feature sonic`,
    /// where the `bgp` container is in the host's namespace and the VRF
    /// devices there are SONiC's: `vrfmgrd` makes one for each row of
    /// CONFIG_DB's VRF and VNET tables and numbers its table, and the
    /// host's network configuration makes the management VRF. Taken as
    /// zebra-rs's own they would be leftovers, no configuration here
    /// naming them, and be removed at the sweep after every start.
    ///
    /// A VRF of the configuration then is its device when there is one,
    /// and waits for it when there is not ([`Self::vrf_awaited`]).
    pub vrf_devices_foreign: bool,
    /// With [`Self::vrf_devices_foreign`]: the VRFs the configuration
    /// names that have no device yet. Whoever owns the devices makes it
    /// in its own time, and the VRF is added when the kernel reports it.
    pub vrf_awaited: BTreeSet<String>,
    /// With [`Self::vrf_devices_foreign`]: the VRFs whose device its
    /// owner has just removed. Each is taken out as a deleted VRF is and
    /// then awaited again: the configuration still names it.
    vrf_withdrawn: BTreeSet<String>,
    /// Operator intent for per-interface VRF binding, keyed by ifname.
    /// `Some(vrf)` = enslave; `None` = unbind. The handler retries this
    /// when a missing interface or VRF master appears later, and clears
    /// the entry once the netlink call succeeds.
    pub pending_vrf_bind: BTreeMap<String, Option<String>>,
    /// The VRF bindings of the commit that is being applied
    /// (`set` / `delete interface X vrf`), in the order they came.
    /// They are sent as `Message::LinkVrfBind` when the commit ends,
    /// after its `VrfAdd` and `VrfDel`: a VRF deleted together with its
    /// bindings still has its interfaces when it is announced as going
    /// (`RibRx::VrfGoing`), so what a subscriber closes then can still
    /// leave by them. Sent as they came, an interface would be out of
    /// the VRF before the VRF's deletion was looked at.
    pub vrf_binds_staged: Vec<(String, Option<String>)>,
    /// Operator intent for per-interface bridge binding, keyed by
    /// ifname. `Some(bridge)` = enslave; `None` = detach. Mirrors
    /// `pending_vrf_bind`: retried when either the interface or the
    /// bridge master appears later, kept as durable desired-state across
    /// link flaps, and cleared on detach.
    pub pending_bridge_bind: BTreeMap<String, Option<String>>,
    /// Operator-configured interface MTU, keyed by ifname. This is the
    /// durable desired-state for `set interface <name> mtu <n>`: it is
    /// applied to the kernel when set, replayed when a matching link
    /// (re)appears, and on delete reverts the kernel to the link's
    /// originally-observed MTU (`Link::original_mtu`).
    pub mtu_config: BTreeMap<String, u32>,
    pub table: PrefixMap<Ipv4Net, RibEntries>,
    pub table_v6: PrefixMap<Ipv6Net, RibEntries>,
    pub ilm: BTreeMap<u32, IlmEntries>,
    /// Per-IS-IS-Flex-Algorithm IPv4 route shadow used by the
    /// BGP ↔ IS-IS Flex-Algo integration. Outer key is the algo id
    /// (128..=255); inner map mirrors the per-algo subset of IS-IS's
    /// `Isis::rib_flex_algo`. Populated by `Message::FlexAlgoRouteAdd`
    /// / `Del`, cleared on shutdown. **Not** installed to the kernel
    /// IPv4 table — algo-N routes would collide with algo-0; the
    /// per-algo MPLS LFIB (already in `Isis::ilm` and pushed through
    /// `ilm_add`) provides forwarding. The colour-aware nexthop
    /// resolver (next PR) reads this shadow to attach the outer MPLS
    /// label for service routes carrying a Color extcomm.
    pub flex_algo_routes: BTreeMap<u8, PrefixMap<Ipv4Net, crate::rib::api::FlexAlgoRoute>>,
    pub mac_table: BTreeMap<(u32, MacAddr), MacEntry>,
    pub evpn_mac_routes: BTreeMap<crate::rib::evpn::MacRouteKey, crate::rib::evpn::MacRoute>,
    pub local_bindings: BTreeMap<(MacAddr, u32, Option<IpAddr>), FdbEntry>,
    /// The rows that can back a local binding ([`is_local_row`]), by MAC;
    /// remote route churn must not scan every neighbor.
    pub local_neighbors: BTreeMap<MacAddr, BTreeMap<NeighborKey, FibNeighbor>>,
    /// Remote Type-2 routes binding each `(vni, ip)`, across MACs. One
    /// kernel neighbor exists per IP; it follows the winning binding.
    pub evpn_ip_refs: BTreeMap<(u32, IpAddr), BTreeSet<crate::rib::evpn::MacRouteKey>>,
    /// `RTPROT_STATIC` routes the startup dump found, `(table, prefix,
    /// priority)`: each may be a static an earlier zebra-rs installed
    /// under that number. Adopted when the static config installs the
    /// same route (`adopt_legacy_static`); cleared by the leftover sweep.
    pub legacy_statics: BTreeSet<(u32, IpNet, u32)>,
    /// Kernel routes learned under `RTPROT_RA`, `(table, prefix,
    /// priority)`: routes zebra-rs did not install (an earlier run's,
    /// read back by the startup dump, or the kernel's own on an interface
    /// that accepts RAs). Held as learned `Kernel` entries, and taken over
    /// when the RA host installs a route at the same key
    /// (`adopt_learned`).
    pub learned_ra: BTreeSet<(u32, IpNet, u32)>,
    /// The DHCP client's and the RA host's routes, kept on disk so a
    /// restart knows its own leftovers (`route_record`).
    pub route_record: super::route_record::RouteRecord,
    /// How long after startup leftovers from an earlier run that no
    /// protocol has replaced are swept (`--leftover-sweep-time`).
    pub leftover_sweep_time: std::time::Duration,
    /// Dynamic IPv6 addresses `addr_dyn_del` made permanent in the
    /// kernel in order to delete them with their prefix route, by link
    /// and address. The kernel reports that step like any change to an
    /// address, after the address is gone from `links` here: taken at
    /// its word, the notification would bring the address back, as a
    /// permanent one nobody claims, until the one for the delete
    /// arrives. So the notification that says "permanent" of such an
    /// address is dropped, and the entry with it.
    pub addr_withdrawing: BTreeSet<(u32, IpNet)>,
    /// EVPN multihoming: the `(ESI, VNI)` pairs BGP currently has a
    /// non-empty nexthop group for (`Message::EsNhg`). A MAC on such a
    /// segment installs through the group (RFC 7432 §8.4 aliasing); the
    /// rest install a single destination.
    pub es_groups: BTreeSet<([u8; 10], u32)>,
    /// `(ESI, bridge domain)` pairs whose PEs all advertise a non-designated
    /// role, so there is nobody to forward to (`Message::EsNhg.blocked`).
    /// Distinct from "no group": a MAC on such a segment is installed
    /// nowhere rather than falling back to the PE that advertised it, which
    /// is precisely the PE that said not to use it.
    pub es_blocked: BTreeSet<([u8; 10], u32)>,
    /// Remote VTEPs we've installed as VXLAN BUM ingress-replication
    /// targets (zero-MAC FDB rows on the VXLAN device, keyed by
    /// `(vni, peer-VTEP-IP)`). Populated by `mdb_add`, removed by
    /// `mdb_del`. Walked at `Message::Shutdown` so we can DELNEIGH
    /// every entry we installed before exiting — externally-created
    /// VXLAN devices outlive the daemon and would otherwise keep
    /// our zero-MAC rows around forever.
    pub vtep_table: std::collections::BTreeSet<(u32, IpAddr)>,
    /// Local snapshot of the kernel's neighbor table (ARP + NDP + bridge
    /// FDB). Populated from `FibMessage::NewNeighbor` / `DelNeighbor`,
    /// initially seeded by `fib_dump` at startup. Read by `show l2
    /// neighbor` today; the EVPN Type-2 advertise path will iterate
    /// the `NeighborKey::Bridge` entries in a follow-up.
    pub neighbors: BTreeMap<NeighborKey, FibNeighbor>,
    pub tx: UnboundedSender<Message>,
    pub rx: UnboundedReceiver<Message>,
    pub static_v4: StaticConfig<V4>,
    pub static_v6: StaticConfig<V6>,
    pub static_vrf_v4: VrfStaticConfig<V4>,
    pub static_vrf_v6: VrfStaticConfig<V6>,
    pub mpls_config: MplsConfig,
    pub link_config: LinkConfig,
    pub bridge_config: BridgeBuilder,
    pub vlan_config: VlanBuilder,
    pub vxlan_config: VxlanBuilder,
    pub vrf_config: VrfBuilder,
    pub block_config: BlockBuilder,
    pub locator_config: LocatorBuilder,
    pub repl_seg_config: ReplSegBuilder,
    /// Applied snapshots, populated by Block/Locator Add/Del messages.
    /// Other modules read these by name to resolve their `mpls/block` or
    /// `srv6/locator` reference.
    pub blocks: BTreeMap<String, Block>,
    pub locators: BTreeMap<String, Locator>,
    /// Applied RFC 9524 Replication segments by name → the local
    /// `End.Replicate` SID installed for it, so a config change/delete can
    /// uninstall the old SID and withdraw the cradle `REPL_SEG` entry.
    pub repl_segs: BTreeMap<String, Ipv6Addr>,
    /// Allocated SRv6 SIDs across all owners. Keyed by SID address so
    /// inserts collide naturally on duplicate allocations; the show
    /// callback iterates this in address order.
    pub sids: BTreeMap<std::net::Ipv6Addr, Sid>,
    /// Mirror SID egress-protection registrations from IS-IS: every
    /// `protected_locator -> mirror_sid` a peer advertised (see
    /// [`Message::EgressProtectSet`]). A local End.DT46 service SID whose
    /// address falls inside one of these locators is redirected to the
    /// Mirror SID (via `End.B6.Encaps`) while its CE-facing VRF can't
    /// deliver.
    pub egress_protect: BTreeMap<ipnet::Ipv6Net, std::net::Ipv6Addr>,
    /// Local SIDs currently installed in their redirect (`seg6 H.Encaps ->
    /// mirror_sid`) form rather than the normal End.DT46 decap, mapped to
    /// the protector's Mirror SID they redirect to. Tracks the live FIB
    /// form so a reconcile only emits a netlink change on an actual
    /// transition, and lets `show segment-routing srv6 sid` surface the
    /// redirect target independently of the (volatile) `egress_protect`
    /// registration.
    pub redirected_sids: BTreeMap<std::net::Ipv6Addr, std::net::Ipv6Addr>,
    /// SR-MPLS Mirror Context egress link protection registrations from
    /// IS-IS (see [`Message::EgressMplsProtectSet`]): each
    /// `(context_label, protector_loopback)` the local node is protected
    /// by. On a PE-CE link failure the protected VRF's BGP `DecapVrf`
    /// VPN-label ILM is overridden to a swap pushing the context label
    /// toward the protector.
    pub egress_mpls_protect: Vec<(u32, std::net::Ipv4Addr)>,
    /// VPN labels whose `DecapVrf` ILM is currently overridden with a
    /// Mirror Context redirect swap. Maps the label to the original
    /// `DecapVrf` IlmEntry so the decap can be restored on link recovery.
    pub redirected_vpn_labels: BTreeMap<u32, IlmEntry>,
    /// SR-update return channels keyed by protocol name. One sender per
    /// protocol; established once via Message::SrSubscribe.
    pub sr_clients: BTreeMap<String, UnboundedSender<RibSrRx>>,
    /// Per-name block watchers — set of protocol names interested in
    /// updates to that block.
    pub block_watch: BTreeMap<String, BTreeSet<String>>,
    pub locator_watch: BTreeMap<String, BTreeSet<String>>,
    /// Next-Hop Tracking registry — per-nexthop watcher sets + cached
    /// resolution. Driven by `Message::NexthopRegister`/`Unregister`
    /// and re-resolved on global-table route changes.
    pub nht: super::nht::NhtRegistry,

    /// The node's MPLS label space, shared with every IGP instance's
    /// local-label pool (`RibSubscriber::label_space`): hands out
    /// non-overlapping label blocks to protocols (BGP today) from 24000
    /// up, clear of every configured SR block and every local label.
    pub label_space: super::label_space::SharedLabelSpace,
    pub nmap: NexthopMap,
    /// Effective global Router ID — what subscribers receive via
    /// `RibRx::RouterIdUpdate` and what the subscribe-time replay
    /// sends. Either the configured override (`router_id_config`) or
    /// the automatic pick from interface addresses; sticky once set
    /// (never reverts to 0.0.0.0 while running).
    pub router_id: Ipv4Addr,
    /// Operator-configured global Router ID (top-level
    /// `router-id A.B.C.D`). Takes precedence over the automatic
    /// pick; `None` falls back to it.
    pub router_id_config: Option<Ipv4Addr>,

    /// Operator-configured `system hostname`. Preferred by
    /// `show hostname` over the OS hostname; `None` falls back to it.
    /// The vty prompt tracks the same config through the Execute
    /// reply path in the config manager, so the two stay consistent.
    pub hostname_config: Option<String>,
    /// With `--feature insomnia`: what makes `hostname_config` the
    /// system's own host name (`rib::hostname`). `None` without the
    /// feature, and the leaf is then a label inside the daemon only.
    pub system_hostname: Option<super::hostname::SystemHostname>,
    /// A commit touched `hostname_config` and `system_hostname` has not
    /// synced since. Starts set, so that the startup commit syncs even
    /// when it carries no hostname: that is what gives a saved name back
    /// after the line was removed while zebra-rs was down.
    pub hostname_unsynced: bool,
    /// The `system hostname` subscribers were last told
    /// (`RibRx::HostnameUpdate`), and what one subscribing now is told:
    /// `hostname_config` as of the last commit's end, not of a line in
    /// the middle of one.
    pub hostname_announced: Option<String>,

    /// Single-shot timer that fires Message::Resolve after a debounce when
    /// the FIB has changed. None when no resolve is pending. Set by
    /// schedule_rib_sync(), cleared by the Message::Resolve handler.
    pub rib_sync_timer: Option<Timer>,

    /// Runs while the kernel refuses a throw route.
    sid_throws_timer: Option<Timer>,

    /// The SRGBs `reserve_sr_blocks` reserved last, to tell which one a
    /// block change drops.
    pub reserved_srgbs: Vec<LabelBlock>,
    /// SRGBs no block holds any more, still reserved until the IGPs' old
    /// Prefix-SID labels in them stop forwarding (`spf::ilm_hold`).
    pub retired_srgbs: Vec<(LabelBlock, tokio::time::Instant)>,
    /// Fires [`Message::ReserveSrBlocks`] when the first retired SRGB is
    /// due.
    pub retired_srgb_timer: Option<Timer>,

    /// Debounce interval (seconds) before a queued FIB modification triggers
    /// nexthop resolution. Configurable so an operator can tune for their
    /// convergence vs. churn trade-off; default 1s matches the typical
    /// "kick once shortly after the wave settles" pattern.
    pub rib_sync_interval: u64,

    /// True when the sr0 dummy was created by this process and must
    /// therefore be cleaned up on Shutdown. False when sr0 already
    /// existed (operator-managed) — leave it alone on exit.
    pub sr0_owned: bool,

    /// Started with `--feature sdplane`: an End.DX4 or End.DX6 SID is
    /// installed on the interface its next hop is on, where it is on the
    /// `sr0` dummy without the feature
    /// ([`Self::cross_connect_ifindex`]). The feature also puts
    /// `segment-routing sid-interface` in the schema, which is all the
    /// fields below need of it.
    pub sdplane: bool,

    /// `segment-routing sid-interface` (`--feature sdplane`) as the
    /// lines of a commit leave it. It takes effect at the commit's end
    /// ([`Self::sid_interface_commit`]), so that a commit replacing the
    /// name moves the SIDs once and not through `sr0` in between.
    pub sid_interface_config: Option<String>,
    /// `segment-routing sid-interface` in effect: the interface a local
    /// SID with no outgoing interface of its own is installed on while
    /// it is up, in place of the `sr0` dummy
    /// ([`Self::resolve_sid_device_ifindex`]).
    pub sid_interface: Option<String>,
    /// The name of the SID device the protocols were last told
    /// (`RibRx::SidDevice`), and what one subscribing now is told. `None`
    /// until it is first told, which is while nothing ever moved a SID
    /// off sr0: a protocol takes its SIDs to be there.
    pub sid_device_announced: Option<String>,
    /// The registry SIDs whose device the RIB chose and which follow the
    /// SID device when it changes ([`Self::sid_device_sync`]). A SID
    /// whose owner named its interface (End.X, uA) is not one.
    pub sid_device_sids: BTreeSet<Ipv6Addr>,
    /// The prefixes of the static routes with an `action`, which follow
    /// their device as the registry SIDs above do. They are installed
    /// with the route and are not in the registry; the set keeps
    /// [`Self::sid_device_sync`] from walking the IPv6 table for them.
    pub static_sid_routes: BTreeSet<Ipv6Net>,

    /// Per-address state for kernel-driven address recovery. Keyed by
    /// (ifindex, prefix). Entries are created lazily on the first
    /// DelAddr we receive for a configured address; the burst counter
    /// inside trips a 10-minute cool-down per
    /// `crate::rib::route::RECOVERY_*` if an external actor keeps
    /// fighting us.
    pub addr_recovery: BTreeMap<(u32, IpNet), AddrRecoveryState>,

    /// When the last netlink receive-queue overrun triggered a
    /// `fib_resync` re-dump; `None` until the first overrun. Rate-limits
    /// `netlink_overrun_resync` — the re-dump itself keeps the monitor
    /// socket's receive queue busy, so reacting to every overrun of a
    /// sustained storm would stack re-dumps back-to-back.
    pub overrun_resync_last: Option<std::time::Instant>,
}

/// Name of the dummy interface that hosts End-style seg6local routes
/// (table=main + kind=Unicast). Created at startup if missing.
pub const SR0_DUMMY_NAME: &str = "sr0";

/// Kernel `rtm_table` id for the default routing table — what
/// non-VRF protocol installs target. Matches
/// `netlink_packet_route::route::RouteHeader::RT_TABLE_MAIN`
/// (254) and is the value every callsite that operates on the
/// global routing table passes to `FibHandle::route_ipv*_add/del`.
/// `table_id` is threaded through those calls so per-VRF dispatch
/// can supply a different value without changing the call shape.
pub const RT_TABLE_MAIN: u32 = 254;

const DEFAULT_RIB_SYNC_INTERVAL_SEC: u64 = 1;

impl Rib {
    pub fn new(no_nhid: bool) -> anyhow::Result<Self> {
        let fib = FibChannel::new();
        let fib_handle = FibHandle::new(fib.tx.clone(), no_nhid)?;
        let (tx, rx) = mpsc::unbounded_channel();
        let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
        let mut rib = Rib {
            cradle_fdb_watch: None,
            cradle_resync_open: false,
            leftovers_swept: false,
            cradle_enabled: false,
            fpm_enabled: false,
            fpm_address: None,
            fpm_port: None,
            ebpf_enabled: false,
            cradle_grpc: None,
            mpls_ttl_propagate: TtlModel::default(),
            mpls_ttl_propagate_local: TtlModel::Uniform,
            cm: ConfigChannel::new(),
            show: ShowChannel::new(),
            show_cb: HashMap::new(),
            fib,
            fib_handle,
            client_registry: ClientRegistry::new(),
            inbound_tx,
            inbound_rx,
            redist_filters: HashMap::new(),
            redist_default_watch: HashMap::new(),
            redist_table_watch: BTreeMap::new(),
            table_routes_v4: BTreeMap::new(),
            links: BTreeMap::new(),
            ipv4_unaddressed: BTreeSet::new(),
            kernel_nexthops: BTreeMap::new(),
            bridges: BTreeMap::new(),
            vlans: BTreeMap::new(),
            vxlan: BTreeMap::new(),
            vrfs: BTreeMap::new(),
            vrf_tables: BTreeMap::new(),
            vrf_id_alloc: VrfIdAllocator::new(),
            vrf_leftovers: BTreeMap::new(),
            vrf_devices_foreign: false,
            vrf_awaited: BTreeSet::new(),
            vrf_withdrawn: BTreeSet::new(),
            pending_vrf_bind: BTreeMap::new(),
            vrf_binds_staged: Vec::new(),
            pending_bridge_bind: BTreeMap::new(),
            mtu_config: BTreeMap::new(),
            table: PrefixMap::new(),
            table_v6: PrefixMap::new(),
            ilm: BTreeMap::new(),
            flex_algo_routes: BTreeMap::new(),
            mac_table: BTreeMap::new(),
            evpn_mac_routes: BTreeMap::new(),
            local_bindings: BTreeMap::new(),
            local_neighbors: BTreeMap::new(),
            evpn_ip_refs: BTreeMap::new(),
            legacy_statics: BTreeSet::new(),
            learned_ra: BTreeSet::new(),
            route_record: Default::default(),
            leftover_sweep_time: std::time::Duration::from_secs(120),
            addr_withdrawing: BTreeSet::new(),
            es_groups: BTreeSet::new(),
            es_blocked: BTreeSet::new(),
            vtep_table: std::collections::BTreeSet::new(),
            neighbors: BTreeMap::new(),
            tx,
            rx,
            static_v4: StaticConfig::<V4>::new(),
            static_v6: StaticConfig::<V6>::new(),
            static_vrf_v4: VrfStaticConfig::<V4>::new(),
            static_vrf_v6: VrfStaticConfig::<V6>::new(),
            mpls_config: MplsConfig::new(),
            link_config: LinkConfig::new(),
            bridge_config: BridgeBuilder::new(),
            vlan_config: VlanBuilder::new(),
            vxlan_config: VxlanBuilder::new(),
            vrf_config: VrfBuilder::new(),
            block_config: BlockBuilder::new(),
            locator_config: LocatorBuilder::new(),
            repl_seg_config: ReplSegBuilder::new(),
            blocks: {
                // Seed the canonical default block at startup so protocols can
                // subscribe to "default" without anyone having configured one.
                let mut m = BTreeMap::new();
                m.insert(DEFAULT_BLOCK_NAME.to_string(), Block::default_block());
                m
            },
            locators: BTreeMap::new(),
            repl_segs: BTreeMap::new(),
            sids: BTreeMap::new(),
            egress_protect: BTreeMap::new(),
            redirected_sids: BTreeMap::new(),
            egress_mpls_protect: Vec::new(),
            redirected_vpn_labels: BTreeMap::new(),
            sr_clients: BTreeMap::new(),
            block_watch: BTreeMap::new(),
            locator_watch: BTreeMap::new(),
            nht: super::nht::NhtRegistry::default(),
            label_space: Default::default(),
            nmap: NexthopMap::default(),
            router_id: Ipv4Addr::UNSPECIFIED,
            router_id_config: None,
            hostname_config: None,
            system_hostname: None,
            hostname_unsynced: true,
            hostname_announced: None,
            rib_sync_timer: None,
            sid_throws_timer: None,
            reserved_srgbs: Vec::new(),
            retired_srgbs: Vec::new(),
            retired_srgb_timer: None,
            rib_sync_interval: DEFAULT_RIB_SYNC_INTERVAL_SEC,
            sr0_owned: false,
            sdplane: false,
            sid_interface_config: None,
            sid_interface: None,
            sid_device_announced: None,
            sid_device_sids: BTreeSet::new(),
            static_sid_routes: BTreeSet::new(),
            addr_recovery: BTreeMap::new(),
            overrun_resync_last: None,
        };
        rib.show_build();
        rib.reserve_sr_blocks();
        Ok(rib)
    }

    /// Arm a one-shot timer that fires Message::Resolve after rib_sync_interval
    /// seconds, debouncing further FIB modifications until the timer fires.
    /// Repeated calls while a timer is already pending are no-ops, which lets
    /// a burst of FIB events (e.g. an IS-IS LSDB update producing many route
    /// installs in quick succession) collapse into a single resolve cycle.
    pub fn schedule_rib_sync(&mut self) {
        if self.rib_sync_timer.is_some() {
            return;
        }
        let tx = self.tx.clone();
        self.rib_sync_timer = Some(Timer::once(self.rib_sync_interval, move || {
            let tx = tx.clone();
            async move {
                let _ = tx.send(Message::Resolve);
            }
        }));
    }

    /// Have the throw routes the kernel refused tried again in a while: the
    /// route that needs one may not be installed again by itself.
    fn schedule_sid_throws_retry(&mut self) {
        const INTERVAL_SEC: u64 = 5;
        if self.sid_throws_timer.is_some() || !self.fib_handle.sid_throws_refused() {
            return;
        }
        let tx = self.tx.clone();
        self.sid_throws_timer = Some(Timer::once(INTERVAL_SEC, move || {
            let tx = tx.clone();
            async move {
                let _ = tx.send(Message::SidThrowsRetry);
            }
        }));
    }

    /// Push the current value of `blocks[name]` (Some / None) to every
    /// protocol that has registered a watch on this name.
    /// Resolve `nh` against the table selected by `vrf_id` (0 = the
    /// global table). A VRF whose table doesn't exist yet resolves as
    /// unreachable — the next VRF route event re-resolves.
    fn nht_resolve(&self, vrf_id: u32, nh: IpAddr) -> super::nht::NexthopResolution {
        if vrf_id == 0 {
            return match nh {
                IpAddr::V4(a) => super::nht::resolve_v4(&self.table, a),
                IpAddr::V6(a) => super::nht::resolve_v6(&self.table_v6, a),
            };
        }
        let Some(tables) = self.vrf_tables.get(&vrf_id) else {
            return super::nht::NexthopResolution::default();
        };
        match nh {
            IpAddr::V4(a) => super::nht::resolve_v4(&tables.table, a),
            IpAddr::V6(a) => super::nht::resolve_v6(&tables.table_v6, a),
        }
    }

    /// Handle `Message::NexthopRegister`: add the watcher, resolve,
    /// cache, and push the current resolution to the registering
    /// client immediately (the "synchronous-first" reply — even on a
    /// non-fresh register, so a late joiner gets the state).
    fn nht_register(&mut self, proto: String, vrf_id: u32, nh: IpAddr) {
        self.nht.register(proto.clone(), vrf_id, nh);
        let resolution = self.nht_resolve(vrf_id, nh);
        if let Some(entry) = self.nht.entries.get_mut(&(vrf_id, nh)) {
            entry.resolution = resolution.clone();
        }
        if let Some(sub) = self.client_registry.subscriber_for_proto(&proto) {
            let _ = sub.rib_rx_tx.send(RibRx::NexthopUpdate {
                vrf_id,
                nh,
                resolution,
            });
        }
    }

    /// Keep the dynamic label space clear of every configured SR block,
    /// the SRGB and SRLB of each. Called at startup and on every block
    /// change. A block already handed out that a new SR block overlaps
    /// stays in use until its owner releases it; say so, since the two
    /// will collide in the label table.
    ///
    /// An SRGB that a change drops stays reserved while its Prefix-SID
    /// labels may still forward: for `SID_MOVE_HOLD`, and after that
    /// until the last ILM entry in it is withdrawn. An IGP starts its own
    /// hold (`spf::ilm_hold`) only once the block update and SPF reach it,
    /// so its old labels outlive a timer started here; the withdrawal is
    /// what says they are gone (`ilm_del` calls back in for it).
    pub(super) fn reserve_sr_blocks(&mut self) {
        let now = tokio::time::Instant::now();
        let srgbs: Vec<LabelBlock> = self
            .blocks
            .values()
            .filter_map(|b| b.global.clone())
            .collect();
        for old in std::mem::take(&mut self.reserved_srgbs) {
            if !srgbs.contains(&old) {
                self.retired_srgbs.push((old, now + SID_MOVE_HOLD));
            }
        }
        let ilm = &self.ilm;
        self.retired_srgbs.retain(|(block, until)| {
            *until > now || ilm.range(block.start..block.end).next().is_some()
        });
        self.reserved_srgbs = srgbs;
        self.retired_srgb_timer = self
            .retired_srgbs
            .iter()
            .map(|(_, until)| *until)
            .filter(|until| *until > now)
            .min()
            .map(|at| {
                let wait = at
                    .saturating_duration_since(now)
                    .max(std::time::Duration::from_millis(1));
                let tx = self.tx.clone();
                Timer::new_dur(wait, TimerType::Once, move || {
                    let tx = tx.clone();
                    async move {
                        let _ = tx.send(Message::ReserveSrBlocks);
                    }
                })
            });
        let blocks = self
            .blocks
            .values()
            .flat_map(|b| [b.global.clone(), b.local.clone()])
            .flatten()
            .chain(self.retired_srgbs.iter().map(|(block, _)| block.clone()));
        let overlaps = self.label_space.lock().set_reserved(blocks);
        for (held, proto) in overlaps {
            tracing::warn!(
                %proto,
                first = held.start,
                last = held.end - 1,
                "segment-routing block overlaps dynamic labels already handed out; \
                 they stay in use until released"
            );
        }
        // A block removed or shrunk leaves room.
        self.notify_label_events();
    }

    /// Re-resolve every tracked nexthop; where the resolution changed,
    /// update the cache and notify all its watchers. Called after a
    /// global-table or VRF-table route change. (Recompute-all for now;
    /// narrowing to only the affected nexthops/tables is a follow-up, as
    /// is firing on link/addr changes.)
    pub(crate) fn nht_recompute_and_notify(&mut self) {
        if self.nht.entries.is_empty() {
            return;
        }
        let mut updates: Vec<(u32, IpAddr, super::nht::NexthopResolution, Vec<String>)> =
            Vec::new();
        for (vrf_id, nh) in self.nht.tracked() {
            let resolution = self.nht_resolve(vrf_id, nh);
            if let Some(entry) = self.nht.entries.get_mut(&(vrf_id, nh))
                && entry.resolution != resolution
            {
                entry.resolution = resolution.clone();
                let watchers = entry.watchers.iter().cloned().collect();
                updates.push((vrf_id, nh, resolution, watchers));
            }
        }
        for (vrf_id, nh, resolution, watchers) in updates {
            for proto in watchers {
                if let Some(sub) = self.client_registry.subscriber_for_proto(&proto) {
                    let _ = sub.rib_rx_tx.send(RibRx::NexthopUpdate {
                        vrf_id,
                        nh,
                        resolution: resolution.clone(),
                    });
                }
            }
        }
    }

    fn notify_block_watchers(&self, name: &str) {
        let Some(watchers) = self.block_watch.get(name) else {
            return;
        };
        let block = self.blocks.get(name).cloned();
        for proto in watchers {
            if let Some(tx) = self.sr_clients.get(proto) {
                let _ = tx.send(RibSrRx::Block {
                    name: name.to_string(),
                    block: block.clone(),
                });
            }
        }
    }

    fn notify_locator_watchers(&self, name: &str) {
        let Some(watchers) = self.locator_watch.get(name) else {
            return;
        };
        let locator = self.locators.get(name).cloned();
        for proto in watchers {
            if let Some(tx) = self.sr_clients.get(proto) {
                let _ = tx.send(RibSrRx::Locator {
                    name: name.to_string(),
                    locator: locator.clone(),
                });
            }
        }
    }

    /// Build the seg6local NexthopUni a SID install resolves through
    /// NexthopMap. The (action, ifindex, nh6) triple is the dedup key —
    /// two End SIDs end up sharing one nh_id, two End.X SIDs to the
    /// same neighbor likewise share, distinct adjacencies don't.
    fn sid_nexthop_uni(sid: &Sid) -> NexthopUni {
        let addr = match sid.nh6 {
            Some(a) => IpAddr::V6(a),
            None => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        };
        NexthopUni {
            addr,
            // SID installs pre-resolve the egress link (sr0 / lo for
            // End/uN, the per-adjacency link for End.X/uA). Treat it
            // as an origin so the resolver doesn't second-guess.
            ifindex_origin: (sid.ifindex != 0).then_some(sid.ifindex),
            seg6local_action: Some(sid.behavior),
            valid: true,
            ..Default::default()
        }
    }

    /// Resolve a Sid's `ifindex == 0` to the system's loopback before
    /// install. End SIDs arrive without an ifindex from IS-IS so the
    /// daemon stays portable; the FIB needs a real one.
    fn resolve_lo_ifindex(&self) -> Option<u32> {
        self.links
            .values()
            .find(|link| link.is_loopback())
            .map(|link| link.index)
    }

    /// Resolve the L2VPN VNI for a bridge.
    ///
    /// Walks the link table looking for a link whose `master` is the
    /// requested bridge ifindex AND whose `vni` is set — i.e. a VXLAN
    /// device enslaved to this bridge. Returns the VNI of the first
    /// such slave (typical EVPN deployment is exactly one VXLAN per
    /// bridge per VNI).
    ///
    /// Used by the EVPN advertise path: a kernel FDB entry tells us
    /// `(master = bridge_ifindex, mac, ...)`; this helper turns the
    /// bridge into the VNI used to derive the Type-2 route's RD/RT.
    pub fn vni_for_bridge(&self, bridge_ifindex: u32) -> Option<u32> {
        self.links
            .values()
            .find(|link| link.master == Some(bridge_ifindex) && link.vni.is_some())
            .and_then(|link| link.vni)
    }

    /// Sibling of `vni_for_bridge` returning the same VXLAN slave's
    /// local source IP (`IFLA_VXLAN_LOCAL` / `IFLA_VXLAN_LOCAL6`),
    /// when set. The EVPN advertise path uses this for the BGP
    /// MP_REACH nexthop on Type-2 / Type-3 routes — receivers
    /// encapsulate VXLAN packets to this address.
    pub fn vxlan_local_for_bridge(&self, bridge_ifindex: u32) -> Option<IpAddr> {
        self.links
            .values()
            .find(|link| link.master == Some(bridge_ifindex) && link.vni.is_some())
            .and_then(|link| link.vxlan_local)
    }

    /// Re-emit `RibRx::FdbAdd` for every existing AF_BRIDGE entry on
    /// `bridge_ifindex`. Called from `link_add` when a VXLAN device
    /// gains a bridge master so MACs that were learned BEFORE the
    /// VXLAN was wired in get re-evaluated and pushed to BGP.
    ///
    /// Without this, the operator's typical sequence — bridge ->
    /// VXLAN -> enslave VXLAN -> enslave physical port -> traffic
    /// flows -> MAC learned -> *operator wonders why BGP shows
    /// nothing* — leaves data-plane-learned MACs invisible until
    /// the kernel happens to re-learn them. Each successful re-emit
    /// flows through `evpn_originate_macip` whose `update_evpn` is
    /// idempotent (matches on `(ident, remote_id)`), so a benign
    /// re-fire on already-known entries doesn't multiply the route.
    pub fn rescan_fdb_for_bridge(&mut self, bridge_ifindex: u32) {
        let on_bridge = |row: &FibNeighbor| {
            row.master == Some(bridge_ifindex)
                || row.ifindex == bridge_ifindex
                || self
                    .links
                    .get(&row.ifindex)
                    .is_some_and(|link| link.master == Some(bridge_ifindex))
        };
        let macs: Vec<_> = self
            .local_neighbors
            .iter()
            .filter(|(_, rows)| rows.values().any(on_bridge))
            .map(|(mac, _)| *mac)
            .collect();
        for mac in macs {
            self.reconcile_local_mac(mac);
        }
    }

    fn cache_neighbor(&mut self, nbr: FibNeighbor, add: bool) -> Option<FibNeighbor> {
        let key = neighbor_key(&nbr)?;
        let previous = self.neighbors.remove(&key);
        if let Some(mac) = previous.as_ref().and_then(|row| row.lladdr)
            && let Some(rows) = self.local_neighbors.get_mut(&mac)
        {
            rows.remove(&key);
            if rows.is_empty() {
                self.local_neighbors.remove(&mac);
            }
        }
        if add {
            share_entry_state(&mut self.neighbors, &key, &nbr);
            if is_local_row(&key, &nbr)
                && let Some(mac) = nbr.lladdr
            {
                self.local_neighbors
                    .entry(mac)
                    .or_default()
                    .insert(key.clone(), nbr.clone());
            }
            self.neighbors.insert(key, nbr);
        }
        previous
    }

    fn reconcile_local_mac(&mut self, mac: MacAddr) {
        let desired: BTreeMap<_, _> = self
            .local_neighbors
            .get(&mac)
            .into_iter()
            .flat_map(|rows| rows.values())
            .filter_map(|row| fdb_entry_from_neighbor(self, row))
            .map(|entry| ((entry.mac, entry.vni, entry.ip), entry))
            .collect();
        let lo = (mac, 0, None);
        let hi = (
            mac,
            u32::MAX,
            Some(std::net::Ipv6Addr::from(u128::MAX).into()),
        );
        let old: Vec<_> = self
            .local_bindings
            .range(lo..=hi)
            .map(|(key, value)| (*key, value.clone()))
            .collect();
        // A binding that only changed (a port move, new flags) is
        // re-announced by the add below, which BGP treats as an implicit
        // update. Withdrawing it first would flap the Type-2 at every peer.
        for (key, entry) in old {
            if !desired.contains_key(&key) {
                self.api_fdb_del(&entry);
                self.local_bindings.remove(&key);
                if entry.ip.is_none() {
                    self.mac_local_row_gone(entry.vni, entry.mac);
                }
            }
        }
        for (key, entry) in desired {
            if self.local_bindings.get(&key) != Some(&entry) {
                self.api_fdb_add(&entry);
                self.local_bindings.insert(key, entry);
            }
        }
    }

    /// See [`local_device_mac_bridge`].
    pub(super) fn local_device_mac_bridge(&self, vni: u32, mac: MacAddr) -> Option<u32> {
        local_device_mac_bridge(&self.links, &self.neighbors, vni, mac)
    }

    /// Resolve the device the kernel binds the seg6local action to,
    /// per behavior. End / uN / End.DT4 / End.DT6 are local-processing
    /// actions; all four ride on the sr0 dummy so the install can stay
    /// in table=main + kind=Unicast. End.X / uA already run on the
    /// actual outgoing interface and never hit this path.
    ///
    /// `nh` is the SID's next hop, which only the cross-connects are
    /// asked for; the unspecified address when it has none.
    pub fn resolve_sid_ifindex(&self, behavior: SidBehavior, nh: IpAddr) -> Option<u32> {
        match behavior {
            // These bind their seg6local action to the SID device (the
            // sr0 dummy, or `segment-routing sid-interface`), not the
            // loopback: the kernel silently STRIPS a seg6local encap whose
            // oif is `lo` (verified on 6.8 — `End.DT6 dev lo` installs as a
            // plain route), so a decap localsid must ride on a real device.
            // End.M reuses the End.DT6 kernel action; End.DT46 is the
            // dual-family decap BGP L3VPN-over-SRv6 programs per VRF — both
            // join this group or their decap silently vanishes.
            // End.B6.Encaps is a seg6local action too — bound to `lo` the
            // kernel strips it exactly like the decap group.
            behavior if rides_sid_device(behavior) => self.resolve_sid_device_ifindex(),
            // The cross-connects need a real device for the same reason,
            // and are never on `sid-interface`: a data plane that reads
            // the kernel's routes by device (sdplane) sends an End.DX4 /
            // End.DX6 out of its route's device, and the adjacency is not
            // on that interface unless by accident. With `--feature
            // sdplane` they are on the adjacency's own interface.
            SidBehavior::EndDX4 | SidBehavior::EndDX6 => self
                .cross_connect_ifindex(nh)
                .or_else(|| self.resolve_sr0_ifindex()),
            _ => self.resolve_lo_ifindex(),
        }
    }

    /// With `--feature sdplane`, the interface an End.DX4 / End.DX6 SID
    /// is installed on: the one its next hop is on, by a connected route
    /// of the main table. `None` leaves the SID on sr0, which is where
    /// it is without the feature:
    ///
    /// - the next hop is behind a gateway, or no route covers it. The
    ///   SID's device is read as where the adjacency is, and the next
    ///   hop is no adjacency of the interface a gateway is on;
    /// - it is link-local, which every interface has a route for;
    /// - the interface is down or the loopback (see
    ///   [`sid_interface_ifindex`]).
    ///
    /// [`Self::sid_device_sync`] moves the SID when the answer changes.
    fn cross_connect_ifindex(&self, nh: IpAddr) -> Option<u32> {
        if !self.sdplane || nh.is_unspecified() {
            return None;
        }
        let opt = ResolveOpt::default();
        let resolve = match nh {
            IpAddr::V4(addr) => rib_resolve(&self.table, addr, &opt),
            IpAddr::V6(addr) if addr.is_unicast_link_local() => return None,
            IpAddr::V6(addr) => rib_resolve_v6(&self.table_v6, addr, &opt),
        };
        let Resolve::Onlink(ifindex) = resolve else {
            return None;
        };
        self.links
            .get(&ifindex)
            .filter(|link| link.is_up() && !link.is_loopback())
            .map(|link| link.index)
    }

    /// The device of a local SID with no outgoing interface of its own:
    /// `segment-routing sid-interface` while that interface is up, and
    /// the sr0 dummy otherwise. Up, because the kernel refuses a route
    /// on a device that is down and drops those it holds when the device
    /// goes down; the SIDs are then on sr0, and
    /// [`Self::sid_device_sync`] moves them back.
    fn resolve_sid_device_ifindex(&self) -> Option<u32> {
        sid_interface_ifindex(&self.links, self.sid_interface.as_deref())
            .or_else(|| self.resolve_sr0_ifindex())
    }

    /// Look up the sr0 dummy by name, falling back to lo when sr0 isn't
    /// in the link table yet (early startup). Pulled out of
    /// `resolve_sid_ifindex` so the message handlers can reach it
    /// directly when filling in `ifindex_origin` for static
    /// seg6local routes.
    fn resolve_sr0_ifindex(&self) -> Option<u32> {
        self.links
            .values()
            .find(|link| link.name == SR0_DUMMY_NAME)
            .map(|link| link.index)
            .or_else(|| self.resolve_lo_ifindex())
    }

    /// Take the VRF devices the startup dump found as what an earlier run
    /// left ([`Self::vrf_leftovers`]), and reserve their tables. Called
    /// once, after the dump and before any message of the configuration:
    /// the lowest free table is then one no VRF device has. A second VRF
    /// on a table is refused by a kernel with `net.vrf.strict_mode`, and
    /// made without a word by one that has no such knob.
    ///
    /// Where the VRF devices are another program's
    /// ([`Self::vrf_devices_foreign`]) none of them is a leftover, and no
    /// table is reserved: zebra-rs gives none out there.
    pub fn vrf_leftovers_note(&mut self) {
        if self.vrf_devices_foreign {
            return;
        }
        let found: Vec<(String, u32)> = self
            .links
            .values()
            .filter_map(|link| Some((link.name.clone(), link.vrf_table?)))
            .collect();
        for (name, table_id) in found {
            self.vrf_id_alloc.reserve(table_id);
            self.vrf_leftovers.insert(name, table_id);
        }
    }

    /// The configuration names VRF `name`, and `found` is the table of the
    /// VRF device the kernel has under that name, if it has one.
    ///
    /// The device the startup dump found under the name is no leftover
    /// from here on, whatever became of it: its table is given back. The
    /// table of the device that is there now is in use. That is the same
    /// table, unless the device was made again by hand; and a device made
    /// by hand since the dump was never listed.
    fn vrf_named(&mut self, name: &str, found: Option<u32>) {
        if let Some(table_id) = self.vrf_leftovers.remove(name) {
            self.vrf_table_release_unused(table_id);
        }
        if let Some(table_id) = found {
            self.vrf_id_alloc.reserve(table_id);
        }
    }

    /// A link the kernel reports, where the VRF devices are another
    /// program's: the device of a VRF the configuration names and that
    /// waited for it. The VRF is added now, as its `vrf NAME` was when
    /// it was configured.
    pub(super) fn vrf_device_appeared(&mut self, link: &crate::fib::FibLink) {
        if !self.vrf_devices_foreign || link.vrf_table.is_none() {
            return;
        }
        if self.vrf_awaited.remove(&link.name) {
            tracing::info!("vrf {}: its device is there now", link.name);
            let _ = self.tx.send(Message::VrfAdd {
                name: link.name.clone(),
            });
        }
    }

    /// A link the kernel reports gone, where the VRF devices are another
    /// program's: the device of a VRF of the configuration, removed by
    /// its owner. What zebra-rs holds for the VRF goes as with a deleted
    /// VRF, and the VRF waits for its device again.
    pub(super) fn vrf_device_gone(&mut self, link: &crate::fib::FibLink) {
        if !self.vrf_devices_foreign {
            return;
        }
        let is_its_device = self
            .vrfs
            .get(&link.name)
            .is_some_and(|vrf| vrf.ifindex == link.index);
        if is_its_device {
            tracing::info!("vrf {}: its device was removed", link.name);
            self.vrf_withdrawn.insert(link.name.clone());
            let _ = self.tx.send(Message::VrfDel {
                name: link.name.clone(),
            });
        }
    }

    /// Give a leftover's table back, unless a VRF of the configuration is
    /// on it by now: a device taken away by hand, and its table given, by
    /// hand again, to a device the configuration names.
    fn vrf_table_release_unused(&mut self, table_id: u32) -> bool {
        let unused = !self.vrfs.values().any(|vrf| vrf.table_id == table_id);
        if unused {
            self.vrf_id_alloc.release(table_id);
        }
        unused
    }

    /// Make the device of VRF `name` on the lowest free table, and return
    /// its ifindex and table.
    ///
    /// A table the kernel refuses because another VRF device has it is
    /// passed over and the next one tried: a device made by hand since
    /// the startup dump is not known here. It is not reserved either, so
    /// the table is offered again once that device is gone.
    async fn vrf_make(&mut self, name: &str) -> Option<(u32, u32)> {
        /// Far more devices than could be made behind the daemon's back
        /// between two of its own; a bound all the same.
        const TRIES: usize = 64;
        let mut refused = BTreeSet::new();
        for _ in 0..TRIES {
            let Some(table_id) = self.vrf_id_alloc.allocate_skipping(&refused) else {
                tracing::warn!("vrf_add({}) failed — id space exhausted", name);
                return None;
            };
            match self.fib_handle.vrf_add(name, table_id).await {
                Ok(ifindex) => return Some((ifindex, table_id)),
                Err(error) => {
                    // The id goes back either way: nothing was made on it.
                    self.vrf_id_alloc.release(table_id);
                    if error != crate::fib::VrfAddError::TableBusy {
                        return None;
                    }
                    tracing::info!(
                        "vrf_add({name}): table {table_id} is another VRF device's, trying the next"
                    );
                    refused.insert(table_id);
                }
            }
        }
        tracing::warn!("vrf_add({name}) failed: the kernel refused {TRIES} tables");
        None
    }

    /// Empty the list of the devices an earlier run left, and return the
    /// ones to remove: each with its table, or `None` when the table is
    /// not its own any more ([`Self::vrf_table_release_unused`]) and
    /// stays as it is. The tables that go are free from here on.
    ///
    /// A VRF of the configuration is never among them. `vrf_named` takes
    /// a name off the list before the VRF is made; this is the second
    /// lock on that door, since what is returned here is deleted.
    fn vrf_leftovers_take(&mut self) -> Vec<(String, Option<u32>)> {
        let mut gone = Vec::new();
        for (name, table_id) in std::mem::take(&mut self.vrf_leftovers) {
            if self.vrfs.contains_key(&name) {
                continue;
            }
            let unused = self.vrf_table_release_unused(table_id);
            gone.push((name, unused.then_some(table_id)));
        }
        gone
    }

    /// Remove the VRF devices an earlier run left that no configuration
    /// has named: at the leftover sweep, and when the daemon is asked to
    /// stop before it.
    ///
    /// Each goes as a deleted VRF does. What zebra-rs holds in its table
    /// is withdrawn and the unreachable default the table ends in taken
    /// out, since neither goes through an interface of the VRF and the
    /// kernel keeps both; then the device, whose interfaces the kernel
    /// puts back in the global table. A device that is gone already, or
    /// is no VRF device any more, is left alone.
    pub(super) async fn vrf_leftovers_remove(&mut self) {
        for (name, table_id) in self.vrf_leftovers_take() {
            if let Some(table_id) = table_id {
                self.vrf_table_withdraw(table_id).await;
                self.fib_handle
                    .vrf_unreachable_default_set(&name, table_id, false)
                    .await;
            }
            if self
                .fib_handle
                .vrf_index_table_by_name(&name)
                .await
                .is_some()
            {
                self.fib_handle.vrf_del(&name).await;
                tracing::info!(
                    "vrf {name}: left by an earlier run and named by no configuration, removed"
                );
            }
        }
    }

    /// Make sure the sr0 dummy interface exists and is up. Called once
    /// at startup after the initial FIB dump has populated `self.links`,
    /// so we can detect a pre-existing sr0 and avoid clobbering it.
    /// Sets `sr0_owned = true` only when this process created the
    /// device — used by the shutdown path to decide whether to delete it.
    pub async fn ensure_sr0_dummy(&mut self) {
        if self.links.values().any(|link| link.name == SR0_DUMMY_NAME) {
            // Operator (or a prior run) left sr0 in place — assume they
            // own its lifecycle and just verify it's up.
            return;
        }
        let Some(ifindex) = self.fib_handle.dummy_add(SR0_DUMMY_NAME).await else {
            tracing::warn!("sr0 dummy create failed — End SID installs will fall back to lo");
            return;
        };
        if let Err(err) = self.fib_handle.link_set_up(ifindex).await {
            tracing::warn!("rib: failed to bring {SR0_DUMMY_NAME} up: {err}");
        }
        self.sr0_owned = true;
        // tracing::info!("sr0 dummy created (ifindex={})", ifindex);
    }

    /// Inverse of `ensure_sr0_dummy` — only deletes when this process
    /// created the device. Called from the Shutdown message handler.
    pub async fn cleanup_sr0_dummy(&self) {
        if !self.sr0_owned {
            return;
        }
        self.fib_handle.dummy_del(SR0_DUMMY_NAME).await;
    }

    /// Install an allocated SID into the FIB: allocate / share a kernel
    /// nhid via NexthopMap, install the route as RouteType::Local with
    /// seg6local action, and record the entry in `self.sids` so the
    /// show table reflects it.
    async fn sid_install(&mut self, mut sid: Sid) {
        // Its owner fixed in the configuration the function it had
        // allocated: nothing to install.
        if let Some(held) = self.sids.get_mut(&sid.addr)
            && held.allocation_type != sid.allocation_type
            && (held.behavior, held.table_id) == (sid.behavior, sid.table_id)
            && (&held.owner, &held.locator) == (&sid.owner, &sid.locator)
        {
            held.allocation_type = sid.allocation_type;
            return;
        }
        let original_ifindex = sid.ifindex;
        if sid.ifindex == 0
            && let Some(ifindex) = self.resolve_sid_ifindex(sid.behavior, sid_next_hop(&sid))
        {
            sid.ifindex = ifindex;
        }
        // A SID the RIB gave its device follows it from here on.
        if original_ifindex == 0 && follows_device(sid.behavior) {
            self.sid_device_sids.insert(sid.addr);
        } else {
            self.sid_device_sids.remove(&sid.addr);
        }
        crate::rib_trace!(
            RibSrv6,
            "[sid_install] addr={} behavior={:?} locator={} owner={} \
                 ifindex={} (orig={}) nh6={:?}",
            sid.addr,
            sid.behavior,
            sid.locator,
            sid.owner,
            sid.ifindex,
            original_ifindex,
            sid.nh6,
        );
        // No usable ifindex → skip FIB install but keep the registry
        // entry so the LSP advertisement and show table are unaffected.
        if sid.ifindex == 0 {
            tracing::warn!(
                "[sid_install] addr={} skipped — no SID device ifindex resolved yet",
                sid.addr
            );
            self.sids.insert(sid.addr, sid);
            return;
        }

        let uni = Self::sid_nexthop_uni(&sid);
        let Some(group) = self.nmap.fetch(&uni, RT_TABLE_MAIN) else {
            tracing::warn!(
                "[sid_install] addr={} NexthopMap::fetch returned None",
                sid.addr
            );
            self.sids.insert(sid.addr, sid);
            return;
        };
        let gid = group.gid();
        let need_install = !group.is_installed();
        // The SID's device is given, so the group is usable as it is. A
        // static route with the same action on the same device shares
        // it, and a group held here was never resolved for that route:
        // it waited for the next next-hop sync to find the group valid.
        group.set_valid(true);
        group.refcnt_inc();
        crate::rib_trace!(
            RibSrv6,
            "[sid_install] addr={} resolved gid={} need_install={} refcnt={}",
            sid.addr,
            gid,
            need_install,
            group.refcnt(),
        );

        if need_install {
            let installed = self.fib_handle.nexthop_add(group).await;
            if let Some(g) = self.nmap.get_mut(gid) {
                g.set_installed(installed);
            }
        }
        let ifindex = sid.ifindex;
        self.fib_handle.route_sid_install(&sid, gid, ifindex).await;

        // Surface the SID in the IPv6 RIB so `show ipv6 route` reflects
        // it. We index by `Sid::prefix()` so install / uninstall keep
        // RIB and FIB in lock-step (uN is a /(LB+LN) install; the rest
        // are /128).
        self.sid_rib_insert(&sid);

        let addr = sid.addr;
        self.sids.insert(sid.addr, sid);
        // A protected End.DT46 SID installed while its PE-CE link is
        // already down must go straight to its redirect form.
        self.apply_egress_redirect(addr).await;
    }

    /// Insert a `RibEntry` for this SID into `self.table_v6`. Replaces
    /// any prior entry for the same prefix that was owned by a SID
    /// (idempotent across re-installs); leaves SPF-installed entries
    /// alone.
    fn sid_rib_insert(&mut self, sid: &Sid) {
        let prefix = sid.prefix();
        let entry = sid_rib_entry(sid);
        let entries = self.table_v6.entry(prefix).or_default();
        entries.retain(|e| !is_seg6local_entry(e));
        entries.push(entry);
    }

    /// Remove a previously-inserted SID `RibEntry`. Must match the same
    /// prefix the install used.
    fn sid_rib_remove(&mut self, sid: &Sid) {
        let prefix = sid.prefix();
        if let Some(entries) = self.table_v6.get_mut(&prefix) {
            entries.retain(|e| !is_seg6local_entry(e));
        }
        super::route::forget_drained(&mut self.table_v6, &prefix);
    }

    /// Tear down a previously-installed SID. Walks back through the
    /// same NexthopMap entry the install used; the kernel nhid is only
    /// removed when the last referencing SID drops it.
    async fn sid_uninstall(&mut self, addr: Ipv6Addr) {
        self.sid_device_sids.remove(&addr);
        let Some(sid) = self.sids.remove(&addr) else {
            return;
        };

        // Drop the RIB entry first so a concurrent show doesn't see a
        // dangling row after the kernel install is gone.
        self.sid_rib_remove(&sid);

        if sid.ifindex == 0 {
            // Wasn't installed (no loopback at SidAdd time); nothing to
            // tear down on the kernel side.
            return;
        }

        self.fib_handle.route_sid_uninstall(&sid).await;

        let uni = Self::sid_nexthop_uni(&sid);
        let Some(group) = self.nmap.fetch(&uni, RT_TABLE_MAIN) else {
            return;
        };
        let gid = group.gid();
        group.refcnt_dec();
        if group.refcnt() == 0 {
            self.fib_handle.nexthop_del(group).await;
            if let Some(g) = self.nmap.get_mut(gid) {
                g.set_installed(false);
            }
        }
    }

    /// Move every local SID the RIB gave a device to the device it has
    /// now ([`Self::resolve_sid_ifindex`]): `segment-routing
    /// sid-interface` or sr0 for a SID with no outgoing interface, and
    /// with `--feature sdplane` the next hop's interface or sr0 for a
    /// cross-connect. Called when the leaf changed, when a link of its
    /// name appeared, went away, came up or went down, and with the
    /// feature after each resolve of the RIB, which is when a next hop's
    /// connected route came or went. A SID already on the right device
    /// is left alone, so a call with nothing to do costs a lookup for
    /// each such SID.
    ///
    /// A move is the route's delete and then its add, not one replace:
    /// a reader of the routes of one device (sdplane takes those of its
    /// router interfaces, and neither a delete nor a replace it is told
    /// of on another device) would keep a SID that moved away from it.
    /// When the old device went down the kernel dropped the route
    /// itself and the delete finds none, which is as good.
    pub(crate) async fn sid_device_sync(&mut self) {
        // The SID registry: what IS-IS, OSPFv3 and BGP allocated.
        let moving: Vec<(Sid, u32)> = self
            .sid_device_sids
            .iter()
            .filter_map(|addr| self.sids.get(addr))
            .filter_map(|sid| {
                let device = self.resolve_sid_ifindex(sid.behavior, sid_next_hop(sid))?;
                (sid.ifindex != device).then(|| (sid.clone(), device))
            })
            .collect();
        for (mut sid, device) in moving {
            crate::rib_trace!(
                RibSrv6,
                "[sid_device_sync] addr={} behavior={:?} ifindex {} -> {}",
                sid.addr,
                sid.behavior,
                sid.ifindex,
                device
            );
            if self.redirected_sids.contains_key(&sid.addr) {
                // Redirected to its protector (egress protection): the
                // route in the kernel is the H.Encaps on the underlay
                // link, and no seg6local route is on the SID device.
                // Only the device of record moves, for the restore.
                self.sid_device_record(sid, device);
                continue;
            }
            self.sid_uninstall(sid.addr).await;
            sid.ifindex = 0;
            self.sid_install(sid).await;
        }

        // Static routes with an `action`: they are installed with the
        // route and never enter the registry (`Self::ipv6_route_add`
        // gives them their device).
        let moving: Vec<(Ipv6Net, RibEntry, u32)> = self
            .static_sid_routes
            .iter()
            .filter_map(|prefix| {
                let entries = self.table_v6.get(prefix)?;
                let entry = entries.iter().find(|e| e.rtype == RibType::Static)?;
                let Nexthop::Uni(uni) = &entry.nexthop else {
                    return None;
                };
                let device = self.resolve_sid_ifindex(uni.seg6local_action?, uni.addr)?;
                (uni.ifindex_origin != Some(device)).then(|| (*prefix, entry.clone(), device))
            })
            .collect();
        for (prefix, old, device) in moving {
            let Nexthop::Uni(uni) = &old.nexthop else {
                continue;
            };
            crate::rib_trace!(
                RibSrv6,
                "[sid_device_sync] static {} action={:?} ifindex {:?} -> {}",
                prefix,
                uni.seg6local_action,
                uni.ifindex_origin,
                device
            );
            // The route as the configuration gave it, without a device:
            // `ipv6_route_add` gives it the one of now.
            let mut entry = RibEntry::new(RibType::Static);
            entry.distance = old.distance;
            entry.metric = old.metric;
            entry.nexthop = Nexthop::Uni(NexthopUni {
                addr: uni.addr,
                metric: uni.metric,
                weight: uni.weight,
                seg6local_action: uni.seg6local_action,
                ..Default::default()
            });
            self.ipv6_route_del(&prefix, old, RT_TABLE_MAIN).await;
            self.ipv6_route_add(&prefix, entry, RT_TABLE_MAIN).await;
        }

        self.sid_device_announce();
    }

    /// Tell the protocols the SID device when it is another than they
    /// were last told (`RibRx::SidDevice`), so that each shows its SIDs
    /// where they are. After the SIDs moved: until then the name told
    /// before is the right one.
    fn sid_device_announce(&mut self) {
        let Some(name) = self
            .resolve_sid_device_ifindex()
            .and_then(|ifindex| self.links.get(&ifindex))
            .map(|link| link.name.clone())
        else {
            return;
        };
        // Never told and on sr0: what every protocol takes it to be.
        if self.sid_device_announced.is_none() && name == SR0_DUMMY_NAME {
            return;
        }
        if self.sid_device_announced.as_deref() != Some(name.as_str()) {
            self.api_sid_device_update(&name);
            self.sid_device_announced = Some(name);
        }
    }

    /// Change the device a SID is recorded on, with the next-hop group
    /// it holds and its line of the IPv6 table, and nothing in the
    /// kernel. For a SID that has no seg6local route there to move
    /// ([`Self::sid_device_sync`]).
    fn sid_device_record(&mut self, mut sid: Sid, device: u32) {
        let old = Self::sid_nexthop_uni(&sid);
        if sid.ifindex != 0
            && let Some(group) = self.nmap.fetch(&old, RT_TABLE_MAIN)
        {
            group.refcnt_dec();
        }
        sid.ifindex = device;
        let new = Self::sid_nexthop_uni(&sid);
        if let Some(group) = self.nmap.fetch(&new, RT_TABLE_MAIN) {
            group.set_valid(true);
            group.refcnt_inc();
        }
        self.sid_rib_insert(&sid);
        self.sids.insert(sid.addr, sid);
    }

    /// A link named `name` appeared, went away, came up or went down:
    /// when it is `segment-routing sid-interface`, the SIDs move to it
    /// or off it.
    pub(crate) async fn sid_device_link_event(&mut self, name: &str) {
        if self.sid_interface.as_deref() == Some(name) {
            self.sid_device_sync().await;
        }
    }

    /// `set segment-routing sid-interface <name>`. Stored until the
    /// commit's end ([`Self::sid_interface_commit`]).
    fn sid_interface_config_exec(&mut self, mut args: Args, op: ConfigOp) -> Option<()> {
        if op.is_set() {
            self.sid_interface_config = Some(args.string()?);
        } else {
            self.sid_interface_config = None;
        }
        Some(())
    }

    /// At the end of a commit `segment-routing sid-interface` takes
    /// effect and the SIDs move.
    async fn sid_interface_commit(&mut self) {
        if self.sid_interface == self.sid_interface_config {
            return;
        }
        self.sid_interface = self.sid_interface_config.clone();
        self.sid_device_sync().await;
    }

    /// Apply an operator RFC 9524 Replication segment (`replication-segment`
    /// config): register its local `End.Replicate` SID (which tees into
    /// cradle's `SRV6_LOCALSID`, so the XDP stage hands matching frames to the
    /// TC replication path) and tee its downstream branch set to cradle's
    /// `REPL_SEG`. Replaces any prior segment of `name`; a missing `sid`
    /// tears the segment down. Branches are all remote today — operator
    /// Bud/local delivery is a follow-up.
    async fn repl_seg_apply(&mut self, name: String, config: ReplSegConfig) {
        let Some(sid_addr) = config.sid else {
            self.repl_seg_remove(name).await;
            return;
        };
        // A changed SID for the same segment name: retire the old one first.
        if let Some(&old) = self.repl_segs.get(&name)
            && old != sid_addr
        {
            self.fib_handle.cradle_repl_seg_del(old).await;
            self.sid_uninstall(old).await;
        }
        let sid = Sid {
            addr: sid_addr,
            behavior: SidBehavior::EndReplicate,
            context: SidContext::None,
            owner: SidOwner::new("srv6", 0),
            locator: String::new(),
            allocation_type: crate::rib::SidAllocationType::Dynamic,
            ifindex: 0,
            nh6: None,
            structure: None,
            table_id: 0,
            segs: Vec::new(),
            flavors: 0,
        };
        self.sid_install(sid).await;
        let branches: Vec<(Ipv6Addr, u32, bool)> = config
            .branches
            .iter()
            .map(|(bsid, nh)| (*bsid, *nh, false))
            .collect();
        let n_branches = branches.len();
        self.fib_handle
            .cradle_repl_seg_set(sid_addr, config.hop_limit_threshold, branches)
            .await;
        tracing::info!(
            "repl seg {name}: End.Replicate SID {sid_addr}, {n_branches} branch(es) teed to cradle"
        );
        self.repl_segs.insert(name, sid_addr);
    }

    /// Remove an operator Replication segment: withdraw its cradle `REPL_SEG`
    /// entry and uninstall its `End.Replicate` SID.
    async fn repl_seg_remove(&mut self, name: String) {
        if let Some(sid_addr) = self.repl_segs.remove(&name) {
            self.fib_handle.cradle_repl_seg_del(sid_addr).await;
            self.sid_uninstall(sid_addr).await;
        }
    }

    /// Resolve a mirror-context route's VRF name to its kernel table id
    /// and the seg6 device, then install it. A VRF the RIB doesn't know
    /// yet is skipped — IS-IS re-sends on its next reconcile (config /
    /// locator change), by which point the VRF master has usually
    /// appeared.
    async fn mirror_route_install(
        &mut self,
        prefix: ipnet::Ipv6Net,
        context_table: u32,
        vrf_name: String,
    ) {
        let Some(vrf_table) = self.vrfs.get(&vrf_name).map(|v| v.table_id) else {
            tracing::warn!(
                "[mirror_route] vrf {} not known — skipping mirror-context install of {}",
                vrf_name,
                prefix
            );
            return;
        };
        let Some(ifindex) = self.resolve_sr0_ifindex() else {
            tracing::warn!(
                "[mirror_route] no seg6 device — skipping mirror-context install of {}",
                prefix
            );
            return;
        };
        self.fib_handle
            .route_mirror_context_install(&prefix, context_table, vrf_table, ifindex)
            .await;
    }

    /// True when the VRF behind `table_id` still has an operationally-up,
    /// addressed, non-loopback member link — i.e. it can still reach its
    /// CE. `table_id == 0` (the main table, not a VRF SID) always
    /// delivers. Gates Mirror SID egress link protection: when the PE-CE
    /// link goes down the VRF can no longer deliver, so the protected
    /// End.DT46 service SID is redirected to the protector's Mirror SID.
    fn vrf_can_deliver(&self, table_id: u32) -> bool {
        if table_id == 0 {
            return true;
        }
        self.links.values().any(|link| {
            self.ifindex_vrf_id(link.index) == table_id
                && !link.is_loopback()
                && link.is_up()
                && (!link.addr4.is_empty() || !link.addr6.is_empty())
        })
    }

    /// The Mirror SID a local End.DT46 service SID is protected by: the
    /// first registered protected-locator that covers the SID's address.
    /// `None` when the SID isn't covered by any registration. The match
    /// against the node's *own* SID address is why IS-IS can send every
    /// received Mirror SID untouched — only a locator that actually covers
    /// a local service SID redirects anything.
    fn protecting_mirror_sid(&self, sid: &Sid) -> Option<std::net::Ipv6Addr> {
        if sid.behavior != SidBehavior::EndDT46 {
            return None;
        }
        self.egress_protect
            .iter()
            .find(|(loc, _)| loc.contains(&sid.addr))
            .map(|(_, m)| *m)
    }

    /// Resolve the underlay nexthop (link-local + ifindex) toward an SRv6
    /// destination — the protector's Mirror SID — by longest-prefix match
    /// in the main IPv6 table (the IS-IS route to the protector's
    /// locator). Returns the `via`/`dev` the redirect's seg6 H.Encaps
    /// route needs. `None` if the protector isn't reachable.
    fn resolve_underlay_nexthop_v6(&self, dest: std::net::Ipv6Addr) -> Option<(Ipv6Addr, u32)> {
        let host = Ipv6Net::new(dest, 128).ok()?;
        let (_, entries) = self.table_v6.get_lpm(&host)?;
        for entry in entries.iter() {
            let unis: &[NexthopUni] = match &entry.nexthop {
                Nexthop::Uni(uni) => std::slice::from_ref(uni),
                Nexthop::Multi(multi) => &multi.nexthops,
                _ => continue,
            };
            for uni in unis {
                if let (IpAddr::V6(a), Some(ifindex)) = (uni.addr, uni.ifindex()) {
                    return Some((a, ifindex));
                }
            }
        }
        None
    }

    /// Reconcile one local SID's installed FIB form against the egress-
    /// protection decision, with a **link-state latch**:
    ///
    /// - Enter the redirect form (`End.B6.Encaps -> mirror_sid`) when the
    ///   SID is protected *and* its CE-facing VRF can't deliver (PE-CE link
    ///   down).
    /// - Leave it (restore the normal End.DT46 decap) **only** when the VRF
    ///   can deliver again — never just because the protection registration
    ///   vanished. The registration is recomputed from a live LSDB scan on
    ///   every SPF and can transiently read empty (e.g. during the SPF the
    ///   PE-CE link-down itself triggers); dropping an active redirect on
    ///   that transient would black-hole the very traffic it protects. A
    ///   fast-reroute redirect must hold until the data-plane condition
    ///   that caused it clears.
    ///
    /// A single `route_sid_install` (NLM_F_REPLACE) swaps the /128 in
    /// place; `redirected_sids` tracks the live form so the FIB is only
    /// touched on an actual transition.
    pub async fn apply_egress_redirect(&mut self, addr: std::net::Ipv6Addr) {
        let Some(sid) = self.sids.get(&addr).cloned() else {
            return;
        };
        if sid.behavior != SidBehavior::EndDT46 {
            return;
        }
        let is_redirected = self.redirected_sids.contains_key(&addr);
        let can_deliver = self.vrf_can_deliver(sid.table_id);
        if is_redirected {
            // Latched: hold the redirect until the PE-CE link recovers.
            if can_deliver {
                self.fib_handle
                    .route_sid_install(&sid, 0, sid.ifindex)
                    .await;
                self.redirected_sids.remove(&addr);
                tracing::info!(
                    "[egress-protect] restore {} -> End.DT46 (VRF table {} delivers again)",
                    addr,
                    sid.table_id
                );
            }
        } else if !can_deliver {
            // Enter redirect: the VRF can't deliver and a peer protects us.
            // Re-encapsulate (seg6 H.Encaps, route-level — not a seg6local
            // endpoint action, since the inbound SRH is already exhausted)
            // toward the protector's Mirror SID via the underlay nexthop.
            let Some(mirror_sid) = self.protecting_mirror_sid(&sid) else {
                return;
            };
            let Some((nh6, ifindex)) = self.resolve_underlay_nexthop_v6(mirror_sid) else {
                tracing::warn!(
                    "[egress-protect] {} protected by {} but protector unreachable — not redirecting",
                    addr,
                    mirror_sid
                );
                return;
            };
            self.fib_handle
                .route_sid_redirect_install(&sid.prefix(), mirror_sid, nh6, ifindex)
                .await;
            self.redirected_sids.insert(addr, mirror_sid);
            tracing::info!(
                "[egress-protect] redirect {} -> seg6 H.Encaps [{}] via {} dev {} (VRF table {} can't deliver)",
                addr,
                mirror_sid,
                nh6,
                ifindex,
                sid.table_id
            );
        }
    }

    /// Re-evaluate every local End.DT46 SID inside a protected locator (or
    /// currently redirected). Called when IS-IS resets the egress-
    /// protection registrations and on PE-CE link up/down.
    pub async fn reconcile_egress_redirects(&mut self) {
        if self.egress_protect.is_empty() && self.redirected_sids.is_empty() {
            return;
        }
        let addrs: Vec<std::net::Ipv6Addr> = self
            .sids
            .values()
            .filter(|s| s.behavior == SidBehavior::EndDT46)
            .filter(|s| {
                self.redirected_sids.contains_key(&s.addr)
                    || self.egress_protect.keys().any(|loc| loc.contains(&s.addr))
            })
            .map(|s| s.addr)
            .collect();
        for addr in addrs {
            self.apply_egress_redirect(addr).await;
        }
    }

    // ── SR-MPLS Mirror Context egress redirect ────────────────────────

    /// Resolve the SR-MPLS transport to `protector_loopback`: the outgoing
    /// label stack (the prefix-SID transport label — empty under PHP for a
    /// directly-adjacent protector) plus the underlay nexthop + ifindex,
    /// by longest-prefix match in the main IPv4 table.
    fn resolve_protector_transport_v4(
        &self,
        protector_loopback: Ipv4Addr,
    ) -> Option<(Vec<u32>, Ipv4Addr, u32)> {
        let host = Ipv4Net::new(protector_loopback, 32).ok()?;
        let (_, entries) = self.table.get_lpm(&host)?;
        for entry in entries.iter() {
            let unis: &[NexthopUni] = match &entry.nexthop {
                Nexthop::Uni(uni) => std::slice::from_ref(uni),
                Nexthop::Multi(multi) => &multi.nexthops,
                _ => continue,
            };
            for uni in unis {
                if let (IpAddr::V4(a), Some(ifindex)) = (uni.addr, uni.ifindex()) {
                    return Some((uni.mpls_label.clone(), a, ifindex));
                }
            }
        }
        None
    }

    /// Re-evaluate every BGP VPN-label `DecapVrf` ILM for the Mirror
    /// Context redirect. Called when IS-IS resets the registration and on
    /// PE-CE link up/down.
    pub async fn reconcile_egress_mpls_redirects(&mut self) {
        if self.egress_mpls_protect.is_empty() && self.redirected_vpn_labels.is_empty() {
            return;
        }
        // Snapshot the (label, table_id) of every VPN decap ILM.
        let targets: Vec<(u32, u32)> = self
            .ilm
            .iter()
            .filter_map(|(&label, entries)| {
                entries.iter().find_map(|e| match e.ilm_type {
                    IlmType::DecapVrf { table_id, .. } => Some((label, table_id)),
                    _ => None,
                })
            })
            .chain(
                // Already-redirected labels may have lost their candidate;
                // keep them so a restore can run.
                self.redirected_vpn_labels.keys().map(|&l| (l, 0)),
            )
            .collect();
        for (label, table_id) in targets {
            self.apply_egress_mpls_redirect(label, table_id).await;
        }
    }

    /// Reconcile one VPN-label ILM with the redirect decision, **latched**
    /// on link state (like the SRv6 path): override the BGP `DecapVrf` to a
    /// swap pushing `[transport…, context_label]` toward the protector when
    /// the VRF can't deliver, and restore the decap only when it can again.
    async fn apply_egress_mpls_redirect(&mut self, label: u32, table_id: u32) {
        let is_redirected = self.redirected_vpn_labels.contains_key(&label);
        // Resolve the live DecapVrf entry (the restore target) + its VRF.
        let decap = self.ilm.get(&label).and_then(|es| {
            es.iter()
                .find(|e| matches!(e.ilm_type, IlmType::DecapVrf { .. }))
                .cloned()
        });
        let vrf_table = match (&decap, is_redirected) {
            (Some(e), _) => match e.ilm_type {
                IlmType::DecapVrf { table_id, .. } => table_id,
                _ => table_id,
            },
            (None, true) => table_id, // restore-only; table_id from caller is 0/unused
            (None, false) => return,
        };
        let can_deliver = self.vrf_can_deliver(vrf_table);
        if is_redirected {
            if can_deliver && let Some(orig) = self.redirected_vpn_labels.remove(&label) {
                // Restore the BGP VPN decap, replacing the IS-IS swap
                // (the kernel holds one route per label).
                self.fib_handle.ilm_replace(label, &orig).await;
                tracing::info!(
                    "[egress-protect-mpls] restore VPN label {} -> DecapVrf (VRF table {} delivers)",
                    label,
                    vrf_table
                );
            }
        } else if !can_deliver {
            let Some(orig) = decap else { return };
            // Pick a protection (single-protector dual-homing).
            let Some(&(context_label, protector_lo)) = self.egress_mpls_protect.first() else {
                return;
            };
            let Some((mut stack, nexthop, ifindex)) =
                self.resolve_protector_transport_v4(protector_lo)
            else {
                tracing::warn!(
                    "[egress-protect-mpls] protector {} unreachable — not redirecting VPN label {}",
                    protector_lo,
                    label
                );
                return;
            };
            stack.push(context_label);
            let swap = IlmEntry {
                ilm_type: IlmType::Swap,
                nexthop: Nexthop::Uni(NexthopUni {
                    addr: IpAddr::V4(nexthop),
                    ifindex_origin: Some(ifindex),
                    mpls_label: stack.clone(),
                    valid: true,
                    ..Default::default()
                }),
                ..IlmEntry::new(RibType::Isis)
            };
            // Replace the BGP DecapVrf route at this label with the swap.
            self.fib_handle.ilm_replace(label, &swap).await;
            self.redirected_vpn_labels.insert(label, orig);
            tracing::info!(
                "[egress-protect-mpls] redirect VPN label {} -> swap {:?} via {} dev {} (VRF table {} can't deliver)",
                label,
                stack,
                nexthop,
                ifindex,
                vrf_table
            );
        }
    }

    /// Register a subscriber. `proto_id` is allocated by
    /// [`crate::config::ConfigManager::subscribe_to_rib`] before this
    /// runs; we record the row in `client_registry`, which is the
    /// sole source of truth for both inbound dispatch and the
    /// outbound push paths, after the initial-state dump and the
    /// trailing `EoR` (`send_subscribe_dump`).
    pub fn subscribe(
        &mut self,
        proto_id: ProtoId,
        tx: UnboundedSender<RibRx>,
        proto: String,
        vrf_id: u32,
        global_links: bool,
    ) {
        // A subscriber may have dropped its receiver before this
        // handler ran (e.g. its constructor failed after the
        // `Message::Subscribe` was already queued, or it was despawned).
        // It is then not registered, so we don't leave a dead entry in
        // `client_registry`, and its id is retired instead: its client
        // can have installs queued on the inbound channel, and its
        // cleanup (`proto_cleanup`) retires only registered ids.
        if tx.is_closed() || !self.send_subscribe_dump(&tx, vrf_id, global_links) {
            // Benign during startup churn: a per-VRF task that respawns
            // (table_id / SID fill in) drops its earlier subscribe before
            // this handler delivers the dump. Gated with the task
            // lifecycle traces rather than logged unconditionally.
            if crate::rib::tracing::task() {
                tracing::warn!(
                    "rib: subscriber '{proto}' dropped before subscribe could deliver dump; skipping"
                );
            }
            self.client_registry.retire_id(proto_id);
            // It never registered, so everything it sent was deferred and
            // will never be handled: it installed no ILM entry, and a
            // release its pool sent is lost with the rest. What it was
            // giving back is free.
            self.client_registry.take_deferred(proto_id);
            let freed = self.label_space.lock().free_releasing_of(&[proto_id]);
            if freed {
                self.notify_label_events();
            }
            return;
        }
        self.client_registry
            .register_with_id(proto_id, &proto, tx, vrf_id, global_links);
        // Redistribute registrations ride the inbound channel while this
        // Subscribe rides the message channel, and `event_loop`'s
        // `select!` gives the two no relative order. A RedistAdd /
        // RedistTableAdd / RedistDefaultAdd processed before this row
        // landed found no subscriber and its walk-and-replay was dropped
        // — permanently, because routes already in the store never
        // re-fire as deltas. Replay whatever the recorded filters and
        // watches imply now that the row exists.
        self.replay_pending_redist(&proto);
    }

    /// Send a new subscriber its initial-state dump and the trailing
    /// `EoR`. Every send is best-effort: returns `false` at the first
    /// `SendError` (the receiver is gone) rather than panicking.
    fn send_subscribe_dump(
        &self,
        tx: &UnboundedSender<RibRx>,
        vrf_id: u32,
        global_links: bool,
    ) -> bool {
        // Link dump. Match the steady-state dispatcher: an ordinary
        // subscriber sees only links in its own VRF, while an explicit
        // `global_links` subscriber sees every VRF. Sending every link here
        // used to let a per-VRF OSPF instance configure an interface before
        // the kernel had actually moved it into that VRF; the later VRF
        // LinkAdd was then mistaken for a duplicate ifindex.
        for link in self.links.values() {
            let link_vrf_id = self.master_vrf_id(link.master);
            if !global_links && link_vrf_id != vrf_id {
                continue;
            }
            let msg = RibRx::LinkAdd(link.clone());
            if tx.send(msg).is_err() {
                return false;
            }
            for addr in link.addr4.iter() {
                let msg = RibRx::AddrAdd(addr.clone());
                if tx.send(msg).is_err() {
                    return false;
                }
            }
            for addr in link.addr6.iter() {
                let msg = RibRx::AddrAdd(addr.clone());
                if tx.send(msg).is_err() {
                    return false;
                }
            }
        }
        // VXLAN dump. Replay every observed VXLAN device with a
        // local IP — same cold-start race motivation as the FDB
        // replay below: without this, BGP misses VXLANs that
        // `link_add` saw during `fib_dump` and Type-3 (IMET) routes
        // would never originate.
        for link in self.links.values() {
            if let (Some(vni), Some(local)) = (link.vni, link.vxlan_local) {
                let _ = tx.send(RibRx::VxlanAdd {
                    vni,
                    vtep_local: local,
                });
            }
        }
        // Bridge-port EVI membership dump, for the same cold-start race:
        // `publish_l2_evis` walks `client_registry`, which was empty while
        // `fib_dump` was building the link table, so without this replay a
        // subscriber learns nothing about ports that already existed and an
        // Ethernet Segment on one of them never gets its per-EVI A-D. Only
        // ports that resolve to at least one EVI are worth sending; an
        // empty set is the subscriber's default.
        for link in self.links.values() {
            let vnis = crate::rib::link::port_evis(&self.links, link.index);
            if !vnis.is_empty() {
                let _ = tx.send(RibRx::L2PortEvis {
                    ifindex: link.index,
                    vnis,
                });
            }
        }
        // FDB dump. Replay every existing AF_BRIDGE neighbor that
        // resolves to a known VNI. Without this, FDB entries learned
        // during `fib_dump` — i.e. *before* BGP subscribed — would
        // never reach the EVPN advertise path: `api_fdb_add` walks
        // `client_registry`, which was empty at fib_dump time. The
        // typical cold-start order is fib_dump (populates
        // `self.neighbors`) → BGP subscribe (this fn), so every
        // entry needs an explicit replay here.
        for entry in self.local_bindings.values() {
            let _ = tx.send(RibRx::FdbAdd(entry.clone()));
        }
        // Router-id replay: default-VRF subscribers get the global
        // effective value; per-VRF subscribers (registered under
        // their kernel `table_id`) get their VRF's effective value —
        // configured `vrf <name> router-id`, else derived from the
        // VRF's member interfaces, else the global value (see
        // `router_id_update`).
        let replay_router_id = if vrf_id == 0 {
            self.router_id
        } else {
            self.vrfs
                .values()
                .find(|v| v.table_id == vrf_id)
                .map(|v| v.router_id)
                .unwrap_or(self.router_id)
        };
        if !replay_router_id.is_unspecified() {
            let msg = RibRx::RouterIdUpdate(replay_router_id);
            if tx.send(msg).is_err() {
                return false;
            }
        }
        // System hostname replay, whatever the VRF: a protocol spawned
        // after the commit that set the name was not there to be told.
        // `None` is every subscriber's starting point and needs no
        // message.
        if let Some(hostname) = &self.hostname_announced
            && tx
                .send(RibRx::HostnameUpdate(Some(hostname.clone())))
                .is_err()
        {
            return false;
        }
        // The SID device, likewise: a protocol spawned after the SIDs
        // moved off sr0 was not there to be told.
        if let Some(name) = &self.sid_device_announced
            && tx.send(RibRx::SidDevice(name.clone())).is_err()
        {
            return false;
        }
        // VRF dump — only for default-VRF subscribers (BGP). A
        // per-VRF subscriber wouldn't act on VrfAdd for sibling
        // VRFs and the global Bgp is the only one that needs to
        // lift placeholder `BgpVrf` contexts to real `for_vrf`
        // once the kernel has acknowledged the master.
        if vrf_id == 0 {
            for vrf in self.vrfs.values() {
                let msg = RibRx::VrfAdd {
                    name: vrf.name.clone(),
                    table_id: vrf.table_id,
                    ifindex: vrf.ifindex,
                };
                if tx.send(msg).is_err() {
                    return false;
                }
                // RT snapshot follows the VrfAdd. The receiver
                // can already key off `name` because the replay
                // guarantees VrfAdd lands first.
                let rt_msg = RibRx::VrfRouteTargets {
                    name: vrf.name.clone(),
                    ipv4_import_rts: vrf.ipv4_import_rts.clone(),
                    ipv4_export_rts: vrf.ipv4_export_rts.clone(),
                    ipv6_import_rts: vrf.ipv6_import_rts.clone(),
                    ipv6_export_rts: vrf.ipv6_export_rts.clone(),
                    mup_import_rts: vrf.mup_import_rts.clone(),
                    mup_export_rts: vrf.mup_export_rts.clone(),
                    evpn_import_rts: vrf.evpn_import_rts.clone(),
                    evpn_export_rts: vrf.evpn_export_rts.clone(),
                };
                if tx.send(rt_msg).is_err() {
                    return false;
                }
            }
        }
        tx.send(RibRx::EoR).is_ok()
    }

    /// Replay every redistribute walk this protocol's recorded
    /// filters/watches imply. Called from `subscribe` to close the
    /// cross-channel registration race (bit `@ospfv2_redist_table`
    /// in a loaded concurrent BDD run: the pre-start table-100 route
    /// was never originated). In the unraced order the filter maps
    /// are still empty at Subscribe time, so this is a no-op.
    fn replay_pending_redist(&self, proto: &str) {
        let Some(tx) = self
            .client_registry
            .subscriber_for_proto(proto)
            .map(|s| s.rib_rx_tx.clone())
        else {
            return;
        };
        if let Some(rows) = self.redist_filters.get(proto) {
            for ((afi, rtype), subtypes) in rows.clone() {
                self.redist_walk(
                    proto,
                    afi,
                    rtype,
                    &subtypes,
                    super::redist::WalkOp::Add,
                    &tx,
                );
            }
        }
        if let Some(afis) = self.redist_default_watch.get(proto) {
            for afi in afis.clone() {
                self.redist_default_replay_add(proto, afi);
            }
        }
        for (table_id, protos) in self.redist_table_watch.iter() {
            if protos.contains(proto) {
                self.replay_table_routes_to(*table_id, &tx);
            }
        }
    }

    /// Withdraw the stale entries of `rtype` left in `table_id`
    /// ([`Message::SweepStale`]): each leaves the kernel as it leaves the
    /// RIB (`FibHandle::route_del_leftover`). A protocol's own route for a
    /// prefix replaced its leftover already, so what is found is only
    /// what it no longer has.
    pub(super) async fn sweep_stale(&mut self, rtype: RibType, v6: bool, table_id: u32) {
        let stale = |entries: &RibEntries| entries.iter().any(|e| e.rtype == rtype && e.stale);
        let main = table_id == RT_TABLE_MAIN;
        if v6 {
            let table = if main {
                Some(&self.table_v6)
            } else {
                self.vrf_tables.get(&table_id).map(|t| &t.table_v6)
            };
            let prefixes: Vec<Ipv6Net> = table
                .into_iter()
                .flat_map(|table| table.iter())
                .filter_map(|(prefix, entries)| stale(entries).then_some(prefix))
                .collect();
            for prefix in prefixes {
                if main {
                    self.ipv6_route_del(&prefix, RibEntry::new(rtype), table_id)
                        .await;
                } else {
                    self.ipv6_route_del_vrf(table_id, &prefix, RibEntry::new(rtype))
                        .await;
                }
            }
        } else {
            let table = if main {
                Some(&self.table)
            } else {
                self.vrf_tables.get(&table_id).map(|t| &t.table)
            };
            let prefixes: Vec<Ipv4Net> = table
                .into_iter()
                .flat_map(|table| table.iter())
                .filter_map(|(prefix, entries)| stale(entries).then_some(prefix))
                .collect();
            for prefix in prefixes {
                if main {
                    self.ipv4_route_del(&prefix, RibEntry::new(rtype), table_id)
                        .await;
                } else {
                    self.ipv4_route_del_vrf(table_id, &prefix, RibEntry::new(rtype))
                        .await;
                }
            }
        }
    }

    async fn proto_cleanup(&mut self, proto: String) {
        // Reclaim any dynamic label blocks the protocol held — done
        // before the rtype gate so it covers every requester.
        self.label_space.lock().release_all(&proto);
        // Its blocks' labels may be what a local pool was missing.
        self.notify_label_events();

        // And its SRv6 SIDs, before the route walk below would take
        // their RIB rows out from under `sid_uninstall`. A protocol
        // releases its own SIDs as it handles its config deletes, but a
        // despawn aborts its task right after queueing them
        // (`despawn_bgp` and siblings), so one that had not handled them
        // yet never sent the `SidDel`. The SID stayed in the table, and
        // in the kernel, for good: `isis_sr_switchover`'s rollback to
        // SR-MPLS found BGP's End.DT6 still there.
        let sids: Vec<Ipv6Addr> = self
            .sids
            .iter()
            .filter(|(_, sid)| sid.owner.proto == proto)
            .map(|(addr, _)| *addr)
            .collect();
        for addr in sids {
            self.sid_uninstall(addr).await;
        }

        // The rtype of the protocol's main-table routes and ILM entries,
        // and the families it installs them in. OSPFv2 and OSPFv3 both
        // install `RibType::Ospf`: v2 only IPv4 routes and ILM entries
        // with IPv4 gateways, v3 only IPv6 ones (the split `SweepStale`
        // keys on too). "ospf" used to walk both families, taking out
        // OSPFv3's routes as well, and "ospfv3" had no rtype here, so
        // its own routes stayed for good.
        let (rtype, v4, v6) = match proto.as_str() {
            "bgp" => (RibType::Bgp, true, true),
            "isis" => (RibType::Isis, true, true),
            "ospf" => (RibType::Ospf, true, false),
            "ospfv3" => (RibType::Ospf, false, true),
            // Protocols with no main-table rtype (e.g. a per-VRF
            // instance like `"isis:vrf:<name>"`, whose routes live in
            // `vrf_tables` and are reclaimed by `VrfDel`) still need
            // their client-registry / SR / redistribute rows dropped.
            _ => {
                self.proto_unregister(&proto);
                return;
            }
        };

        let in_family = |is_v6: bool| if is_v6 { v6 } else { v4 };

        let v4_prefixes: Vec<Ipv4Net> = self
            .table
            .iter()
            .filter_map(|(prefix, entries)| {
                (v4 && entries.iter().any(|e| e.rtype == rtype)).then_some(prefix)
            })
            .collect();
        for prefix in v4_prefixes {
            self.ipv4_route_del(&prefix, RibEntry::new(rtype), RT_TABLE_MAIN)
                .await;
        }

        let v6_prefixes: Vec<Ipv6Net> = self
            .table_v6
            .iter()
            .filter_map(|(prefix, entries)| {
                (v6 && entries.iter().any(|e| e.rtype == rtype)).then_some(prefix)
            })
            .collect();
        for prefix in v6_prefixes {
            self.ipv6_route_del(&prefix, RibEntry::new(rtype), RT_TABLE_MAIN)
                .await;
        }

        // Withdraw this protocol's contribution to every label it owns
        // a candidate at. `ilm_del` re-selects, so a label shared with
        // another protocol simply falls back to the surviving entry.
        // Only the instances being cleaned up: an entry owned by another
        // subscription (a replacement already registered) stays.
        let owners = self.client_registry.ids_for(&proto);
        let targets: Vec<(u32, IlmEntry)> = self
            .ilm
            .iter()
            .flat_map(|(label, entries)| {
                entries
                    .iter()
                    .filter(|e| {
                        e.rtype == rtype
                            && in_family(ilm_gateways_v6(e))
                            && e.owner.is_none_or(|o| owners.contains(&o))
                    })
                    .map(move |e| (*label, e.clone()))
            })
            .collect();
        // `ilm_del` also frees what their pools were giving back at these
        // labels; a release that arrives after this cleanup frees the rest
        // (`process_inbound`).
        for (label, entry) in targets {
            self.ilm_del(label, entry).await;
        }

        self.proto_unregister(&proto);
    }

    /// Drop the per-protocol registry / redist filters / SR
    /// watchers without touching the FIB. Used by
    /// `proto_cleanup` after withdrawing routes.
    fn proto_unregister(&mut self, proto: &str) {
        self.client_registry.retire(proto);
        self.redist_filters.remove(proto);
        self.redist_default_watch.remove(proto);
        self.redist_table_watch.retain(|_, protos| {
            protos.remove(proto);
            !protos.is_empty()
        });
        self.sr_clients.remove(proto);
        for watchers in self.block_watch.values_mut() {
            watchers.remove(proto);
        }
        for watchers in self.locator_watch.values_mut() {
            watchers.remove(proto);
        }
        self.nht.unregister_client(proto);
    }

    // ---- redistribute subscription handlers ------------------------
    //
    // Registry + walk-and-replay plus the steady-state delta hook
    // that fires on FIB churn.

    /// Self-route check + registry insert. Returns the Tx the walker
    /// should push routes to, or `None` if the subscription is to be
    /// silently dropped (self-loop, or subscriber never called
    /// Subscribe so there's no Tx).
    fn redist_register(
        &mut self,
        proto: &str,
        afi: super::RedistAfi,
        rtype: RibType,
        subtypes: std::collections::BTreeSet<super::RibSubType>,
    ) -> Option<UnboundedSender<RibRx>> {
        // Self-route filter — unconditional. A subscriber whose proto
        // maps to the rtype it's asking for would never receive
        // anything; drop at registration so the registry stays clean.
        if !super::redist::deliverable(proto, rtype) {
            return None;
        }
        // Record the filter row even when the subscriber row hasn't
        // landed yet (Subscribe rides the other channel): steady-state
        // deltas resolve the subscriber at delta time, and `subscribe`
        // replays the initial walk via `replay_pending_redist`. Bailing
        // before the insert used to drop BOTH permanently.
        self.redist_filters
            .entry(proto.to_string())
            .or_default()
            .insert((afi, rtype), subtypes);
        self.client_registry
            .subscriber_for_proto(proto)
            .map(|s| s.rib_rx_tx.clone())
    }

    fn redist_add(
        &mut self,
        proto: String,
        afi: super::RedistAfi,
        rtype: RibType,
        subtypes: std::collections::BTreeSet<super::RibSubType>,
    ) {
        let Some(tx) = self.redist_register(&proto, afi, rtype, subtypes.clone()) else {
            return;
        };
        self.redist_walk(
            &proto,
            afi,
            rtype,
            &subtypes,
            super::redist::WalkOp::Add,
            &tx,
        );
    }

    /// Replace the prior subtype set for `(proto, afi, rtype)` and
    /// emit the appropriate Add/Del delta. Treats a missing prior row
    /// as empty (so first-ever Update behaves like Add).
    ///
    /// Wildcard handling (`subtypes: {}` means "match every subtype"):
    /// the symmetric-difference shortcut is only valid when both
    /// sides are non-wildcard. When either side is wildcard, fall
    /// back to a full `Del(prior) + Add(new)` sweep — slightly
    /// heavier but the only correct option since "every subtype
    /// except this list" isn't expressible as a finite set without
    /// enumerating `RibSubType::Other(u8)`.
    fn redist_update(
        &mut self,
        proto: String,
        afi: super::RedistAfi,
        rtype: RibType,
        subtypes: std::collections::BTreeSet<super::RibSubType>,
    ) {
        if !super::redist::deliverable(&proto, rtype) {
            return;
        }
        let prior = self
            .redist_filters
            .get(&proto)
            .and_then(|f| f.get(&(afi, rtype)))
            .cloned()
            .unwrap_or_default();
        if prior == subtypes {
            return; // no-op
        }
        let Some(tx) = self
            .client_registry
            .subscriber_for_proto(&proto)
            .map(|s| s.rib_rx_tx.clone())
        else {
            // Subscriber row not landed yet (cross-channel race with
            // Subscribe) — still record the new set; `subscribe`
            // replays the whole filter as an Add walk.
            self.redist_filters
                .entry(proto)
                .or_default()
                .insert((afi, rtype), subtypes);
            return;
        };

        if prior.is_empty() || subtypes.is_empty() {
            // Wildcard on either side — fall back to full re-walk.
            // Consumer briefly sees Del then Add for any routes
            // shared by both filters; acceptable for redistribute
            // (config-time, not data-plane).
            self.redist_walk(&proto, afi, rtype, &prior, super::redist::WalkOp::Del, &tx);
            self.redist_walk(
                &proto,
                afi,
                rtype,
                &subtypes,
                super::redist::WalkOp::Add,
                &tx,
            );
        } else {
            // Both non-wildcard — symmetric difference is correct and
            // avoids the brief Del→Add glitch on shared subtypes.
            let removed: std::collections::BTreeSet<super::RibSubType> =
                prior.difference(&subtypes).cloned().collect();
            if !removed.is_empty() {
                self.redist_walk(
                    &proto,
                    afi,
                    rtype,
                    &removed,
                    super::redist::WalkOp::Del,
                    &tx,
                );
            }
            let added: std::collections::BTreeSet<super::RibSubType> =
                subtypes.difference(&prior).cloned().collect();
            if !added.is_empty() {
                self.redist_walk(&proto, afi, rtype, &added, super::redist::WalkOp::Add, &tx);
            }
        }

        self.redist_filters
            .entry(proto)
            .or_default()
            .insert((afi, rtype), subtypes);
    }

    fn redist_del(&mut self, proto: String, afi: super::RedistAfi, rtype: RibType) {
        let Some(tx) = self
            .client_registry
            .subscriber_for_proto(&proto)
            .map(|s| s.rib_rx_tx.clone())
        else {
            // No Tx → nothing to withdraw. Still clear the filter row
            // so memory doesn't leak across re-subscribes.
            if let Some(f) = self.redist_filters.get_mut(&proto) {
                f.remove(&(afi, rtype));
            }
            return;
        };
        // Withdraw using whatever filter we had registered.
        let Some(filter) = self
            .redist_filters
            .get(&proto)
            .and_then(|f| f.get(&(afi, rtype)))
            .cloned()
        else {
            return;
        };
        self.redist_walk(&proto, afi, rtype, &filter, super::redist::WalkOp::Del, &tx);
        if let Some(f) = self.redist_filters.get_mut(&proto) {
            f.remove(&(afi, rtype));
        }
    }

    /// Walk the table the subscriber is bound to. A subscriber's
    /// `vrf_id` (recorded at `Subscribe` time) selects the table:
    /// `0` walks the default `self.table` / `self.table_v6`; any other
    /// value is the kernel table id keying `vrf_tables`. A VRF whose
    /// table has since been torn down walks nothing.
    /// `RedistDefaultAdd`: record the watch and replay the currently
    /// selected default route (if any and not the subscriber's own)
    /// as a RouteAdd, mirroring the walk-and-replay of `redist_add`.
    fn redist_default_add(&mut self, proto: String, afi: super::RedistAfi) {
        self.redist_default_watch
            .entry(proto.clone())
            .or_default()
            .insert(afi);
        self.redist_default_replay_add(&proto, afi);
    }

    /// `RedistDefaultDel`: drop the watch. Deliberately no Del
    /// replay — the default prefix may also match an overlapping
    /// per-rtype subscription whose cache entry must survive, so the
    /// consumer purges its own cache when it stops watching.
    fn redist_default_del(&mut self, proto: String, afi: super::RedistAfi) {
        let emptied = if let Some(afis) = self.redist_default_watch.get_mut(&proto) {
            afis.remove(&afi);
            afis.is_empty()
        } else {
            false
        };
        if emptied {
            self.redist_default_watch.remove(&proto);
        }
    }

    /// Emit the current default route (per the subscriber's VRF) as a
    /// single RouteAdd, self-routes excluded. No-op when no default
    /// exists or the subscriber is unknown.
    fn redist_default_replay_add(&self, proto: &str, afi: super::RedistAfi) {
        let Some(sub) = self.client_registry.subscriber_for_proto(proto) else {
            return;
        };
        let vrf_id = sub.vrf_id;
        let tx = sub.rib_rx_tx.clone();
        match afi {
            super::RedistAfi::Ipv4 => {
                let prefix: Ipv4Net = Ipv4Net::new(std::net::Ipv4Addr::UNSPECIFIED, 0).unwrap();
                let table = if vrf_id == 0 {
                    &self.table
                } else {
                    match self.vrf_tables.get(&vrf_id) {
                        Some(t) => &t.table,
                        None => return,
                    }
                };
                let entry = table
                    .get(&prefix)
                    .and_then(|entries| entries.iter().find(|e| e.is_selected()));
                if let Some((rt, e)) = super::redist::entry_for_default_v4(&prefix, entry, proto) {
                    super::redist::emit_default_v4(&tx, None, Some((rt, e)));
                }
            }
            super::RedistAfi::Ipv6 => {
                let prefix: Ipv6Net = Ipv6Net::new(std::net::Ipv6Addr::UNSPECIFIED, 0).unwrap();
                let table = if vrf_id == 0 {
                    &self.table_v6
                } else {
                    match self.vrf_tables.get(&vrf_id) {
                        Some(t) => &t.table_v6,
                        None => return,
                    }
                };
                let entry = table
                    .get(&prefix)
                    .and_then(|entries| entries.iter().find(|e| e.is_selected()));
                if let Some((rt, e)) = super::redist::entry_for_default_v6(&prefix, entry, proto) {
                    super::redist::emit_default_v6(&tx, None, Some((rt, e)));
                }
            }
        }
    }

    fn redist_walk(
        &self,
        proto: &str,
        afi: super::RedistAfi,
        rtype: RibType,
        subtypes: &std::collections::BTreeSet<super::RibSubType>,
        op: super::redist::WalkOp,
        tx: &UnboundedSender<RibRx>,
    ) {
        let vrf_id = self
            .client_registry
            .subscriber_for_proto(proto)
            .map(|s| s.vrf_id)
            .unwrap_or(0);
        match afi {
            super::RedistAfi::Ipv4 => {
                let table = if vrf_id == 0 {
                    &self.table
                } else {
                    match self.vrf_tables.get(&vrf_id) {
                        Some(t) => &t.table,
                        None => return,
                    }
                };
                super::redist::walk_v4(table, proto, rtype, subtypes, op, tx);
            }
            super::RedistAfi::Ipv6 => {
                let table = if vrf_id == 0 {
                    &self.table_v6
                } else {
                    match self.vrf_tables.get(&vrf_id) {
                        Some(t) => &t.table_v6,
                        None => return,
                    }
                };
                super::redist::walk_v6(table, proto, rtype, subtypes, op, tx);
            }
        }
    }

    /// `table_id` is the kernel `rtm_table` the route should be
    /// installed into. Inbound envelopes from a VRF-bound subscriber
    /// arrive with their VRF's table id; legacy / internal sends
    /// arrive with [`RT_TABLE_MAIN`].
    ///
    /// IPv4/IPv6 installs dispatch to the global default-table
    /// helper (legacy path, full best-path + FIB install) when
    /// `table_id == RT_TABLE_MAIN`, or to the per-VRF helper that
    /// records the install in `vrf_tables[table_id]` otherwise.
    /// The per-VRF helper deliberately skips best-path / FIB; the
    /// import / export pipeline supplies the resolution overlay
    /// that makes the kernel install correct.
    ///
    /// ILM is VRF-agnostic at the kernel (single global MPLS table),
    /// so the dispatcher ignores `table_id` for those variants and
    /// the global path runs unchanged — see `Rib::ilm_add`.
    /// A connected route belongs in the routing table of the VRF its
    /// interface is enslaved to. Internal `Ipv4Add`/`Ipv6Add` sends
    /// arrive with `RT_TABLE_MAIN` and carry the interface ifindex on
    /// the entry; redirect the connected ones onto their interface's
    /// VRF table so they land in `vrf_tables` instead of polluting the
    /// default table. Non-connected entries and inbound envelopes that
    /// already name a VRF table are returned unchanged.
    fn route_table_for(&self, entry: &RibEntry, table_id: u32) -> u32 {
        if table_id == RT_TABLE_MAIN && entry.is_connected() {
            let vrf_id = self.ifindex_vrf_id(entry.ifindex);
            if vrf_id != 0 {
                return vrf_id;
            }
        }
        table_id
    }

    /// Pre-resolve a VRF-static route's gateway that sits directly on a
    /// VRF interface by stamping its egress `ifindex_origin`. The kernel
    /// flushes (and silently re-adds) an interface's addresses when it is
    /// enslaved to a VRF, which races our connected-route shadow out of
    /// the per-VRF table — so a table-walk resolution of an on-link
    /// gateway intermittently fails. `ifindex_origin` makes the resolver
    /// skip the table walk (`GroupUni::resolve_v6`) and install the route
    /// on-link, exactly as the kernel resolves it. Only stamps a Uni/Multi
    /// gateway the source didn't already pin to an interface.
    fn stamp_vrf_onlink(&self, entry: &mut RibEntry, table_id: u32) {
        let onlink_ifindex = |nh: IpAddr| -> Option<u32> {
            self.links.values().find_map(|link| {
                if self.ifindex_vrf_id(link.index) != table_id {
                    return None;
                }
                let hit = match nh {
                    IpAddr::V4(a) => link
                        .addr4
                        .iter()
                        .any(|x| matches!(x.addr, IpNet::V4(net) if net.contains(&a))),
                    IpAddr::V6(a) => link
                        .addr6
                        .iter()
                        .any(|x| matches!(x.addr, IpNet::V6(net) if net.contains(&a))),
                };
                hit.then_some(link.index)
            })
        };
        let stamp = |uni: &mut NexthopUni| {
            if uni.ifindex_origin.is_none()
                && let Some(ifindex) = onlink_ifindex(uni.addr)
            {
                uni.ifindex_origin = Some(ifindex);
            }
        };
        match &mut entry.nexthop {
            Nexthop::Uni(uni) => stamp(uni),
            Nexthop::Multi(multi) => multi.nexthops.iter_mut().for_each(stamp),
            _ => {}
        }
    }

    /// Apply the VRF binding `vrf` to `ifname` (`None` detaches), once both
    /// the interface and the VRF are known; until then it stays pending.
    async fn link_vrf_apply(&mut self, ifname: String, vrf: Option<String>) {
        let (ifindex, current_master) = match self.links.values().find(|l| l.name == ifname) {
            Some(link) => (link.index, link.master.unwrap_or(0)),
            None => {
                crate::rib_trace!(
                    FibVrf,
                    "link_vrf_bind: interface {} not present yet — pending",
                    ifname
                );
                return;
            }
        };

        let master = match &vrf {
            Some(vrf_name) => match self.vrfs.get(vrf_name) {
                Some(v) => v.ifindex,
                None => {
                    crate::rib_trace!(
                        FibVrf,
                        "link_vrf_bind: vrf {} not present yet — pending",
                        vrf_name
                    );
                    return;
                }
            },
            None => 0,
        };

        // Only touch the kernel when the master actually changes.
        // `pending_vrf_bind` is kept as durable desired-state (so
        // an interface flap re-binds), which means `link_add`
        // replays it (`LinkVrfReplay`) on every RTM_NEWLINK for the
        // interface. Enslaving emits a burst of those (master +
        // operstate/flag transitions), so without this guard each
        // one re-issues a redundant `link_set_master` — log spam
        // and a potential feedback loop.
        if current_master == master {
            return;
        }

        self.fib_handle.link_set_master(ifindex, master).await;
        crate::rib_trace!(
            FibVrf,
            "link_vrf_bind: ifname={} ifindex={} master={} vrf={:?}",
            ifname,
            ifindex,
            master,
            vrf
        );
    }

    /// Apply the bridge binding `bridge` to `ifname` (`None` detaches),
    /// once both the interface and the bridge are known; until then it
    /// stays pending.
    async fn link_bridge_apply(&mut self, ifname: String, bridge: Option<String>) {
        let (ifindex, current_master) = match self.links.values().find(|l| l.name == ifname) {
            Some(link) => (link.index, link.master.unwrap_or(0)),
            None => {
                crate::rib_trace!(
                    FibLink,
                    "link_bridge_bind: interface {} not present yet — pending",
                    ifname
                );
                return;
            }
        };

        // Resolve the bridge to its kernel ifindex. `master == 0`
        // detaches (`ip link set ... nomaster`). Gate on TWO
        // things, mirroring how the VRF bind resolves through
        // `self.vrfs`:
        //   1. config presence (`self.bridges`) — `BridgeDel`
        //      removes the entry synchronously, BEFORE the netlink
        //      delete that releases this port. The released port's
        //      RTM_NEWLINK (master cleared) re-fires the binding via
        //      `link_add`'s replay; gating here means it sees the bridge
        //      already gone and stays pending, instead of racing a
        //      `link_set_master` against the vanishing device —
        //      which the kernel rejects with EINVAL. The `bridge`
        //      leaf is a leafref to `/bridge/name`, so a bound
        //      bridge is always a configured one.
        //   2. kernel presence (`self.links`) for the ifindex — it
        //      lands there once `BridgeAdd`'s netlink create echoes
        //      back as RTM_NEWLINK.
        let master_ifindex = match &bridge {
            Some(bridge) => {
                if !self.bridges.contains_key(bridge) {
                    crate::rib_trace!(
                        FibLink,
                        "link_bridge_bind: bridge {} not configured — pending",
                        bridge
                    );
                    return;
                }
                match self.links.values().find(|l| l.name == *bridge) {
                    Some(l) => l.index,
                    None => {
                        crate::rib_trace!(
                            FibLink,
                            "link_bridge_bind: bridge {} not present yet — pending",
                            bridge
                        );
                        return;
                    }
                }
            }
            None => 0,
        };

        // Only touch the kernel when the master actually changes.
        // `pending_bridge_bind` is durable desired-state, so
        // `link_add` replays it (`LinkBridgeReplay`) on every
        // RTM_NEWLINK for the interface; without this guard the enslave
        // burst would re-issue redundant `link_set_master` calls (see
        // `link_vrf_apply`'s guard for the same rationale).
        if current_master == master_ifindex {
            return;
        }

        self.fib_handle
            .link_set_master(ifindex, master_ifindex)
            .await;
        crate::rib_trace!(
            FibLink,
            "link_bridge_bind: ifname={} ifindex={} master={} bridge={:?}",
            ifname,
            ifindex,
            master_ifindex,
            bridge
        );
    }

    pub(super) async fn process_msg(&mut self, msg: Message, table_id: u32) {
        match msg {
            Message::AddrDynAdd {
                ifindex,
                addr,
                origin,
                opts,
            } => {
                self.addr_dyn_add(ifindex, addr, origin, opts).await;
            }
            Message::AddrDynDel {
                ifindex,
                addr,
                origin,
            } => {
                self.addr_dyn_del(ifindex, addr, origin).await;
            }
            Message::Ipv4Add { prefix, rib } => {
                let table_id = self.route_table_for(&rib, table_id);
                if table_id == RT_TABLE_MAIN {
                    self.ipv4_route_add(&prefix, rib, table_id).await;
                    self.nht_recompute_and_notify();
                } else {
                    self.ipv4_route_add_vrf(table_id, &prefix, rib).await;
                }
            }
            Message::Ipv4Del { prefix, rib } => {
                let table_id = self.route_table_for(&rib, table_id);
                if table_id == RT_TABLE_MAIN {
                    self.ipv4_route_del(&prefix, rib, table_id).await;
                    self.nht_recompute_and_notify();
                } else {
                    self.ipv4_route_del_vrf(table_id, &prefix, rib).await;
                }
            }
            Message::Ipv6Add { prefix, rib } => {
                let table_id = self.route_table_for(&rib, table_id);
                if table_id == RT_TABLE_MAIN {
                    self.ipv6_route_add(&prefix, rib, table_id).await;
                    self.nht_recompute_and_notify();
                } else {
                    self.ipv6_route_add_vrf(table_id, &prefix, rib).await;
                }
            }
            Message::Ipv6Del { prefix, rib } => {
                let table_id = self.route_table_for(&rib, table_id);
                if table_id == RT_TABLE_MAIN {
                    self.ipv6_route_del(&prefix, rib, table_id).await;
                    self.nht_recompute_and_notify();
                } else {
                    self.ipv6_route_del_vrf(table_id, &prefix, rib).await;
                }
            }
            // Static-route install/withdraw into a named VRF's table.
            // Resolve the VRF name → kernel `table_id`; a VRF that isn't
            // up yet drops the install (re-emitted by the `VrfAdd`
            // reconcile once its table exists).
            Message::Ipv4AddVrf {
                vrf,
                prefix,
                mut rib,
            } => match self.vrfs.get(&vrf).map(|v| v.table_id) {
                Some(table_id) => {
                    self.stamp_vrf_onlink(&mut rib, table_id);
                    self.ipv4_route_add_vrf(table_id, &prefix, rib).await
                }
                None => tracing::debug!(%vrf, %prefix, "static vrf route: vrf table not up yet"),
            },
            Message::Ipv4DelVrf { vrf, prefix, rib } => {
                if let Some(table_id) = self.vrfs.get(&vrf).map(|v| v.table_id) {
                    self.ipv4_route_del_vrf(table_id, &prefix, rib).await;
                }
            }
            Message::Ipv6AddVrf {
                vrf,
                prefix,
                mut rib,
            } => match self.vrfs.get(&vrf).map(|v| v.table_id) {
                Some(table_id) => {
                    self.stamp_vrf_onlink(&mut rib, table_id);
                    self.ipv6_route_add_vrf(table_id, &prefix, rib).await
                }
                None => tracing::debug!(%vrf, %prefix, "static vrf route: vrf table not up yet"),
            },
            Message::Ipv6DelVrf { vrf, prefix, rib } => {
                if let Some(table_id) = self.vrfs.get(&vrf).map(|v| v.table_id) {
                    self.ipv6_route_del_vrf(table_id, &prefix, rib).await;
                }
            }
            Message::NexthopRegister { proto, nh, vrf_id } => {
                self.nht_register(proto, vrf_id, nh);
            }
            Message::ProtectSwitch { addr, reply } => {
                let (rewired, evicted) =
                    super::route::protect_switch(&mut self.nmap, &self.fib_handle, table_id, addr)
                        .await;
                // Distinct info lines ONLY when something actually moved —
                // the BDD log assertions key on these exact phrasings, so a
                // zero-candidate no-op must not be able to satisfy them.
                if rewired > 0 {
                    tracing::info!(
                        "ProtectSwitch {addr} table {table_id}: rewired {rewired} protection group(s) onto repairs"
                    );
                }
                if evicted > 0 {
                    tracing::info!(
                        "ProtectSwitch {addr} table {table_id}: evicted failed leg from {evicted} ECMP group(s)"
                    );
                }
                if rewired == 0 && evicted == 0 {
                    tracing::debug!("ProtectSwitch {addr} table {table_id}: no eligible groups");
                }
                if let Some(reply) = reply {
                    let _ = reply.send(super::client::ProtectSwitchResult { rewired, evicted });
                }
            }
            Message::ProtectRestore { addr } => {
                // Re-derive membership through the ordinary nexthop sync
                // rather than re-installing here: that pass already
                // recomputes each member's validity from link and route
                // state and issues one atomic replace per group whose
                // kernel membership diverged. Duplicating it would risk
                // resurrecting a leg the sync would reject.
                let stale = self.nmap.protect_restore_candidates(table_id, addr);
                if stale.is_empty() {
                    tracing::debug!("ProtectRestore {addr} table {table_id}: nothing evicted");
                } else {
                    tracing::info!(
                        "ProtectRestore {addr} table {table_id}: {} ECMP group(s) missing this leg, re-syncing",
                        stale.len()
                    );
                    ipv4_nexthop_sync(
                        &mut self.nmap,
                        &self.table,
                        &self.vrf_tables,
                        &self.links,
                        &self.fib_handle,
                    )
                    .await;
                    ipv6_nexthop_sync(
                        &mut self.nmap,
                        &self.table_v6,
                        &self.vrf_tables,
                        &self.links,
                        &self.fib_handle,
                    )
                    .await;
                }
            }
            Message::NexthopUnregister { proto, nh, vrf_id } => {
                self.nht.unregister(&proto, vrf_id, nh);
            }
            Message::LabelBlockRelease { proto, start, size } => {
                self.label_space.lock().release(&proto, start, size);
                // The block's labels may be what a local pool was missing
                // (an SRLB configured over it).
                self.notify_label_events();
            }
            Message::IlmAdd { label, ilm } => {
                self.ilm_add(label, ilm).await;
            }
            // Handled by `process_inbound`, which knows the sender.
            Message::LocalLabelRelease { .. } => {}
            Message::LocalLabelClaimed => self.notify_label_events(),
            Message::IlmDel { label, ilm } => {
                self.ilm_del(label, ilm).await;
            }
            Message::FlexAlgoRouteAdd { route } => {
                // Last-writer-wins on (algo, prefix). The same key
                // re-published from a later SPF cycle overwrites the
                // previous snapshot in place; consumers see the new
                // metric / nexthops on the next subscribe-side recv.
                self.flex_algo_routes
                    .entry(route.algo)
                    .or_default()
                    .insert(route.prefix, route.clone());
                self.api_flex_algo_route_add(&route);
            }
            Message::FlexAlgoRouteDel { algo, prefix } => {
                let became_empty = if let Some(table) = self.flex_algo_routes.get_mut(&algo) {
                    table.remove(&prefix);
                    table.iter().next().is_none()
                } else {
                    false
                };
                if became_empty {
                    self.flex_algo_routes.remove(&algo);
                }
                self.api_flex_algo_route_del(algo, prefix);
            }
            Message::FlexAlgoSrv6RouteAdd { route } => {
                // No RIB-side shadow: the per-algo locator routes already
                // live in the FIB (installed by IS-IS) and this metadata
                // is only consumed live by the colour-aware resolver, so
                // we fan it out without persisting (same delivery model
                // as the SR-MPLS path's re-broadcast).
                self.api_flex_algo_srv6_route_add(&route);
            }
            Message::FlexAlgoSrv6RouteDel { algo, prefix } => {
                self.api_flex_algo_srv6_route_del(algo, prefix);
            }
            Message::BridgeAdd { name, config } => {
                let bridge = Bridge {
                    name: name.clone(),
                    addr_gen_mode: config.addr_gen_mode,
                };
                self.bridges.insert(name.clone(), bridge.clone());
                self.fib_handle.bridge_add(&bridge).await;
            }
            Message::BridgeDel { name } => {
                let bridge = Bridge {
                    name: name.clone(),
                    ..Default::default()
                };
                self.bridges.remove(&name);
                self.fib_handle.bridge_del(&bridge).await;
            }
            Message::VlanAdd { name, config } => {
                // Both leaves are mandatory in YANG; guard anyway so a
                // partial entry can never reach the kernel path.
                let (Some(parent), Some(vlan_id)) = (config.interface.clone(), config.vlan_id)
                else {
                    tracing::warn!(
                        "vlan {}: incomplete config (interface / vlan-id missing), not applied",
                        name
                    );
                    return;
                };
                let vlan = Vlan {
                    name: name.clone(),
                    parent,
                    vlan_id,
                };
                self.vlans.insert(name.clone(), vlan.clone());
                self.vlan_apply(&vlan).await;
            }
            Message::VlanDel { name } => {
                self.vlans.remove(&name);
                self.fib_handle.vlan_del(&name).await;
            }
            Message::VxlanAdd { name, config } => {
                let vxlan = Vxlan {
                    name: name.clone(),
                    vni: config.vni,
                    local_addr: config.local_addr,
                    dport: config.dport,
                    addr_gen_mode: config.addr_gen_mode,
                    vrf: config.vrf.clone(),
                    router_mac: config.router_mac,
                };
                self.vxlan.insert(name.clone(), vxlan.clone());
                self.fib_handle.vxlan_add(&vxlan).await;
                self.vxlan_link_reread(&name).await;
            }
            Message::VxlanDel { name } => {
                // Deleting the VXLAN device removes its kernel master
                // implicitly. Drop any staged bridge-bind for it so a
                // later same-named VXLAN isn't silently re-enslaved by a
                // stale intent (belt-and-braces: a `delete vxlan X bridge
                // BR` line, when present, already clears it via the
                // `/vxlan/bridge` dispatch above).
                self.pending_bridge_bind.remove(&name);
                let vxlan = Vxlan {
                    name: name.clone(),
                    ..Default::default()
                };
                self.vxlan.remove(&name);
                self.fib_handle.vxlan_del(&vxlan).await;
            }
            Message::VrfAdd { name } => {
                if self.vrfs.contains_key(&name) {
                    // Re-creating an already-applied VRF (e.g. operator
                    // sets the same name twice in one commit batch) is a
                    // no-op: the kernel interface already exists with
                    // the previously-allocated table id, and re-issuing
                    // `ip link add` would just error.
                    return;
                }
                // A VRF master of this name may already exist in the
                // kernel: left by an earlier run that was killed, or made
                // by hand. Every VRF device is zebra-rs's own, so it is
                // used as it is, with the table the kernel has for it, and
                // from here on it is a VRF like one made below: it goes
                // when it is deleted and when the daemon is asked to stop.
                // Making a second one of the name is refused (EEXIST), and
                // would leave the VRF and its interface bindings stuck.
                let found = self.fib_handle.vrf_index_table_by_name(&name).await;
                if self.vrf_devices_foreign {
                    // The devices are another program's here. One that is
                    // there is used; one that is not is waited for, and
                    // not made: its owner makes it, on a table it chooses.
                    if found.is_none() {
                        tracing::info!("vrf_add: {name} has no device yet, waiting for it");
                        self.vrf_awaited.insert(name);
                        return;
                    }
                } else {
                    self.vrf_named(&name, found.map(|(_, table_id)| table_id));
                }
                let (ifindex, table_id) = if let Some((ifindex, table_id)) = found {
                    tracing::info!(
                        "vrf_add: adopting existing kernel VRF {} ifindex={} table_id={}",
                        name,
                        ifindex,
                        table_id
                    );
                    (ifindex, table_id)
                } else {
                    let Some(made) = self.vrf_make(&name).await else {
                        return;
                    };
                    made
                };
                // Mirror the table -> ifindex mapping into the FIB layer,
                // which needs the ifindex to tee this VRF's routes to FPM,
                // and to tell the VRF's interfaces from others: before the
                // unreachable default.
                self.fib_handle.register_vrf_ifindex(table_id, ifindex);
                // The VRF's IPv4 and IPv6 tables end in an unreachable
                // default, so that a destination they have no route for is
                // not looked up in the main table next. A VRF whose device
                // was found in the kernel gets it like one made here.
                //
                // Not where the device is another program's: how its
                // table ends is its owner's to say.
                if !self.vrf_devices_foreign {
                    self.fib_handle
                        .vrf_unreachable_default_set(&name, table_id, true)
                        .await;
                }
                self.vrfs.insert(
                    name.clone(),
                    Vrf {
                        name: name.clone(),
                        table_id,
                        ifindex,
                        // Router-id config arrives separately via
                        // `Message::VrfRouterId`; the effective value
                        // is computed by `router_id_update` below once
                        // the row exists.
                        router_id: Ipv4Addr::UNSPECIFIED,
                        router_id_config: None,
                        // Per-VRF MPLS TTL model arrives separately via
                        // `Message::VrfMplsTtl`; `None` inherits the global.
                        mpls_ttl_propagate: None,
                        // RT sets arrive separately via
                        // `Message::VrfRouteTargets` once the VRF
                        // config builder has finished parsing
                        // /vrf/<name>/{ipv4,ipv6,mup}/route-target.
                        ipv4_import_rts: std::collections::BTreeSet::new(),
                        ipv4_export_rts: std::collections::BTreeSet::new(),
                        ipv6_import_rts: std::collections::BTreeSet::new(),
                        ipv6_export_rts: std::collections::BTreeSet::new(),
                        mup_import_rts: std::collections::BTreeSet::new(),
                        mup_export_rts: std::collections::BTreeSet::new(),
                        evpn_import_rts: std::collections::BTreeSet::new(),
                        evpn_export_rts: std::collections::BTreeSet::new(),
                    },
                );
                // Park an empty per-VRF routing table set keyed by
                // the same `table_id` the kernel uses. The
                // per-`ProtoId` dispatcher writes routes here when a
                // VRF-attached protocol installs.
                self.vrf_tables.entry(table_id).or_default();
                // A locator may bind this VRF by name (End.T/uT). If it
                // was configured before the VRF existed its snapshot holds
                // table 0 — resolve it now and re-notify the IGPs.
                let bound: Vec<String> = self
                    .locators
                    .iter()
                    .filter(|(_, l)| l.vrf.as_deref() == Some(name.as_str()))
                    .filter(|(_, l)| l.table_id != table_id)
                    .map(|(n, _)| n.clone())
                    .collect();
                for lname in bound {
                    if let Some(l) = self.locators.get_mut(&lname) {
                        l.table_id = table_id;
                    }
                    self.notify_locator_watchers(&lname);
                }
                // Adopting a pre-existing kernel VRF can surface members
                // that were already enslaved before we knew this VRF, so
                // their connected routes were filed in the default table
                // (`route_table_for` saw `master_vrf_id` == 0 because the
                // VRF wasn't in `self.vrfs` yet). Now that the VRF and its
                // table exist, re-home each member's connected routes out
                // of the default table and into this one — mirroring the
                // per-interface reconcile in `link_add`. The common
                // fresh-create path has no members yet, so this is a
                // no-op there.
                let members: Vec<u32> = self
                    .links
                    .values()
                    .filter(|l| l.master == Some(ifindex) && l.is_up())
                    .map(|l| l.index)
                    .collect();
                for member in members {
                    let addrs: Vec<IpNet> = self
                        .links
                        .get(&member)
                        .map(|l| {
                            l.addr4
                                .iter()
                                .chain(l.addr6.iter())
                                .filter(|a| a.has_connected_route())
                                .map(|a| a.addr)
                                .collect()
                        })
                        .unwrap_or_default();
                    for addr in addrs {
                        // Old table is the default (0): the member was
                        // enslaved in the kernel but this VRF was unknown.
                        self.connected_route_del(member, addr, 0).await;
                        self.connected_route_add(member, addr).await;
                    }
                }
                // Re-emit any static routes configured for this VRF now
                // that its kernel table exists — the initial commit's
                // install was dropped if it raced ahead of the VRF.
                self.static_vrf_v4.reinstall(&name, &self.tx);
                self.static_vrf_v6.reinstall(&name, &self.tx);
                crate::rib_trace!(
                    FibVrf,
                    "vrf_add: {} table_id={} ifindex={}",
                    name,
                    table_id,
                    ifindex
                );
                // Notify default-VRF subscribers (currently only the
                // global BGP instance). The per-VRF spawn site lifts
                // the placeholder `ProtoContext` to a real
                // `for_vrf(rib, table_id, name)` when the VrfAdd
                // arrives — see `bgp::vrf::spawn::spawn_bgp_vrf`.
                let vrf = self.vrfs.get(&name).expect("just inserted").clone();
                self.api_vrf_add(&vrf);
                // Replay any interface bindings that were waiting for
                // this VRF to come up.
                let to_replay: Vec<String> = self
                    .pending_vrf_bind
                    .iter()
                    .filter(|(_, vrf)| vrf.as_deref() == Some(name.as_str()))
                    .map(|(ifname, _)| ifname.clone())
                    .collect();
                for ifname in to_replay {
                    let _ = self.tx.send(Message::LinkVrfReplay { ifname });
                }
                // Re-tee any EVPN symmetric-IRB L3VNI vxlan device bound to
                // this VRF. Its cradle SetVni-L3 was deferred (not registered
                // as an L2VNI) when the device's link appeared before this
                // VRF was known (config-order race); now that the VRF
                // resolves, register the L3 binding.
                let l3_devs: Vec<(String, u32, IpAddr)> = self
                    .vxlan
                    .values()
                    .filter(|v| v.vrf.as_deref() == Some(name.as_str()))
                    .filter_map(|v| {
                        let vni = v.vni?;
                        let local = self
                            .links
                            .values()
                            .find(|l| l.name == v.name)
                            .and_then(|l| l.vxlan_local)?;
                        Some((v.name.clone(), vni, local))
                    })
                    .collect();
                for (dev, vni, local) in l3_devs {
                    if let Some((vrf_table_id, rmac)) = self.vxlan_l3_binding(&dev) {
                        self.fib_handle
                            .cradle_vni_register_l3(vni, local, vrf_table_id, rmac)
                            .await;
                    }
                }
                // Compute the new VRF's effective router-id (members
                // may already be enslaved when adopting a pre-existing
                // kernel VRF) — and re-evaluate the global pick, which
                // excludes VRF-enslaved links and may change now that
                // this master is known.
                self.router_id_update();
            }
            Message::VrfDel { name } => {
                // Unbind any End.T/uT locator that referenced this VRF —
                // its node SID degrades to plain End/uN until the VRF
                // returns.
                let bound: Vec<String> = self
                    .locators
                    .iter()
                    .filter(|(_, l)| l.vrf.as_deref() == Some(name.as_str()))
                    .filter(|(_, l)| l.table_id != 0)
                    .map(|(n, _)| n.clone())
                    .collect();
                for lname in bound {
                    if let Some(l) = self.locators.get_mut(&lname) {
                        l.table_id = 0;
                    }
                    self.notify_locator_watchers(&lname);
                }
                // The subscribers are told while the VRF is whole: what
                // they close now, their peers see closed. Once its routes
                // and its device are gone a socket bound to it has no way
                // out, and a neighbor or a cache is left to find out by
                // its own timers. Nothing else of the RIB is done in the
                // meantime; the wait is bounded.
                if self.vrfs.contains_key(&name) {
                    let released = self.api_vrf_going(&name);
                    if !released.wait(crate::rib::api::VRF_RELEASE_WAIT).await {
                        tracing::info!(
                            "vrf_del: {name}: a subscriber still holds it after {:?}, going on",
                            crate::rib::api::VRF_RELEASE_WAIT
                        );
                    }
                }
                // Where the devices are another program's: a VRF whose
                // device its owner removed is taken out here and waits
                // for the device again; one the configuration deletes
                // waits for nothing any more.
                let withdrawn = self.vrf_withdrawn.remove(&name);
                if withdrawn {
                    self.vrf_awaited.insert(name.clone());
                } else {
                    self.vrf_awaited.remove(&name);
                }
                let Some(vrf) = self.vrfs.remove(&name) else {
                    // Either never created, or a previous VrfAdd failed
                    // partway through. Nothing to undo locally; defer to
                    // netlink to clean up if the kernel happens to have
                    // an interface by that name. A device that is
                    // another program's is not zebra-rs's to clean up.
                    if !self.vrf_devices_foreign {
                        self.fib_handle.vrf_del(&name).await;
                    }
                    return;
                };
                // The VRF's tables go from the RIB, and what zebra-rs
                // installed in them from the kernel: the kernel removes
                // with the device only the routes through the VRF's own
                // interfaces, and the table id is handed out again.
                self.vrf_table_withdraw(vrf.table_id).await;
                // So does the unreachable default its tables end in: it
                // goes through no interface of the VRF.
                if !self.vrf_devices_foreign {
                    self.fib_handle
                        .vrf_unreachable_default_set(&name, vrf.table_id, false)
                        .await;
                }
                self.fib_handle.unregister_vrf_ifindex(vrf.table_id);
                // The FPM mirror would keep the VRF's routes — and every
                // later reconnect would replay the dead VRF's routes back
                // into APPL_DB, possibly keyed to a recycled ifindex.
                self.fib_handle.fpm_flush_vrf(vrf.ifindex).await;
                // Nexthops tracked in the dropped table no longer
                // resolve — push the unreachable flip to their watchers.
                self.nht_recompute_and_notify();
                // The device goes with a VRF zebra-rs made it for. One
                // that is another program's stays, and so does its
                // table, which zebra-rs never gave out.
                if !self.vrf_devices_foreign {
                    self.fib_handle.vrf_del(&name).await;
                    self.vrf_id_alloc.release(vrf.table_id);
                }
                tracing::info!("vrf_del: {} (table_id={})", name, vrf.table_id);
                self.api_vrf_del(&name);
            }
            Message::VrfRouteTargets {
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
                // Idempotent — the message carries a full snapshot
                // of the staged RT sets, replacing whatever was on
                // the `Vrf` row before. A `VrfRouteTargets` for an
                // unknown VRF name is dropped silently: the YANG
                // commit always emits `VrfAdd` first, so the only
                // way to hit the `None` arm is via an out-of-order
                // self-send.
                if let Some(vrf) = self.vrfs.get_mut(&name) {
                    vrf.ipv4_import_rts = ipv4_import_rts;
                    vrf.ipv4_export_rts = ipv4_export_rts;
                    vrf.ipv6_import_rts = ipv6_import_rts;
                    vrf.ipv6_export_rts = ipv6_export_rts;
                    vrf.mup_import_rts = mup_import_rts;
                    vrf.mup_export_rts = mup_export_rts;
                    vrf.evpn_import_rts = evpn_import_rts;
                    vrf.evpn_export_rts = evpn_export_rts;
                    let vrf_snapshot = vrf.clone();
                    self.api_vrf_route_targets(&vrf_snapshot);
                } else {
                    tracing::debug!(
                        vrf = %name,
                        "rib: VrfRouteTargets for unknown VRF; dropping",
                    );
                }
            }
            Message::VrfRouterId { name, router_id } => {
                // Same ordering contract as `VrfRouteTargets`: the
                // YANG commit emits `VrfAdd` first, so an unknown name
                // here is an out-of-order self-send — drop it.
                if let Some(vrf) = self.vrfs.get_mut(&name) {
                    vrf.router_id_config = router_id;
                    // Recompute + emit (configured wins; delete falls
                    // back to the derived pick / global value).
                    self.router_id_update();
                } else {
                    tracing::debug!(
                        vrf = %name,
                        "rib: VrfRouterId for unknown VRF; dropping",
                    );
                }
            }
            Message::VrfMplsTtl { name, model } => {
                // Same VrfAdd-first ordering contract as `VrfRouterId`.
                let table_id = if let Some(vrf) = self.vrfs.get_mut(&name) {
                    vrf.mpls_ttl_propagate = model;
                    Some(vrf.table_id)
                } else {
                    tracing::debug!(
                        vrf = %name,
                        "rib: VrfMplsTtl for unknown VRF; dropping",
                    );
                    None
                };
                // Push the effective per-VRF model into the cradle tee (keyed
                // by table id). `None` clears the override so the tee falls
                // back to the global model.
                #[cfg(target_os = "linux")]
                if let Some(table_id) = table_id {
                    self.fib_handle
                        .set_cradle_vrf_mpls_pipe(table_id, model.map(|m| m.is_pipe()));
                }
            }
            Message::LinkVrfBind { ifname, vrf } => {
                // Always record operator intent so a later kernel
                // NewLink (interface appears) or VrfAdd (master is
                // created) can fire the bind without the operator
                // re-issuing the command.
                if vrf.is_none() {
                    self.pending_vrf_bind.remove(&ifname);
                } else {
                    self.pending_vrf_bind.insert(ifname.clone(), vrf.clone());
                }

                self.link_vrf_apply(ifname, vrf).await;
            }
            Message::LinkVrfReplay { ifname } => {
                // The binding as recorded now, not as it was when the link
                // event that queued this was handled: one withdrawn since
                // (`delete interface X vrf`) is not re-applied.
                if let Some(vrf) = self.pending_vrf_bind.get(&ifname).cloned() {
                    self.link_vrf_apply(ifname, vrf).await;
                }
            }
            Message::LinkBridgeBind { ifname, bridge } => {
                // Always record operator intent so a later kernel
                // NewLink (the slave interface appears, or the bridge
                // master is created) can fire the bind without the
                // operator re-issuing the command.
                if bridge.is_none() {
                    self.pending_bridge_bind.remove(&ifname);
                } else {
                    self.pending_bridge_bind
                        .insert(ifname.clone(), bridge.clone());
                }

                self.link_bridge_apply(ifname, bridge).await;
            }
            Message::LinkBridgeReplay { ifname } => {
                // As `LinkVrfReplay`: a bridge binding withdrawn after the
                // event that queued this (`delete interface X bridge`) is
                // not re-applied. It was: a replay queued from the enslave
                // burst, handled after the detach and its kernel echo,
                // enslaved the port again.
                if let Some(bridge) = self.pending_bridge_bind.get(&ifname).cloned() {
                    self.link_bridge_apply(ifname, bridge).await;
                }
            }
            Message::BlockAdd { name, config } => {
                let block = config.to_block();
                self.blocks.insert(name.clone(), block);
                self.reserve_sr_blocks();
                self.notify_block_watchers(&name);
            }
            Message::BlockDel { name } => {
                self.blocks.remove(&name);
                // The default block is always present — re-seed it so a
                // delete of `default` reverts to the canonical values
                // rather than leaving subscribers without a block.
                if name == DEFAULT_BLOCK_NAME {
                    self.blocks
                        .insert(DEFAULT_BLOCK_NAME.to_string(), Block::default_block());
                }
                self.reserve_sr_blocks();
                self.notify_block_watchers(&name);
            }
            Message::LocatorAdd { name, config } => {
                let mut locator = config.to_locator();
                // Resolve the End.T/uT VRF binding against the registry.
                // The VRF may not exist yet (netlink creation is async) —
                // vrf_add re-resolves and re-notifies when it appears.
                if let Some(vrf) = &locator.vrf {
                    locator.table_id = self.vrfs.get(vrf).map(|v| v.table_id).unwrap_or(0);
                }
                self.locators.insert(name.clone(), locator);
                self.notify_locator_watchers(&name);
            }
            Message::LocatorDel { name } => {
                self.locators.remove(&name);
                self.notify_locator_watchers(&name);
            }
            Message::ReplSegAdd { name, config } => {
                self.repl_seg_apply(name, config).await;
            }
            Message::ReplSegDel { name } => {
                self.repl_seg_remove(name).await;
            }
            Message::SrSubscribe { proto, tx } => {
                self.sr_clients.insert(proto, tx);
            }
            Message::SrBlockWatch { proto, name } => {
                self.block_watch
                    .entry(name.clone())
                    .or_default()
                    .insert(proto.clone());
                // Push the current value so the subscriber doesn't have to
                // wait for the next change to learn what's there today.
                if let Some(tx) = self.sr_clients.get(&proto) {
                    let _ = tx.send(RibSrRx::Block {
                        name: name.clone(),
                        block: self.blocks.get(&name).cloned(),
                    });
                }
            }
            Message::SrBlockUnwatch { proto, name } => {
                if let Some(set) = self.block_watch.get_mut(&name) {
                    set.remove(&proto);
                    if set.is_empty() {
                        self.block_watch.remove(&name);
                    }
                }
            }
            Message::SrLocatorWatch { proto, name } => {
                self.locator_watch
                    .entry(name.clone())
                    .or_default()
                    .insert(proto.clone());
                if let Some(tx) = self.sr_clients.get(&proto) {
                    let _ = tx.send(RibSrRx::Locator {
                        name: name.clone(),
                        locator: self.locators.get(&name).cloned(),
                    });
                }
            }
            Message::SrLocatorUnwatch { proto, name } => {
                if let Some(set) = self.locator_watch.get_mut(&name) {
                    set.remove(&proto);
                    if set.is_empty() {
                        self.locator_watch.remove(&name);
                    }
                }
            }
            Message::SidAdd { sid } => {
                self.sid_install(sid).await;
            }
            Message::SidDel { addr } => {
                self.sid_uninstall(addr).await;
            }
            Message::MirrorRouteAdd {
                prefix,
                context_table,
                vrf_name,
            } => {
                self.mirror_route_install(prefix, context_table, vrf_name)
                    .await;
            }
            Message::MirrorRouteDel {
                prefix,
                context_table,
            } => {
                self.fib_handle
                    .route_mirror_context_uninstall(&prefix, context_table)
                    .await;
            }
            Message::EgressProtectSet { protections } => {
                // Authoritative replace. The PIC-sticky / withdrawal logic
                // now lives in IS-IS `register_egress_protections`, which
                // has the LSDB to tell a genuine withdrawal (protector
                // present, no longer advertising) from a convergence
                // transient (protector's LSP absent — carried forward).
                self.egress_protect = protections.into_iter().collect();
                self.reconcile_egress_redirects().await;
            }
            Message::EgressMplsProtectSet { protections } => {
                // Sticky, like EgressProtectSet: a transiently-empty SPF
                // LSDB scan must not disarm protection mid-failure.
                if !protections.is_empty() {
                    self.egress_mpls_protect = protections;
                }
                self.reconcile_egress_mpls_redirects().await;
            }
            Message::Shutdown { tx } => {
                // The VRF devices an earlier run left that this one
                // came neither to name nor to sweep go first, as they
                // would have gone at the sweep.
                self.vrf_leftovers_remove().await;
                // The VRF devices of the configuration go below, and
                // nothing takes their tables' routes over after a
                // restart, when the table id may be another VRF's: what
                // was installed in them is withdrawn, as when a VRF is
                // deleted. First, while the next-hop objects are there
                // to be let go by the routes that hold them.
                let tables: Vec<u32> = self.vrfs.values().map(|vrf| vrf.table_id).collect();
                for table_id in tables {
                    self.vrf_table_withdraw(table_id).await;
                }
                self.nmap.shutdown(&self.fib_handle).await;
                let ilms = self.ilm.clone();

                // One AF_MPLS route per label in the kernel — delete the
                // installed (selected) candidate for each.
                for (&label, entries) in ilms.iter() {
                    if let Some(installed) = entries.iter().find(|e| e.selected) {
                        self.fib_handle.ilm_del(label, installed).await;
                    }
                }
                self.ilm.clear();
                // Clean up EVPN-installed FDB rows on externally-managed
                // VXLAN devices BEFORE we tear down zebra-rs-managed
                // bridges/VXLANs. For zebra-rs-managed devices the
                // device deletion would auto-purge the FDB, but
                // operators commonly create the VXLAN themselves
                // (`ip link add vni550 type vxlan ...`) — those
                // outlive the daemon and would keep stale extern_learn
                // rows. Walk both the unicast MAC table and the
                // ingress-replication VTEP set; the FIB calls are
                // no-ops if the VXLAN itself was removed by the
                // bridge/vxlan loops below.
                let macs: Vec<(u32, MacAddr)> = self.mac_table.keys().copied().collect();
                for (vni, mac) in macs {
                    self.fib_handle.mac_del(vni, &mac).await;
                }
                // Bridge Type-5 routes keep their RMAC FDB entries and VTEP
                // neighbors outside `mac_table`; release them too.
                self.fib_handle.evpn_prefix_cleanup().await;
                let bindings: Vec<_> = self.evpn_mac_routes.keys().copied().collect();
                for key in bindings {
                    if let Some(ip) = key.ip {
                        self.fib_handle
                            .evpn_neighbor(key.vni, ip, key.mac, false)
                            .await;
                    }
                }
                self.evpn_mac_routes.clear();
                self.evpn_ip_refs.clear();
                self.mac_table.clear();
                let vteps: Vec<(u32, IpAddr)> = self.vtep_table.iter().copied().collect();
                for (vni, group) in vteps {
                    self.fib_handle.mdb_del(vni, group, None, 0).await;
                }
                self.vtep_table.clear();
                for bridge in self.bridges.values() {
                    self.fib_handle.bridge_del(bridge).await;
                }
                for vxlan in self.vxlan.values() {
                    self.fib_handle.vxlan_del(vxlan).await;
                }
                // Tear down the VRF master devices: the ones made in
                // this run and the ones found in the kernel alike, since
                // every VRF device is zebra-rs's own. Enslaved interfaces
                // are released back to the default VRF by the kernel
                // automatically when the master goes. The unreachable
                // default a table ends in goes with its device.
                let vrfs: Vec<(String, u32)> = self
                    .vrfs
                    .values()
                    .map(|v| (v.name.clone(), v.table_id))
                    .collect();
                //
                // Not where they are another program's
                // (`vrf_devices_foreign`): those stay as they were found.
                for (name, table_id) in vrfs {
                    if self.vrf_devices_foreign {
                        break;
                    }
                    self.fib_handle
                        .vrf_unreachable_default_set(&name, table_id, false)
                        .await;
                    self.fib_handle.vrf_del(&name).await;
                }
                self.cleanup_sr0_dummy().await;
                let _ = tx.send(());
            }
            Message::LinkUp { ifindex } => {
                // println!("LinkUp {}", ifindex);
                self.link_up(ifindex).await;
                // Admin-down dropped any bridge Type-5 routes through this
                // device without a notification; carrier loss flushed the
                // RMAC neighbors.
                self.fib_handle.evpn_link_up(ifindex).await;
                // And dropped the routes the VRFs' IPv6 tables end in, on
                // the loopback.
                if self.links.get(&ifindex).is_some_and(Link::is_loopback) {
                    self.fib_handle.vrf_unreachable_defaults_restore().await;
                }
            }
            Message::LinkDown { ifindex } => {
                // println!("LinkDown {}", ifindex);
                self.link_down(ifindex).await;
            }
            Message::ReserveSrBlocks => {
                self.retired_srgb_timer = None;
                self.reserve_sr_blocks();
            }
            Message::SidThrowsRetry => {
                self.sid_throws_timer = None;
                self.fib_handle.sid_throws_retry().await;
            }
            Message::Resolve => {
                // Drop the timer so the next FIB modification can arm a fresh
                // one. Run both family resolves so static / SRv6 nexthops that
                // were unresolved at config time get a second chance once the
                // underlying IGP / connected route lands.
                self.rib_sync_timer = None;
                self.ipv4_route_resolve().await;
                self.ipv6_route_resolve().await;
                // A cross-connect SID is on its next hop's interface with
                // `--feature sdplane`: the connected route that says which
                // may have come or gone.
                if self.sdplane {
                    self.sid_device_sync().await;
                }
                // After both families' routes have been (re)selected and
                // any now-invalid ones withdrawn, drop the kernel
                // nexthop objects for recursive groups that went
                // unresolvable — safe to delete only now that nothing
                // references them.
                nexthop_orphan_gc(&mut self.nmap, &self.fib_handle).await;
            }
            Message::Subscribe {
                proto_id,
                tx,
                proto,
                vrf_id,
                global_links,
            } => {
                self.subscribe(proto_id, tx, proto, vrf_id, global_links);
                // What the instance sent before its Subscribe was handled
                // was held (`process_inbound`); handle it now, in order. A
                // failed subscription retired the id, so it is dropped.
                for env in self.client_registry.take_deferred(proto_id) {
                    Box::pin(self.process_inbound(env)).await;
                }
            }
            Message::ProtoCleanup { proto } => {
                self.proto_cleanup(proto).await;
            }
            Message::SweepStale { rtype, v6 } => {
                self.sweep_stale(rtype, v6, table_id).await;
                // The sender's leftover ILMs too: the MPLS table is global,
                // so only from the default table's instance, and OSPFv2's
                // apart from OSPFv3's by their gateways.
                if table_id == RT_TABLE_MAIN {
                    self.ilm_sweep_leftovers(|e| e.rtype == rtype && ilm_gateways_v6(e) == v6)
                        .await;
                }
                // The objects only the swept routes still forwarded through.
                self.sweep_nexthop_leftovers().await;
            }
            Message::SweepLeftovers => {
                self.sweep_leftovers().await;
                // After the routes: a device goes with its table empty of
                // what the earlier run installed.
                self.vrf_leftovers_remove().await;
                self.leftovers_swept = true;
                self.cradle_resync_end().await;
            }
            Message::KernelRouteExchange(enabled) => {
                self.kernel_route_exchange_set(enabled).await;
            }
            Message::EvpnMacAdd(route) => {
                let key = route.key;
                self.evpn_mac_routes.insert(key, route);
                if let Some(ip) = key.ip {
                    self.evpn_ip_refs
                        .entry((key.vni, ip))
                        .or_default()
                        .insert(key);
                }
                self.reconcile_evpn_mac(key.vni, key.mac).await;
            }
            Message::EvpnMacDel(key) => {
                if self.evpn_mac_routes.remove(&key).is_some() {
                    self.reconcile_evpn_mac(key.vni, key.mac).await;
                    if let Some(ip) = key.ip
                        && let Some(refs) = self.evpn_ip_refs.get_mut(&(key.vni, ip))
                    {
                        refs.remove(&key);
                        if refs.is_empty() {
                            self.evpn_ip_refs.remove(&(key.vni, ip));
                            self.fib_handle
                                .evpn_neighbor(key.vni, ip, key.mac, false)
                                .await;
                        } else {
                            // Another MAC may still bind this IP: point the
                            // neighbor back at it instead of leaving it on
                            // the withdrawn MAC.
                            self.reassert_evpn_ip(key.vni, ip).await;
                        }
                    }
                }
            }
            Message::CradleFdbLearn { vni, mac, ifindex } => {
                self.cradle_fdb_learn(vni, mac, ifindex);
            }
            Message::CradleFdbAge { vni, mac } => {
                self.cradle_fdb_age(vni, mac);
            }
            Message::CradleEngineUp { endpoint, resync } => {
                self.fib_handle.cradle_engine_up(&endpoint);
                self.cradle_resync_open |= resync;
                self.cradle_replay().await;
            }
            Message::CradleTeeReplay => {
                self.cradle_replay().await;
            }
            Message::FpmResync => {
                self.fpm_rib_walk().await;
            }
            Message::CradleReplAdd { vni, sid } => {
                self.fib_handle.cradle_repl_add(vni, sid).await;
            }
            Message::CradleReplDel { vni, sid } => {
                self.fib_handle.cradle_repl_del(vni, sid).await;
            }
            Message::CradleReplAddMpls { bd, pe, label } => {
                self.fib_handle.cradle_repl_add_mpls(bd, pe, label).await;
            }
            Message::CradleReplDelMpls { bd, pe } => {
                self.fib_handle.cradle_repl_del_mpls(bd, pe).await;
            }
            Message::CradleReplAddMplsEs {
                bd,
                pe,
                label,
                esi,
                esi_label,
            } => {
                self.fib_handle
                    .cradle_repl_add_mpls_es(bd, pe, label, &esi, esi_label)
                    .await;
            }
            Message::CradleReplAddMplsLeaf {
                bd,
                pe,
                label,
                leaf_label,
            } => {
                self.fib_handle
                    .cradle_repl_add_mpls_leaf(bd, pe, label, leaf_label)
                    .await;
            }
            Message::CradleReplDelMplsLeaf { bd, pe } => {
                self.fib_handle.cradle_repl_del_mpls_leaf(bd, pe).await;
            }
            Message::EtreeLeafLabel { label } => {
                self.fib_handle.cradle_etree_leaf_label(label).await;
            }
            Message::EtreeLeafArg { arg } => {
                self.fib_handle.cradle_etree_leaf_arg(arg).await;
            }
            Message::EtreeBridgePort {
                ifindex,
                isolated,
                blocked,
            } => {
                self.fib_handle
                    .bridge_port_etree_guard(ifindex, isolated, blocked)
                    .await;
            }
            Message::CradleReplAddSrv6Leaf { bd, sid, leaf_sid } => {
                self.fib_handle
                    .cradle_repl_add_srv6_leaf(bd, sid, leaf_sid)
                    .await;
            }
            Message::CradleReplDelSrv6Leaf { bd, sid } => {
                self.fib_handle.cradle_repl_del_srv6_leaf(bd, sid).await;
            }
            Message::CradleEtreeRootOnly { sid, root_only } => {
                self.fib_handle.cradle_etree_root_only(sid, root_only).await;
            }
            Message::CradleEtreeRemote {
                bd,
                remote,
                leaf_only,
            } => {
                self.fib_handle
                    .cradle_etree_remote(bd, remote, leaf_only)
                    .await;
            }
            Message::CradleReplDelMplsEs { bd, pe, esi } => {
                self.fib_handle.cradle_repl_del_mpls_es(bd, pe, &esi).await;
            }
            Message::CradleGtpPdrAdd {
                dst,
                teid,
                table_id,
                match_vrf,
            } => {
                self.fib_handle
                    .cradle_gtp_pdr_add(dst, teid, table_id, match_vrf)
                    .await;
            }
            Message::CradleGtpPdrDel {
                dst,
                teid,
                match_vrf,
            } => {
                self.fib_handle
                    .cradle_gtp_pdr_del(dst, teid, match_vrf)
                    .await;
            }
            Message::XconnectAdd {
                ifname,
                remote,
                local_sid,
                local_vni,
                local_vtep,
                local_label,
                vid,
                table,
            } => {
                self.fib_handle
                    .cradle_xconnect_add(
                        &ifname,
                        remote,
                        local_sid,
                        local_vni,
                        local_vtep,
                        local_label,
                        vid,
                        table,
                    )
                    .await;
            }
            Message::XconnectDel {
                ifname,
                local_sid,
                local_vni,
                local_label,
                vid,
                table,
            } => {
                self.fib_handle
                    .cradle_xconnect_del(&ifname, local_sid, local_vni, local_label, vid, table)
                    .await;
            }
            Message::EsSet {
                esi,
                ports,
                esi_label,
            } => {
                self.fib_handle.cradle_es_set(&esi, &ports, esi_label).await;
            }
            Message::EsDel { esi } => {
                self.fib_handle.cradle_es_del(&esi).await;
            }
            Message::EsRole {
                esi,
                bd,
                df,
                single_active,
            } => {
                self.fib_handle
                    .cradle_es_role(&esi, bd, df, single_active)
                    .await;
            }
            Message::EsPeers { esi, vteps } => {
                self.fib_handle.cradle_es_peers(&esi, &vteps).await;
            }
            Message::EsNhg {
                esi,
                bd,
                members,
                single_active,
                blocked,
            } => {
                self.es_nhg_set(esi, bd, members, single_active, blocked)
                    .await;
            }
            Message::CradleGtpEncapAdd {
                prefix,
                table_id,
                gtp_src,
                gtp_dst,
                teid,
                gw,
                oif,
            } => {
                self.fib_handle
                    .cradle_gtp_encap_add(prefix, table_id, gtp_src, gtp_dst, teid, gw, oif)
                    .await;
            }
            Message::CradleGtpEncapDel { prefix, table_id } => {
                self.fib_handle.cradle_gtp_encap_del(prefix, table_id).await;
            }
            Message::MdbAdd {
                vni,
                group,
                source,
                ifindex,
                seq,
            } => {
                self.mdb_add(vni, group, source, ifindex, seq).await;
            }
            Message::MdbDel {
                vni,
                group,
                source,
                ifindex,
            } => {
                self.mdb_del(vni, group, source, ifindex).await;
            }
            Message::SmetInstall {
                vni,
                group,
                source,
                dst,
            } => {
                self.smet_install(vni, group, source, dst, true).await;
            }
            Message::SmetRemove {
                vni,
                group,
                source,
                dst,
            } => {
                self.smet_install(vni, group, source, dst, false).await;
            }
            Message::RedistAdd {
                proto,
                afi,
                rtype,
                subtypes,
            } => {
                self.redist_add(proto, afi, rtype, subtypes);
            }
            Message::RedistUpdate {
                proto,
                afi,
                rtype,
                subtypes,
            } => {
                self.redist_update(proto, afi, rtype, subtypes);
            }
            Message::RedistDel { proto, afi, rtype } => {
                self.redist_del(proto, afi, rtype);
            }
            Message::RedistDefaultAdd { proto, afi } => {
                self.redist_default_add(proto, afi);
            }
            Message::RedistDefaultDel { proto, afi } => {
                self.redist_default_del(proto, afi);
            }
            Message::RedistTableAdd { proto, table_id } => {
                self.redist_table_add(proto, table_id);
            }
            Message::RedistTableDel { proto, table_id } => {
                self.redist_table_del(proto, table_id);
            }
        }
    }

    /// Store or refresh one non-main, non-VRF kernel-table route and
    /// stream the delta to `redistribute table <id>` subscribers.
    fn table_route_upsert(&mut self, table_id: u32, prefix: Ipv4Net, entry: &RibEntry) {
        if !super::redist::redistributable_v4(&prefix) {
            return;
        }
        let e = super::RouteEntryV4 {
            prefix,
            nexthop: super::redist::first_v4_nexthop(&entry.nexthop)
                .unwrap_or(std::net::Ipv4Addr::UNSPECIFIED),
            subtype: entry.rsubtype.clone(),
            metric: entry.metric,
            tag: 0,
            ifindex: entry.ifindex,
        };
        let slot = self.table_routes_v4.entry(table_id).or_default().insert(
            prefix,
            super::link_loss::TableRouteV4 {
                route: e.clone(),
                links: super::link_loss::KernelLinks::of(entry).unwrap_or_default(),
            },
        );
        if slot.is_some_and(|held| held.route == e) {
            return;
        }
        if let Some(protos) = self.redist_table_watch.get(&table_id) {
            for proto in protos {
                if let Some(sub) = self.client_registry.subscriber_for_proto(proto) {
                    let _ = sub.rib_rx_tx.send(RibRx::TableRouteAdd {
                        table_id,
                        routes: super::RouteBatch::V4(vec![e.clone()]),
                        bulk: super::BulkPhase::Eor,
                    });
                }
            }
        }
    }

    /// Remove one kernel-table route and stream the withdrawal.
    pub(super) fn table_route_remove(&mut self, table_id: u32, prefix: Ipv4Net) {
        let Some(routes) = self.table_routes_v4.get_mut(&table_id) else {
            return;
        };
        let Some(e) = routes.remove(&prefix).map(|held| held.route) else {
            return;
        };
        if routes.is_empty() {
            self.table_routes_v4.remove(&table_id);
        }
        if let Some(protos) = self.redist_table_watch.get(&table_id) {
            for proto in protos {
                if let Some(sub) = self.client_registry.subscriber_for_proto(proto) {
                    let _ = sub.rib_rx_tx.send(RibRx::TableRouteDel {
                        table_id,
                        routes: super::RouteBatch::V4(vec![e.clone()]),
                        bulk: super::BulkPhase::Eor,
                    });
                }
            }
        }
    }

    /// `Message::RedistTableAdd`: register the watch and replay the
    /// table's current contents, ending in Eor. When the subscriber
    /// row hasn't landed yet (cross-channel race with Subscribe),
    /// the watch still registers and `subscribe` runs the replay.
    fn redist_table_add(&mut self, proto: String, table_id: u32) {
        self.redist_table_watch
            .entry(table_id)
            .or_default()
            .insert(proto.clone());
        if let Some(sub) = self.client_registry.subscriber_for_proto(&proto) {
            self.replay_table_routes_to(table_id, &sub.rib_rx_tx);
        }
    }

    /// Chunked replay of one kernel table's stored routes to a
    /// subscriber Tx, closed with an Eor marker. Shared by
    /// `redist_table_add` and the Subscribe-side race replay.
    fn replay_table_routes_to(&self, table_id: u32, tx: &UnboundedSender<RibRx>) {
        let entries: Vec<super::RouteEntryV4> = self
            .table_routes_v4
            .get(&table_id)
            .map(|m| m.values().map(|held| held.route.clone()).collect())
            .unwrap_or_default();
        for chunk in entries.chunks(super::types::REDIST_BATCH_MAX.max(1)) {
            let _ = tx.send(RibRx::TableRouteAdd {
                table_id,
                routes: super::RouteBatch::V4(chunk.to_vec()),
                bulk: super::BulkPhase::More,
            });
        }
        let _ = tx.send(RibRx::TableRouteAdd {
            table_id,
            routes: super::RouteBatch::V4(Vec::new()),
            bulk: super::BulkPhase::Eor,
        });
    }

    /// `Message::RedistTableDel`: drop the watch and replay the
    /// table's contents as withdrawals so the consumer can flush
    /// without duplicating per-table state.
    fn redist_table_del(&mut self, proto: String, table_id: u32) {
        if let Some(protos) = self.redist_table_watch.get_mut(&table_id) {
            protos.remove(&proto);
            if protos.is_empty() {
                self.redist_table_watch.remove(&table_id);
            }
        }
        let entries: Vec<super::RouteEntryV4> = self
            .table_routes_v4
            .get(&table_id)
            .map(|m| m.values().map(|held| held.route.clone()).collect())
            .unwrap_or_default();
        if let Some(sub) = self.client_registry.subscriber_for_proto(&proto) {
            for chunk in entries.chunks(super::types::REDIST_BATCH_MAX.max(1)) {
                let _ = sub.rib_rx_tx.send(RibRx::TableRouteDel {
                    table_id,
                    routes: super::RouteBatch::V4(chunk.to_vec()),
                    bulk: super::BulkPhase::More,
                });
            }
            let _ = sub.rib_rx_tx.send(RibRx::TableRouteDel {
                table_id,
                routes: super::RouteBatch::V4(Vec::new()),
                bulk: super::BulkPhase::Eor,
            });
        }
    }

    /// Kernel reported a nexthop object exists (RTM_NEWNEXTHOP). This
    /// is almost always the echo of our own install: if we thought that
    /// group uninstalled, record that the kernel now has it so the next
    /// sync doesn't issue a redundant add.
    ///
    /// One another program made (not `RTPROT_ZEBRA`) is not ours to
    /// mark installed, even with the id of one of our groups: our routes
    /// would forward through it. Its id is kept from the groups made
    /// later.
    fn fib_nexthop_added(&mut self, nexthop: &FibNexthop) {
        let id = nexthop.id;
        if !nexthop.ours {
            if let Some(gid) = self.nmap.foreign_object(id) {
                tracing::warn!(
                    "fib: another program made next-hop object {id}, the id of our group {gid}"
                );
            }
            return;
        }
        if let Some(group) = self.nmap.get_mut(id as usize)
            && !group.is_installed()
        {
            group.set_installed(true);
        }
    }

    /// Kernel reported a nexthop object was removed (RTM_DELNEXTHOP).
    /// Linux auto-deletes a nexthop object — and every route that
    /// referenced it — when its egress link goes down or the gateway
    /// becomes unreachable. Without this hook our `NexthopMap` keeps
    /// the group flagged `installed`, so the next resolve cycle skips
    /// re-creating it and routes pointing at the now-missing nh_id fail
    /// to install with EINVAL. Clearing `installed` lets the debounced
    /// resolve rebuild the nexthop (and re-add its dependent routes).
    /// Our own deletes echo back here too, but by then the group is
    /// gone or the flag already clear, so it's a no-op.
    fn fib_nexthop_removed(&mut self, id: u32) {
        let cleared = self.nmap.get_mut(id as usize).is_some_and(|group| {
            let was_installed = group.is_installed();
            if was_installed {
                group.set_installed(false);
            }
            was_installed
        });
        if cleared {
            tracing::info!("fib: kernel removed nexthop id {id}; scheduling reinstall");
            self.schedule_rib_sync();
        }
    }

    /// Record the forwarding plane's verdict on a route.
    ///
    /// The acknowledgement carries no nexthop and no correlation id (see
    /// `FibMessage::RouteOffload`), so the match is by prefix within the
    /// route's table, and the flag lands on whichever entry is currently
    /// selected — that is the one that was installed, and so the one the
    /// verdict is about.
    fn route_offload(&mut self, offload: crate::fib::message::RouteOffload) {
        use super::entry::mark_selected_offloaded;
        // The acknowledgement names the VRF by *device ifindex*, which is
        // what went out on the wire; map it back to the table the route
        // actually lives in. 0 is the default VRF. The VRF list is a
        // handful of entries, so a scan beats maintaining a second map
        // that could fall out of step with `vrfs`.
        let table_id = if offload.vrf_ifindex == 0 {
            None
        } else {
            match self
                .vrfs
                .values()
                .find(|v| v.ifindex == offload.vrf_ifindex)
                .map(|v| v.table_id)
            {
                Some(id) => Some(id),
                None => {
                    tracing::debug!(
                        "rib: offload ack for {} names unknown VRF ifindex {}",
                        offload.prefix,
                        offload.vrf_ifindex
                    );
                    return;
                }
            }
        };

        let entries = match (table_id, offload.prefix) {
            (None, IpNet::V4(p)) => self.table.get_mut(&p),
            (None, IpNet::V6(p)) => self.table_v6.get_mut(&p),
            (Some(id), IpNet::V4(p)) => self
                .vrf_tables
                .get_mut(&id)
                .and_then(|t| t.table.get_mut(&p)),
            (Some(id), IpNet::V6(p)) => self
                .vrf_tables
                .get_mut(&id)
                .and_then(|t| t.table_v6.get_mut(&p)),
        };
        let Some(entries) = entries else {
            // Routine rather than alarming: fpmsyncd also acknowledges
            // routes it learned elsewhere, and a prefix can be withdrawn
            // between the send and the reply.
            tracing::debug!("rib: offload ack for unknown prefix {}", offload.prefix);
            return;
        };

        // Whose install is this verdict about? The flag lands on the
        // selected entry, so its type decides.
        let selected_is_bgp = entries
            .iter()
            .any(|e| e.is_selected() && e.rtype == super::RibType::Bgp);

        mark_selected_offloaded(entries, offload.success);

        // Tell BGP, which is the only consumer: `suppress-fib-pending`
        // holds a prefix out of the Adj-RIB-Out until this arrives.
        // Targeted rather than broadcast — there is one ack per
        // installed route, and waking every protocol for each of them on
        // a full-table load would be pure overhead.
        //
        // Forwarded only when the ack is actually about a BGP install in
        // the DEFAULT VRF: the global instance's pending map is keyed by
        // bare prefix in exactly that scope, so an ack for the same
        // prefix in some VRF, or for a static/IGP route that won the RIB
        // over BGP's candidate, must not release the hold — that would
        // advertise a path whose own install was never confirmed. (A BGP
        // candidate that LOSES the RIB to another protocol therefore
        // rides out the hold to its timeout — rare, visible in the
        // timeout counter, and safer than releasing on someone else's
        // ack.)
        if selected_is_bgp
            && offload.vrf_ifindex == 0
            && let Some(sub) = self.client_registry.subscriber_for_proto("bgp")
        {
            let _ = sub.rib_rx_tx.send(super::api::RibRx::RouteOffload {
                prefix: offload.prefix,
                success: offload.success,
            });
        }
    }

    pub async fn process_fib_msg(&mut self, msg: FibMessage) {
        // println!("{:?}", msg);
        match msg {
            FibMessage::NewLink(link) => {
                self.vrf_device_appeared(&link);
                self.link_add(link).await;
            }
            FibMessage::DelLink(link) => {
                self.vrf_device_gone(&link);
                self.link_delete(link).await;
            }
            FibMessage::NewAddr(addr) => {
                // The step before our own delete of a dynamic address
                // (`addr_withdrawing`): not an address that appeared.
                if addr.valid_lft == Some(u32::MAX)
                    && self.addr_withdrawing.remove(&(addr.link_index, addr.addr))
                {
                    return;
                }
                // Kernel netlink path: from_config=false. If a configured
                // LinkAddr is already present for this address, the merge in
                // link_addr_update will flip its `fib` flag to true.
                self.addr_add(addr, false);
                ipv4_nexthop_sync(
                    &mut self.nmap,
                    &self.table,
                    &self.vrf_tables,
                    &self.links,
                    &self.fib_handle,
                )
                .await;
                self.ipv4_default_sync(true).await;
                ipv6_nexthop_sync(
                    &mut self.nmap,
                    &self.table_v6,
                    &self.vrf_tables,
                    &self.links,
                    &self.fib_handle,
                )
                .await;
                self.ipv6_default_sync().await;
                self.router_id_update();
            }
            FibMessage::DelAddr(addr) => {
                // Gone for good: nothing of its withdrawal is under way.
                self.addr_withdrawing.remove(&(addr.link_index, addr.addr));
                // Routes go with the last IPv4 address, and do not come
                // back with it when it is put back.
                self.ipv4_addr_lost(addr.link_index, &addr.addr).await;
                // If the deleted address is still in config, push it
                // back to the kernel rather than tearing down state.
                // Recovery may be suppressed by hold-down; in either
                // case skip the normal teardown so the connected
                // route doesn't churn. The next NewAddr we receive
                // (from our own re-install, or from a future operator
                // add) runs the sync chain.
                if self.addr_recover_if_configured(&addr).await {
                    return;
                }

                self.addr_del(addr);
                ipv4_nexthop_sync(
                    &mut self.nmap,
                    &self.table,
                    &self.vrf_tables,
                    &self.links,
                    &self.fib_handle,
                )
                .await;
                self.ipv4_default_sync(true).await;
                ipv6_nexthop_sync(
                    &mut self.nmap,
                    &self.table_v6,
                    &self.vrf_tables,
                    &self.links,
                    &self.fib_handle,
                )
                .await;
                self.ipv6_default_sync().await;
                self.router_id_update();
            }
            FibMessage::NewRoute(mut route) => {
                if self.is_kernel_route_echo(&route) {
                    return;
                }
                // An earlier run's DHCP client or RA host route, which the
                // route record names: a leftover of that type, replaced
                // when its owner installs it again and swept otherwise.
                if let Some((rtype, distance)) = self.route_record.leftover(
                    route.kernel_protocol,
                    route.table_id,
                    route.prefix,
                    route.entry.metric,
                ) {
                    route.entry.rtype = rtype;
                    route.entry.stale = true;
                    route.entry.distance = distance;
                    route.kernel_protocol = None;
                }
                // An unreachable route is in the RIB only as an earlier
                // run's leftover: that one, or a static route's the dump
                // marked. Any other is another program's (systemd-networkd
                // holds a delegated prefix with one under `RTPROT_DHCP`):
                // it stays out, as every unreachable route did before
                // zebra-rs installed any, and does not come in at
                // distance 0 over every protocol's route for the prefix.
                if foreign_unreachable(&route) {
                    return;
                }
                self.nexthop_object_named(&route.entry);
                if route.legacy_static {
                    self.legacy_statics
                        .insert((route.table_id, route.prefix, route.entry.metric));
                }
                if route.kernel_protocol == Some(RibType::Ra) {
                    self.learned_ra
                        .insert((route.table_id, route.prefix, route.entry.metric));
                }
                // The startup route dump precedes config-driven VRF adoption.
                // Preserve routes for a kernel VRF already seen in the link
                // dump, so later adoption and redistribution can replay them.
                if self
                    .links
                    .values()
                    .any(|link| link.vrf_table == Some(route.table_id))
                {
                    self.vrf_tables.entry(route.table_id).or_default();
                }
                if let IpNet::V6(prefix) = route.prefix {
                    if route.table_id == RT_TABLE_MAIN {
                        self.ipv6_route_add(&prefix, route.entry, RT_TABLE_MAIN)
                            .await;
                    } else if self.vrf_tables.contains_key(&route.table_id) {
                        self.ipv6_route_add_vrf(route.table_id, &prefix, route.entry)
                            .await;
                    }
                } else if let IpNet::V4(prefix) = route.prefix {
                    if route.table_id == RT_TABLE_MAIN {
                        self.ipv4_route_add(&prefix, route.entry, RT_TABLE_MAIN)
                            .await;
                    } else if self.vrf_tables.contains_key(&route.table_id) {
                        // A route the kernel placed in a VRF's table —
                        // mirror it into that VRF. Tables we don't manage
                        // are ignored rather than dumped into the default.
                        self.ipv4_route_add_vrf(route.table_id, &prefix, route.entry)
                            .await;
                    } else if !route.entry.nexthop.is_unreachable() {
                        // A non-main, non-VRF kernel table: keep it in
                        // the `redistribute table <id>` store and
                        // notify subscribers. Not an unreachable route:
                        // one comes this far only as an earlier run's
                        // leftover, and in a table zebra-rs does not
                        // manage nothing replaces it or sweeps it.
                        self.table_route_upsert(route.table_id, prefix, &route.entry);
                    }
                }
            }
            FibMessage::EvpnRouteDeleted {
                table_id,
                prefix,
                metric,
            } => {
                // Someone else removed a bridge Type-5 route we still want.
                // While its bridge is down, link up reinstalls it instead
                // (IPv6 reports routes it drops on link down).
                if let Some(l3vni) = self
                    .fib_handle
                    .evpn_prefix_deleted(table_id, prefix, metric)
                    && self
                        .fib_handle
                        .vni_bridge_map
                        .get(&l3vni)
                        .and_then(|bridge| self.links.get(bridge))
                        .is_some_and(|link| link.is_up())
                {
                    self.fib_handle
                        .evpn_prefix_reinstall(table_id, prefix)
                        .await;
                }
            }
            FibMessage::DelRoute(mut route) => {
                if self.is_kernel_route_echo(&route) {
                    return;
                }
                // A leftover the route record named, gone from the kernel
                // before its owner or the sweep took it: its stale entry
                // goes with it.
                if let Some((rtype, distance)) = self.route_record.leftover(
                    route.kernel_protocol,
                    route.table_id,
                    route.prefix,
                    route.entry.metric,
                ) {
                    route.entry.rtype = rtype;
                    route.entry.stale = true;
                    route.entry.distance = distance;
                    route.kernel_protocol = None;
                }
                // Not a route the RIB took in under this name (see
                // `NewRoute`). A delete names no kind, so it must not take
                // a learned blackhole route of the same priority along. A
                // static leftover it may be the end of stays until its
                // owner or the sweep ends it, as a unicast leftover does.
                if foreign_unreachable(&route) {
                    return;
                }
                if route.kernel_protocol == Some(RibType::Ra) {
                    self.learned_ra
                        .remove(&(route.table_id, route.prefix, route.entry.metric));
                }
                if let IpNet::V6(prefix) = route.prefix {
                    if route.table_id == RT_TABLE_MAIN {
                        self.ipv6_route_del(&prefix, route.entry, RT_TABLE_MAIN)
                            .await;
                    } else if self.vrf_tables.contains_key(&route.table_id) {
                        self.ipv6_route_del_vrf(route.table_id, &prefix, route.entry)
                            .await;
                    }
                    return;
                }
                if let IpNet::V4(prefix) = route.prefix {
                    if route.table_id == RT_TABLE_MAIN {
                        self.ipv4_route_del(&prefix, route.entry, RT_TABLE_MAIN)
                            .await;
                    } else if self.vrf_tables.contains_key(&route.table_id) {
                        self.ipv4_route_del_vrf(route.table_id, &prefix, route.entry)
                            .await;
                    } else if !route.entry.nexthop.is_unreachable() {
                        // The store holds no unreachable route, and is
                        // keyed by the prefix alone.
                        self.table_route_remove(route.table_id, prefix);
                    }
                }
            }
            FibMessage::NewNexthop(nexthop) => {
                self.fib_nexthop_added(&nexthop);
                self.nexthop_object_added(nexthop, false).await;
            }
            FibMessage::DelNexthop(id) => {
                self.fib_nexthop_removed(id);
                self.nexthop_objects_gone(&[id]).await;
            }
            FibMessage::KernelNexthop(nexthop) => {
                self.nmap.reserve(nexthop.id);
                self.nexthop_object_added(nexthop, true).await;
            }
            // Generic AF_BRIDGE rows are not FDB rows of the bridge or a
            // vxlan device: the copy rtnetlink sends after a driver's own
            // report of a `self` add or delete, a NIC's address lists, or
            // a `self` change on a driver that keeps no FDB. Caching one
            // would file a remote MAC as a local learn or keep a NIC
            // address as a station; deleting by one would remove the
            // driver's row it copies.
            FibMessage::NewNeighbor(nbr) | FibMessage::DelNeighbor(nbr)
                if nbr.family == netlink_packet_route::AddressFamily::Bridge && nbr.generic => {}
            FibMessage::NewNeighbor(nbr) => {
                // Tee resolved ARP/ND to the cradle eBPF data plane — its
                // MPLS egress rewrite resolves next-hop MACs from this state.
                // An FDB row's `dst` is a VTEP, not the MAC's own address.
                if nbr.family != netlink_packet_route::AddressFamily::Bridge
                    && let (Some(dst), Some(mac)) = (nbr.dst, &nbr.lladdr)
                {
                    self.fib_handle
                        .cradle_neighbor_add(dst, nbr.ifindex, mac.octets())
                        .await;
                }
                let mac = nbr.lladdr;
                let key = neighbor_key(&nbr);
                let local = key.as_ref().is_some_and(|key| is_local_row(key, &nbr));
                // A bridge row reported on a new port replaces the cached
                // one, so a binding the old port backed is reconciled away.
                let previous = self.cache_neighbor(nbr, true);
                if self.cradle_fdb_watch.is_none() {
                    if let Some(old) = previous
                        && key.as_ref().is_some_and(|key| is_local_row(key, &old))
                        && let Some(old_mac) = old.lladdr
                    {
                        self.reconcile_local_mac(old_mac);
                    }
                    if local && let Some(mac) = mac {
                        self.reconcile_local_mac(mac);
                    }
                }
            }
            FibMessage::DelNeighbor(nbr) => {
                // A flushed RMAC FDB row or VTEP neighbor that a bridge
                // Type-5 route still needs is put back.
                self.fib_handle.evpn_neighbor_deleted(&nbr).await;
                let previous = self.cache_neighbor(nbr.clone(), false);
                if self.cradle_fdb_watch.is_none()
                    && neighbor_key(&nbr)
                        .is_some_and(|key| is_local_row(&key, previous.as_ref().unwrap_or(&nbr)))
                    && let Some(mac) = previous.as_ref().and_then(|row| row.lladdr).or(nbr.lladdr)
                {
                    self.reconcile_local_mac(mac);
                }
            }
            FibMessage::NewMdb(entry) => {
                if let Some((vni, vtep_local)) = self.mdb_vni_vtep(entry.bridge_ifindex) {
                    self.api_snoop_join(vni, vtep_local, entry.group, entry.source);
                }
            }
            FibMessage::RouteOffload(offload) => {
                self.route_offload(offload);
            }
            FibMessage::DelMdb(entry) => {
                if let Some((vni, vtep_local)) = self.mdb_vni_vtep(entry.bridge_ifindex) {
                    self.api_snoop_leave(vni, vtep_local, entry.group, entry.source);
                }
            }
            FibMessage::Overrun => {
                // Never dispatched here: the event loop intercepts
                // Overrun before calling this function, because the
                // resync re-dump feeds its results back through this
                // very function and reacting in place would be async
                // recursion. Kept for match exhaustiveness.
                tracing::debug!("fib: overrun message outside event loop; ignored");
            }
        }
    }

    /// Resolve a snooped MDB entry's bridge ifindex to `(VNI, local
    /// VTEP IP)` via the bridge's VXLAN slave. `None` when the bridge
    /// has no VXLAN slave with a VNI + local address (e.g. a plain L2
    /// bridge not participating in EVPN) — such memberships are not
    /// advertised.
    fn mdb_vni_vtep(&self, bridge_ifindex: u32) -> Option<(u32, IpAddr)> {
        let vni = self.vni_for_bridge(bridge_ifindex)?;
        let vtep_local = self.vxlan_local_for_bridge(bridge_ifindex)?;
        Some((vni, vtep_local))
    }

    /// `set system hostname <name>` — store the configured hostname so
    /// `show hostname` prefers it over the OS hostname. Deleting falls
    /// back to the OS hostname. The vty prompt tracks the same leaf via
    /// the config manager's Execute-reply path.
    ///
    /// By itself this is daemon-internal (FRR-style): no
    /// `sethostname(2)`, no OS side effects. With `--feature insomnia`
    /// the commit's end makes it the system's name. Either way the
    /// commit's end tells the protocols ([`Self::hostname_commit`]).
    pub(crate) fn hostname_config_exec(
        &mut self,
        mut args: crate::config::Args,
        op: ConfigOp,
    ) -> Option<()> {
        self.hostname_unsynced = true;
        if op.is_set() {
            self.hostname_config = Some(args.string()?);
        } else {
            self.hostname_config = None;
        }
        Some(())
    }

    /// At the end of a commit, the running config's hostname takes effect.
    /// Once per commit and not per line, so that a commit replacing the
    /// name (a delete and a set) does not pass through "no name" in
    /// between: the saved name restored on the system, and an LSP
    /// regenerated with the OS name.
    ///
    /// With `--feature insomnia` it is made the system's name, or the
    /// saved name is given back when the config has none. A commit that
    /// leaves the name alone does nothing there, unless the last attempt
    /// failed.
    ///
    /// Then the protocols are told (`RibRx::HostnameUpdate`): when the
    /// name changed, and when the system was renamed, which a protocol
    /// falling back to the OS name has to learn too. The system first, so
    /// that whoever reads its name on being told reads the new one.
    fn hostname_commit(&mut self) {
        let touched = std::mem::take(&mut self.hostname_unsynced);
        let renamed = match &mut self.system_hostname {
            Some(system) if touched || system.failed() => {
                system.sync(self.hostname_config.as_deref())
            }
            _ => false,
        };
        if renamed || self.hostname_announced != self.hostname_config {
            self.hostname_announced = self.hostname_config.clone();
            self.api_hostname_update(self.hostname_config.clone());
        }
    }

    /// `set system cradle enabled <bool>` — the tee's standalone switch
    /// (externally-run engine). The managed path (`system ebpf enabled`)
    /// implies the tee without this knob.
    #[cfg(target_os = "linux")]
    pub(crate) fn cradle_enabled_config_exec(
        &mut self,
        mut args: crate::config::Args,
        op: ConfigOp,
    ) -> Option<()> {
        self.cradle_enabled = op.is_set() && args.boolean()?;
        self.cradle_apply();
        Some(())
    }

    /// `set system ebpf enabled <bool>` — the managed-engine switch. The
    /// supervisor task spawns and supervises the engine; here it also
    /// activates the FIB tee (and the reverse `WatchFdb` subscriber), so
    /// the single knob yields a fully-programmed data plane. The tee's
    /// first RPCs may race the engine start; they warn-and-drop until it
    /// answers, and the supervisor's engine-up replay
    /// (`Message::CradleEngineUp` → `CradleFib::replay`) squares the
    /// state as soon as it is ready.
    #[cfg(target_os = "linux")]
    pub(crate) fn ebpf_enabled_config_exec(
        &mut self,
        mut args: crate::config::Args,
        op: ConfigOp,
    ) -> Option<()> {
        self.ebpf_enabled = op.is_set() && args.boolean()?;
        self.cradle_apply();
        Some(())
    }

    /// `set system cradle grpc-endpoint <endpoint>` overrides (or re-points) the cradle
    /// tee endpoint; deleting it falls back to the `unix:cradle/grpc` default.
    /// This only takes effect while the tee is enabled (`system cradle
    /// enabled`); on its own it does not enable the tee. The endpoint is
    /// `unix:NAME` / `unix:/path`, `http://host:port` or a bare `host:port`
    /// (treated as TCP).
    #[cfg(target_os = "linux")]
    pub(crate) fn cradle_grpc_config_exec(
        &mut self,
        mut args: crate::config::Args,
        op: ConfigOp,
    ) -> Option<()> {
        self.cradle_grpc = if op.is_set() {
            Some(args.string()?)
        } else {
            None
        };
        self.cradle_apply();
        Some(())
    }

    /// `set mpls ttl propagate {pipe|uniform}` — the RFC 3443 label-TTL model.
    /// Deleting it restores the `Pipe` default. Pushed straight into the live
    /// cradle tee (no reconnect); a disabled tee simply ignores it.
    #[cfg(target_os = "linux")]
    pub(crate) fn mpls_ttl_propagate_config_exec(
        &mut self,
        mut args: crate::config::Args,
        op: ConfigOp,
    ) -> Option<()> {
        self.mpls_ttl_propagate = if op.is_set() {
            TtlModel::from_yang(&args.string()?)?
        } else {
            TtlModel::default()
        };
        self.fib_handle
            .set_cradle_mpls_pipe(self.mpls_ttl_propagate.is_pipe());
        Some(())
    }

    /// `set mpls ttl propagate-local {pipe|uniform}` — the RFC 3443 label-TTL
    /// model for LOCALLY-ORIGINATED traffic (the IOS forwarded/local split).
    /// Unlike the (forwarded) `propagate` leaf, which is teed to cradle, this
    /// governs the HOST KERNEL's MPLS imposition — the lwtunnel MPLS encap
    /// routes zebra installs for the router's own packets — via the global
    /// `net.mpls.ip_ttl_propagate` sysctl. The cradle data plane never imposes
    /// local-origin traffic, so there is nothing to tee here. Deleting the leaf
    /// restores `Uniform` (the kernel default). Global only: the kernel knob
    /// has no per-VRF form.
    #[cfg(target_os = "linux")]
    pub(crate) fn mpls_ttl_propagate_local_config_exec(
        &mut self,
        mut args: crate::config::Args,
        op: ConfigOp,
    ) -> Option<()> {
        self.mpls_ttl_propagate_local = if op.is_set() {
            TtlModel::from_yang(&args.string()?)?
        } else {
            TtlModel::Uniform
        };
        let _ = crate::fib::sysctl::sysctl_mpls_ip_ttl_propagate(
            !self.mpls_ttl_propagate_local.is_pipe(),
        );
        Some(())
    }

    /// Effective eBPF tee endpoint: `None` when neither switch is on, else
    /// the `system cradle grpc-endpoint` override or the
    /// `unix:cradle/grpc` default. `system ebpf enabled` (managed engine)
    /// implies the tee; `system cradle enabled` enables it standalone.
    #[cfg(target_os = "linux")]
    fn cradle_endpoint(&self) -> Option<String> {
        cradle_effective_endpoint(
            self.cradle_enabled || self.ebpf_enabled,
            self.cradle_grpc.as_deref(),
        )
    }

    /// Re-derive the cradle tee from the current `enabled` / `grpc-endpoint`
    /// state and (re)start or stop the forward tee plus the reverse
    /// `WatchFdb` subscriber accordingly. Called on any change to either
    /// config knob.
    #[cfg(target_os = "linux")]
    /// Enable-after-routes resync: re-emit every FIB-installed v4/v6
    /// route — default and VRF tables — to the cradle tee. Runs from
    /// `CradleEngineUp` alongside the mirror replay: the mirror covers
    /// everything recorded since the tee existed; this walk seeds the
    /// routes that predate it (the tee enabled on an already-converged
    /// RIB). Label/SID and protocol-owned overlay state is not walked —
    /// those producers are expected to start after the tee (and the
    /// mirror carries them across engine restarts once seen).
    #[cfg(target_os = "linux")]
    async fn cradle_rib_walk(&self) {
        if !self.fib_handle.cradle_active() {
            return;
        }
        let mut v4 = 0usize;
        let mut v6 = 0usize;
        for (prefix, entries) in self.table.iter() {
            if let Some(entry) = entries.iter().find(|e| e.is_fib())
                && self
                    .fib_handle
                    .cradle_route_resync_v4(&prefix, entry, 0)
                    .await
            {
                v4 += 1;
            }
        }
        for (prefix, entries) in self.table_v6.iter() {
            // Not a local SID, which is in this table for the show command
            // (`sid_rib_insert`): the tee sends those as SIDs, from its own
            // record of them (`CradleFib::replay`). As a route one would
            // lead out of the seg6 device, which an engine has no port for,
            // or out of the link of an adjacency SID, in the SID's place.
            if let Some(entry) = entries
                .iter()
                .find(|e| e.is_fib() && !is_seg6local_entry(e))
                && self
                    .fib_handle
                    .cradle_route_resync_v6(&prefix, entry, 0)
                    .await
            {
                v6 += 1;
            }
        }
        for (table_id, tables) in self.vrf_tables.iter() {
            for (prefix, entries) in tables.table.iter() {
                if let Some(entry) = entries.iter().find(|e| e.is_fib())
                    && self
                        .fib_handle
                        .cradle_route_resync_v4(&prefix, entry, *table_id)
                        .await
                {
                    v4 += 1;
                }
            }
            for (prefix, entries) in tables.table_v6.iter() {
                if let Some(entry) = entries.iter().find(|e| e.is_fib())
                    && self
                        .fib_handle
                        .cradle_route_resync_v6(&prefix, entry, *table_id)
                        .await
                {
                    v6 += 1;
                }
            }
        }
        // ILMs too. Unlike an IP route these do not churn afterwards — a
        // service label is programmed once, at config load, which is exactly
        // when the tee is still connecting — so without this walk the label
        // FIB stays permanently empty for anything installed in that window.
        //
        // Not an earlier run's leftover (`ilm_leftover`): that entry holds
        // the label in the kernel's name and knows of its next hop the
        // gateway alone, no interface and no outgoing label. An engine
        // given that would pop where the kernel swaps. One which kept its
        // state over our restart has what the earlier run sent, whole, and
        // loses it with the kernel at the leftover sweep; one which starts
        // empty leaves the label to the kernel.
        let mut ilms = 0usize;
        for (label, entries) in self.ilm.iter() {
            if let Some(entry) = entries.iter().find(|e| e.selected && !e.stale)
                && self.fib_handle.cradle_ilm_resync(*label, entry).await
            {
                ilms += 1;
            }
        }
        if v4 + v6 + ilms > 0 {
            tracing::info!("rib: cradle resync walked {v4} v4 + {v6} v6 routes + {ilms} ILMs");
        }
    }

    #[cfg(not(target_os = "linux"))]
    async fn cradle_rib_walk(&self) {}

    /// `set system fpm enabled {true|false}`.
    #[cfg(target_os = "linux")]
    pub(crate) fn fpm_enabled_config_exec(
        &mut self,
        mut args: crate::config::Args,
        op: ConfigOp,
    ) -> Option<()> {
        self.fpm_enabled = op.is_set() && args.boolean()?;
        self.fpm_apply();
        Some(())
    }

    /// `set system fpm address <A.B.C.D|X:X::X:X>`.
    #[cfg(target_os = "linux")]
    pub(crate) fn fpm_address_config_exec(
        &mut self,
        mut args: crate::config::Args,
        op: ConfigOp,
    ) -> Option<()> {
        self.fpm_address = if op.is_set() {
            Some(args.string()?.parse().ok()?)
        } else {
            None
        };
        self.fpm_apply();
        Some(())
    }

    /// `set system fpm port <1-65535>`.
    #[cfg(target_os = "linux")]
    pub(crate) fn fpm_port_config_exec(
        &mut self,
        mut args: crate::config::Args,
        op: ConfigOp,
    ) -> Option<()> {
        self.fpm_port = if op.is_set() { Some(args.u16()?) } else { None };
        self.fpm_apply();
        Some(())
    }

    /// The configured endpoint, or `None` when the tee is off.
    ///
    /// Both leaves default rather than being required: fpmsyncd always
    /// listens on 127.0.0.1:2620 in SONiC's bgp container, so `set system
    /// fpm enabled true` alone is the whole configuration in practice.
    #[cfg(target_os = "linux")]
    fn fpm_endpoint(&self) -> Option<std::net::SocketAddr> {
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};
        if !self.fpm_enabled {
            return None;
        }
        let addr = self.fpm_address.unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let port = self
            .fpm_port
            .unwrap_or(crate::fib::fpm::frame::FPM_DEFAULT_PORT);
        Some(SocketAddr::new(addr, port))
    }

    /// (Re)point the FPM tee and reseed it with the routes already in the
    /// RIB.
    #[cfg(target_os = "linux")]
    fn fpm_apply(&mut self) {
        let endpoint = self.fpm_endpoint();
        self.fib_handle.set_fpm(endpoint, self.fib.tx.clone());
        if endpoint.is_some() {
            // Enable-after-routes, the same problem the cradle tee has:
            // a fresh tee's mirror is empty, so anything installed before
            // this point would never be sent. Queued rather than done
            // inline because the walk is async and this runs from the
            // synchronous config path.
            let _ = self.tx.send(Message::FpmResync);
        }
    }

    /// Re-tee every selected, installed route to the FPM tee.
    ///
    /// The encoding runs inline (synchronous, no locks), but the sends
    /// go to a spawned task: at a full table's scale, one mirror-lock
    /// round trip per route on this event loop stalled every netlink
    /// and route message behind the walk.
    #[cfg(target_os = "linux")]
    async fn fpm_rib_walk(&self) {
        use crate::fib::fpm::RouteOp;
        use ipnet::IpNet;

        let Some(fpm) = self.fib_handle.fpm.clone() else {
            return;
        };
        let mut batch: Vec<(IpNet, u32, Vec<u8>)> = Vec::new();
        let mut prepare = |prefix: IpNet, entry: &crate::rib::entry::RibEntry, table_id: u32| {
            if let Some((vrf_ifindex, msg)) =
                self.fib_handle
                    .fpm_prepare(RouteOp::Add, prefix, entry, table_id)
            {
                batch.push((prefix, vrf_ifindex, msg));
            }
        };
        for (prefix, entries) in self.table.iter() {
            for entry in entries.iter().filter(|e| e.is_selected() && e.is_fib()) {
                prepare(IpNet::V4(prefix), entry, RT_TABLE_MAIN);
            }
        }
        for (prefix, entries) in self.table_v6.iter() {
            for entry in entries.iter().filter(|e| e.is_selected() && e.is_fib()) {
                prepare(IpNet::V6(prefix), entry, RT_TABLE_MAIN);
            }
        }
        // VRF tables as well: the tee resolves each table id to its VRF
        // device ifindex, so these carry the same encoding they would
        // have had if installed while the tee was already up.
        for (table_id, tables) in self.vrf_tables.iter() {
            for (prefix, entries) in tables.table.iter() {
                for entry in entries.iter().filter(|e| e.is_selected() && e.is_fib()) {
                    prepare(IpNet::V4(prefix), entry, *table_id);
                }
            }
            for (prefix, entries) in tables.table_v6.iter() {
                for entry in entries.iter().filter(|e| e.is_selected() && e.is_fib()) {
                    prepare(IpNet::V6(prefix), entry, *table_id);
                }
            }
        }
        if batch.is_empty() {
            return;
        }
        tokio::spawn(async move {
            let count = batch.len();
            for (prefix, vrf_ifindex, msg) in batch {
                fpm.route_add(prefix, vrf_ifindex, msg).await;
            }
            tracing::info!("rib: reseeded {count} routes into the FPM tee");
        });
    }

    /// The device of a VXLAN which is configured now was there before: an
    /// earlier run made it, and the kernel dump of this one found it
    /// before the configuration was read. The kernel knows no VNI of such
    /// a device (`external vnifilter`), [`Self::link_add`] takes it from
    /// the configuration, and there was none: the link has no VNI, so
    /// nothing was told of it, neither to BGP nor to the engine. The
    /// kernel says nothing more of a device which does not change, so the
    /// link is read again here, now that its VNI is known.
    ///
    /// A device made just now needs none of this: its notification comes,
    /// and finds the configuration.
    async fn vxlan_link_reread(&mut self, name: &str) {
        let known = self
            .links
            .values()
            .any(|l| l.name == name && !l.vni.is_some_and(|vni| vni != 0));
        if !known {
            return;
        }
        if let Some(link) = self.fib_handle.link_by_name(name).await {
            self.link_add(link).await;
        }
    }

    /// Send the engine everything the RIB wants it to hold.
    async fn cradle_replay(&mut self) {
        // Mirror replay first (everything the tee has seen — routes, ILM,
        // SIDs, EVPN, GTP, neighbors), then the RIB walk to seed routes
        // that predate the tee itself (enable-after-routes). Both are
        // idempotent overwrites.
        self.fib_handle.cradle_replay().await;
        self.cradle_rib_walk().await;
        // ... and what subscribers teed before the tee existed (an
        // Ethernet Segment configured before `system cradle` took effect):
        // they re-send from their own state.
        self.api_cradle_up();
        self.cradle_resync_end().await;
    }

    /// End the resync of the engine, if one is open and the RIB has what it
    /// wants forwarded.
    ///
    /// A zebra-rs which has just started has not: its protocols are still
    /// learning their routes. Until they have, the kernel forwards by the
    /// leftovers of the earlier run and the engine by what that run
    /// programmed, and both lose them at the same moment, the leftover
    /// sweep. After that a resync, of an engine which came back, ends with
    /// the replay which answers it.
    ///
    /// The end is queued behind what the tee was given, and that is what
    /// the engine keeps: the replay and the walk above. What a subscriber
    /// sends in answer to `api_cradle_up` comes later; no engine which
    /// knows of resyncs holds any of that yet.
    async fn cradle_resync_end(&mut self) {
        if !self.cradle_resync_open || !self.leftovers_swept || !self.fib_handle.cradle_open() {
            return;
        }
        self.cradle_resync_open = false;
        self.fib_handle.cradle_resync_end().await;
    }

    fn cradle_apply(&mut self) {
        // Tear down any previous watcher before re-pointing/disabling.
        if let Some(watch) = self.cradle_fdb_watch.take() {
            watch.abort();
        }
        let Some(endpoint) = self.cradle_endpoint() else {
            self.fib_handle.set_cradle(None);
            return;
        };
        self.fib_handle.set_cradle(Some(&endpoint));
        // A fresh tee starts at the pipe default; re-apply the configured
        // RFC 3443 model so `set mpls ttl propagate` survives tee (re)creation.
        self.fib_handle
            .set_cradle_mpls_pipe(self.mpls_ttl_propagate.is_pipe());
        // Re-apply every per-VRF override too — the fresh tee's map is empty.
        for vrf in self.vrfs.values() {
            if let Some(model) = vrf.mpls_ttl_propagate {
                self.fib_handle
                    .set_cradle_vrf_mpls_pipe(vrf.table_id, Some(model.is_pipe()));
            }
        }
        // Enable-after-routes: a freshly-created tee has an empty mirror,
        // so routes installed BEFORE this enable would never reach the
        // engine until they churn. Queue a resync (mirror replay + RIB
        // walk). This fires immediately; while the engine — managed or
        // external — is not up yet the RPCs warn-and-drop, and the
        // supervisor re-fires `CradleEngineUp` on the real up-edge.
        let _ = self.tx.send(Message::CradleTeeReplay);
        // The reverse channel: subscribe to cradle's datapath MAC learning
        // and feed each entry back into this RIB as a `CradleFdbLearn`, which
        // re-emits it to EVPN subscribers. Reconnects with backoff for the
        // daemon lifetime.
        let cradle = crate::fib::cradle::CradleFib::new(&endpoint);
        let tx = self.tx.clone();
        self.cradle_fdb_watch = Some(tokio::spawn(async move {
            loop {
                match cradle.watch_fdb().await {
                    Ok(mut stream) => {
                        while let Ok(Some(ev)) = stream.message().await {
                            let Ok(mac) = ev.mac.parse::<MacAddr>() else {
                                continue;
                            };
                            let msg = if ev.event == 1 {
                                Message::CradleFdbAge { vni: ev.bd, mac }
                            } else {
                                Message::CradleFdbLearn {
                                    vni: ev.bd,
                                    mac,
                                    ifindex: ev.port,
                                }
                            };
                            let _ = tx.send(msg);
                        }
                    }
                    Err(e) => {
                        tracing::debug!("rib: cradle WatchFdb connect failed: {e}");
                    }
                }
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            }
        }));
    }

    /// A cradle-datapath MAC learn: synthesize the same `FdbEntry` a kernel
    /// bridge learn produces (VNI = the cradle bridge domain) and dispatch
    /// it to EVPN subscribers, so BGP originates a Type-2 exactly as it
    /// would for a kernel-learned MAC. The VXLAN local address (the BGP
    /// nexthop source) resolves from the VNI's vxlan device when one is
    /// configured; router-id is the callers' fallback.
    ///
    /// `ifindex` is the port cradle learned the MAC on, which is what lets
    /// BGP place it on an Ethernet Segment. It shares the RIB's namespace,
    /// so it indexes the same links: cradle is a sidecar in this daemon's
    /// netns. 0 means cradle reported no port and the MAC stays
    /// single-homed. `bridge_ifindex` stays 0 — a cradle bridge domain is a
    /// datapath map, not a kernel bridge device.
    fn cradle_fdb_learn(&mut self, vni: u32, mac: MacAddr, ifindex: u32) {
        if mac.is_multicast() {
            return;
        }
        let vxlan_local = self
            .links
            .values()
            .find(|link| link.vni == Some(vni))
            .and_then(|link| link.vxlan_local);
        let entry = FdbEntry {
            ip: None,
            vni,
            mac,
            ifindex,
            bridge_ifindex: 0,
            flags: 0,
            vxlan_local,
        };
        self.api_fdb_add(&entry);
    }

    /// A cradle-datapath MAC aged out: dispatch the same synthesized entry
    /// as an `FdbDel` so BGP withdraws the Type-2 it originated for the
    /// learn (`evpn_withdraw_macip` matches on `(vni, mac)`).
    fn cradle_fdb_age(&mut self, vni: u32, mac: MacAddr) {
        if mac.is_multicast() {
            return;
        }
        let vxlan_local = self
            .links
            .values()
            .find(|link| link.vni == Some(vni))
            .and_then(|link| link.vxlan_local);
        let entry = FdbEntry {
            ip: None,
            vni,
            mac,
            ifindex: 0,
            bridge_ifindex: 0,
            flags: 0,
            vxlan_local,
        };
        self.api_fdb_del(&entry);
        self.mac_local_row_gone(vni, mac);
    }

    async fn process_cm_msg(&mut self, msg: ConfigRequest) {
        match msg.op {
            ConfigOp::CommitStart => {
                //
            }
            ConfigOp::Set | ConfigOp::Delete => {
                let (path, mut args) = path_from_command(&msg.paths);
                if path.as_str() == "/system/router-id" {
                    let _ = self.router_id_config_exec(args, msg.op);
                } else if path.as_str() == "/system/hostname" {
                    let _ = self.hostname_config_exec(args, msg.op);
                } else if path.as_str() == "/system/cradle/enabled" {
                    #[cfg(target_os = "linux")]
                    let _ = self.cradle_enabled_config_exec(args, msg.op);
                } else if path.as_str() == "/system/ebpf/enabled" {
                    #[cfg(target_os = "linux")]
                    let _ = self.ebpf_enabled_config_exec(args, msg.op);
                } else if path.as_str() == "/system/fpm/enabled" {
                    #[cfg(target_os = "linux")]
                    let _ = self.fpm_enabled_config_exec(args, msg.op);
                } else if path.as_str() == "/system/fpm/address" {
                    #[cfg(target_os = "linux")]
                    let _ = self.fpm_address_config_exec(args, msg.op);
                } else if path.as_str() == "/system/fpm/port" {
                    #[cfg(target_os = "linux")]
                    let _ = self.fpm_port_config_exec(args, msg.op);
                } else if path.as_str() == "/system/cradle/grpc-endpoint" {
                    #[cfg(target_os = "linux")]
                    let _ = self.cradle_grpc_config_exec(args, msg.op);
                } else if path.as_str() == "/mpls/ttl/propagate" {
                    #[cfg(target_os = "linux")]
                    let _ = self.mpls_ttl_propagate_config_exec(args, msg.op);
                } else if path.as_str() == "/mpls/ttl/propagate-local" {
                    #[cfg(target_os = "linux")]
                    let _ = self.mpls_ttl_propagate_local_config_exec(args, msg.op);
                } else if path.as_str().starts_with("/router/static/vrf/ipv4/route") {
                    let _ = self.static_vrf_v4.exec(path, args, msg.op);
                } else if path.as_str().starts_with("/router/static/vrf/ipv6/route") {
                    let _ = self.static_vrf_v6.exec(path, args, msg.op);
                } else if path.as_str().starts_with("/router/static/ipv4/route") {
                    let _ = self.static_v4.exec(path, args, msg.op);
                } else if path.as_str().starts_with("/router/static/ipv6/route") {
                    let _ = self.static_v6.exec(path, args, msg.op);
                } else if path.as_str().starts_with("/router/static/mpls/label") {
                    let _ = self.mpls_config.exec(path, args, msg.op);
                } else if path.as_str().starts_with("/interface") {
                    // let _ = self.link_config.exec(path, args, msg.op);
                    let _ = link_config_exec(self, path, args, msg.op).await;
                } else if path.as_str().starts_with("/bridge") {
                    let _ = self.bridge_config.exec(path, args, msg.op);
                } else if path.as_str() == "/vxlan/bridge" {
                    // `set vxlan X bridge BR` enslaves the VXLAN device X
                    // to bridge BR, reusing the SAME deferred bridge-bind
                    // as `interface X bridge BR` (a VXLAN is an ordinary
                    // kernel link in `self.links`, keyed by name). The
                    // VXLAN-specific bridge-slave defaults are applied
                    // automatically: `neigh_suppress on` + `learning off`
                    // by `vxlan_bridge_port_defaults` (fired from
                    // `link_add` when a VXLAN gains a master), and
                    // addrgenmode none is the VXLAN creation default. We
                    // intercept here rather than routing through the
                    // VxlanBuilder so a bridge-only change doesn't re-emit
                    // VxlanAdd (which would re-create the device). The
                    // leaf still lands in the running-config tree like the
                    // interface case. `delete … bridge BR` carries the
                    // value, which we drain and treat as detach.
                    if let Some(name) = args.string() {
                        let bridge = if msg.op.is_set() {
                            args.string()
                        } else {
                            let _ = args.string();
                            None
                        };
                        let _ = self.tx.send(Message::LinkBridgeBind {
                            ifname: name,
                            bridge,
                        });
                    }
                } else if path.as_str().starts_with("/vxlan") {
                    let _ = self.vxlan_config.exec(path, args, msg.op);
                } else if path.as_str().starts_with("/vlan") {
                    let _ = self.vlan_config.exec(path, args, msg.op);
                } else if path.as_str().starts_with("/vrf") {
                    let _ = self.vrf_config.exec(path, args, msg.op);
                } else if path.as_str() == "/segment-routing/sid-interface" {
                    let _ = self.sid_interface_config_exec(args, msg.op);
                } else if path.as_str().starts_with("/segment-routing/block") {
                    let _ = self.block_config.exec(path, args, msg.op);
                } else if path.as_str().starts_with("/segment-routing/locator") {
                    let _ = self.locator_config.exec(path, args, msg.op);
                } else if path
                    .as_str()
                    .starts_with("/segment-routing/replication-segment")
                {
                    let _ = self.repl_seg_config.exec(path, args, msg.op);
                } else if path.as_str().starts_with("/system/tracing") {
                    crate::rib::tracing::config_dispatch(&path, args, msg.op);
                }
            }
            ConfigOp::CommitEnd => {
                self.hostname_commit();
                self.bridge_config.commit(self.tx.clone());
                self.vlan_config.commit(self.tx.clone());
                self.vxlan_config.commit(self.tx.clone());
                self.vrf_config.commit(self.tx.clone());
                // After the VRFs: see `vrf_binds_staged`.
                for (ifname, vrf) in self.vrf_binds_staged.drain(..) {
                    let _ = self.tx.send(Message::LinkVrfBind { ifname, vrf });
                }
                self.link_config.commit(self.tx.clone());
                self.static_v4.commit(self.tx.clone());
                self.static_v6.commit(self.tx.clone());
                self.static_vrf_v4.commit(&self.tx);
                self.static_vrf_v6.commit(&self.tx);
                self.mpls_config.commit(self.tx.clone());
                // The commit may have grown the dynamic range
                // (`ConfigManager::commit` applies it): tell an owner
                // whose label chunk found it full.
                self.notify_label_events();
                self.block_config.commit(self.tx.clone());
                self.locator_config.commit(self.tx.clone());
                self.repl_seg_config.commit(self.tx.clone());
                self.sid_interface_commit().await;
            }
            ConfigOp::Completion => {
                // `comps_dynamic` passes the dynamic handler name
                // (`rib:<handler>`) as the first path segment.
                let comps = match msg.paths.first().map(|p| p.name.as_str()) {
                    Some("vrf") => self.vrf_comps(),
                    Some("bridge") => self.bridge_comps(),
                    _ => self.link_comps(),
                };
                msg.resp.unwrap().send(comps).unwrap();
            }
            ConfigOp::Clear => {
                //
            }
        }
    }

    async fn process_show_msg(&self, msg: DisplayRequest) {
        let (path, args) = path_from_command(&msg.paths);
        if let Some(f) = self.show_cb.get(&path) {
            let output = f(self, args, msg.json);
            msg.resp.send(output).await.unwrap();
        }
    }

    /// Record one remote route for `(vni, mac)` in `mac_table`, without
    /// programming the FIB; `reconcile_evpn_mac` programs the result once.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn mac_record(
        &mut self,
        vni: u32,
        mac: MacAddr,
        tunnel_endpoint: Option<IpAddr>,
        flags: u8,
        seq: u32,
        esi: Option<[u8; 10]>,
        srv6_sid: Option<std::net::Ipv6Addr>,
        mpls_label: Option<u32>,
        local_port: Option<String>,
    ) {
        // A MAC the kernel holds as one of this node's own addresses is
        // never a remote station, whatever a peer says — see
        // `local_device_mac_bridge`. Keep it out of `mac_table` as well,
        // so neither a segment re-install nor the shutdown sweep can
        // reach the FIB with it.
        if let Some(bridge) = self.local_device_mac_bridge(vni, mac) {
            tracing::warn!(
                "mac_add: VNI {vni} mac {mac} is a local address on bridge ifindex {bridge}; \
                 ignoring the remote EVPN route for it"
            );
            return;
        }
        let dest = MacDest::from_parts(tunnel_endpoint, srv6_sid, mpls_label);
        match self.mac_table.get_mut(&(vni, mac)) {
            Some(existing) => {
                if !existing.absorb(dest, esi, flags, seq) {
                    return; // stale mobility duplicate
                }
                existing.local_port = local_port;
            }
            None => {
                let mut entry = MacEntry::new(dest, esi, flags, seq);
                entry.local_port = local_port;
                self.mac_table.insert((vni, mac), entry);
            }
        }
    }

    /// Program `(vni, mac)` after `mac_table` was rebuilt from its routes,
    /// unless it programs exactly what `previous` did. Re-programming an
    /// unchanged binding is not harmless: a locally learned row that took
    /// the address over would be moved back onto the VXLAN port, as when
    /// BGP withdraws one of a MAC's remote routes ahead of the others.
    ///
    /// A row the kernel lost after a local learn displaced it
    /// (`MacEntry::kernel_row_lost`) is installed again even then: nothing
    /// else restores it, and the bridge floods the MAC. A duplicate address
    /// released by `clear` is re-run unchanged, and must reach the kernel.
    /// Returns whether it programmed.
    pub(super) async fn mac_reprogram(
        &mut self,
        vni: u32,
        mac: MacAddr,
        previous: Option<MacEntry>,
    ) -> bool {
        let unchanged = match (self.mac_table.get(&(vni, mac)), &previous) {
            (Some(entry), Some(previous)) => {
                entry.programs_as(previous) && !previous.kernel_row_lost
            }
            _ => false,
        };
        if !unchanged {
            let was_sticky = previous.as_ref().is_some_and(MacEntry::is_sticky);
            self.mac_install(vni, mac, was_sticky).await;
        }
        !unchanged
    }

    /// Whether the kernel reports a sticky bridge master FDB entry for `mac`
    /// on the VXLAN device of `vni`. Only that entry is pinned by the flag.
    /// The VXLAN self entry is a row of the device's own FDB, not looked
    /// at: the vxlan driver never reads `NTF_STICKY` there, and it keeps
    /// the flag of an entry added over netlink across `NTF_EXT_LEARNED`
    /// updates, so a mark left there would make every later reinstall take
    /// the master entry out again. A sticky row of the MAC on another port
    /// is not one we installed.
    fn vxlan_fdb_row_sticky(&self, vni: u32, mac: MacAddr) -> bool {
        use netlink_packet_route::neighbour::NeighbourFlags;
        let Some((vxlan, bridge)) = self
            .links
            .values()
            .find(|link| link.vni == Some(vni))
            .and_then(|link| Some((link.index, link.master?)))
        else {
            return false;
        };
        self.neighbors
            .range(bridge_rows(bridge, mac))
            .any(|(_, row)| row.ifindex == vxlan && row.flags.contains(NeighbourFlags::Sticky))
    }

    /// The kernel's locally learned row for `(vni, mac)` went. If a remote
    /// route's entry was programmed before the local learn displaced it,
    /// the bridge holds no row for the MAC now: mark the entry, so the next
    /// reprogram installs it even unchanged.
    fn mac_local_row_gone(&mut self, vni: u32, mac: MacAddr) {
        if let Some(entry) = self.mac_table.get_mut(&(vni, mac)) {
            entry.kernel_row_lost = true;
        }
    }

    /// Program the FIB for `(vni, mac)` from its `MacEntry`, choosing the
    /// EVPN multihoming form when cradle is the data plane (multihoming is
    /// cradle-only):
    ///
    /// 1. a segment THIS node is attached to (`local_port`) — a static local
    ///    entry on our access port (RFC 7432 §8.4: never tunnel a MAC on our
    ///    own segment back over the overlay);
    /// 2. a segment with a live nexthop group (`es_groups`, from BGP's
    ///    per-ES + per-EVI A-D routes) — the entry points at the group and
    ///    the datapath picks a PE per flow (§8.4 aliasing); one group update
    ///    re-points every such MAC (§8.2 mass withdraw);
    /// 3. otherwise one destination. An entry may hold several (segment
    ///    mates that each advertised the MAC) — `dests` is ordered, so the
    ///    first is deterministic rather than arrival-order dependent, and
    ///    the kernel backend can express no more.
    ///
    /// `was_sticky`: the MAC was installed sticky before this install.
    async fn mac_install(&mut self, vni: u32, mac: MacAddr, was_sticky: bool) {
        // The address may have become local after the route was accepted
        // (the operator gave a device this address): never program over
        // the kernel's own row.
        if self.local_device_mac_bridge(vni, mac).is_some() {
            self.mac_set_installed(vni, mac, false);
            return;
        }
        let Some(entry) = self.mac_table.get(&(vni, mac)) else {
            return;
        };
        let (flags, seq, esi) = (entry.flags, entry.seq, entry.esi);
        // Every PE on the segment advertises a non-designated role for this
        // bridge domain, so there is nobody this MAC may be sent to. Take
        // any row we installed earlier back out rather than leaving it
        // pointing at a PE that has since declared itself non-designated —
        // the stale Type-2 that named it is still perfectly valid, which is
        // exactly why the route alone cannot be trusted here.
        //
        // **Only remote destinations are blocked.** A MAC on a segment THIS
        // node is attached to is reached through our own access port
        // (`local_port`, RFC 7432 §8.4), and the group says nothing about
        // that path: it is built from the per-EVI A-Ds of OTHER PEs, so our
        // own role is not among the signals it weighed. On the PE that is
        // itself the Designated Forwarder every other member correctly
        // advertises "not me", which reads as "no forwarder" — and blocking
        // there would tear out the local rows of the one PE that is
        // actually forwarding.
        if entry.local_port.is_none()
            && let Some(esi) = esi
            && self.es_blocked.contains(&(esi, vni))
        {
            if self.local_device_mac_bridge(vni, mac).is_none() {
                self.fib_handle.mac_del(vni, &mac).await;
            }
            self.mac_set_installed(vni, mac, false);
            return;
        }
        if self.fib_handle.cradle_active() {
            if let Some(port) = entry.local_port.clone() {
                self.fib_handle.cradle_fdb_local(vni, &mac, &port).await;
                self.mac_set_installed(vni, mac, true);
                return;
            }
            if let Some(esi) = esi
                && self.es_groups.contains(&(esi, vni))
            {
                let leaf = flags & super::evpn::MAC_FLAG_ETREE_LEAF != 0;
                self.fib_handle.cradle_fdb_es(vni, &mac, &esi, leaf).await;
                self.mac_set_installed(vni, mac, true);
                return;
            }
        }
        let dest = entry.installed_dest();
        // The bridge keeps a sticky entry sticky when a non-sticky install
        // overwrites it, so a MAC that is no longer sticky would stay pinned
        // to where it was. Take the entry out first when the MAC was
        // installed sticky, or the kernel reports a sticky entry for it:
        // one an earlier run left, or one this run installed but whose
        // removal has not been seen yet.
        if flags & super::evpn::MAC_FLAG_STICKY == 0
            && matches!(dest, Some(MacDest::Vxlan { .. }))
            && (was_sticky || self.vxlan_fdb_row_sticky(vni, mac))
        {
            self.fib_handle.mac_unstick(vni, &mac).await;
        }
        let (tunnel_endpoint, srv6_sid, mpls_label) =
            dest.map(MacDest::into_parts).unwrap_or((None, None, None));
        let installed = self
            .fib_handle
            .mac_add(
                vni,
                &mac,
                tunnel_endpoint,
                flags,
                seq,
                esi,
                srv6_sid,
                mpls_label,
            )
            .await;
        self.mac_set_installed(vni, mac, installed);
    }

    /// Record whether `(vni, mac)` is programmed in the data plane, which
    /// `show l2 mac table` reports. It used to be set nowhere, so every
    /// MAC read `Installed No`.
    fn mac_set_installed(&mut self, vni: u32, mac: MacAddr, installed: bool) {
        if let Some(entry) = self.mac_table.get_mut(&(vni, mac)) {
            entry.installed = installed;
        }
    }

    /// The Ethernet Segment nexthop group for `(esi, bd)` changed (BGP's
    /// per-ES / per-EVI A-D view): tee it, remember whether the segment
    /// has one, and re-install every MAC on the segment in that domain so
    /// it moves between the group form and the single-destination form.
    async fn es_nhg_set(
        &mut self,
        esi: [u8; 10],
        bd: u32,
        members: Vec<EsNhgMember>,
        single_active: bool,
        blocked: bool,
    ) {
        if members.is_empty() {
            self.es_groups.remove(&(esi, bd));
        } else {
            self.es_groups.insert((esi, bd));
        }
        // Blocked is a state of its own, not the absence of a group: the
        // re-install loop below reads it and withdraws each MAC instead of
        // pointing it at whichever PE advertised it.
        if blocked {
            self.es_blocked.insert((esi, bd));
        } else {
            self.es_blocked.remove(&(esi, bd));
        }
        self.fib_handle
            .cradle_es_nhg(&esi, bd, &members, single_active)
            .await;
        let macs: Vec<MacAddr> = self
            .mac_table
            .iter()
            .filter(|((vni, _), e)| *vni == bd && e.esi == Some(esi))
            .map(|((_, mac), _)| *mac)
            .collect();
        for mac in macs {
            self.mac_install(bd, mac, false).await;
        }
    }

    pub(super) async fn mac_del(&mut self, vni: u32, mac: MacAddr) {
        self.mac_table.remove(&(vni, mac));
        // A delete keyed on the VXLAN port removes whatever row holds the
        // address there — including the kernel's own local row once an
        // install had moved it onto that port. Never issue it for an
        // address that is local in this bridge domain.
        if let Some(bridge) = self.local_device_mac_bridge(vni, mac) {
            tracing::debug!(
                "mac_del: VNI {vni} mac {mac} is a local address on bridge ifindex {bridge}; \
                 leaving the kernel row alone"
            );
            return;
        }
        // Forward deletion to kernel FIB
        self.fib_handle.mac_del(vni, &mac).await;
    }

    async fn mdb_add(
        &mut self,
        vni: u32,
        group: IpAddr,
        source: Option<IpAddr>,
        ifindex: u32,
        seq: u32,
    ) {
        // Track the VTEP we're about to install so the shutdown path
        // can DELNEIGH it before exit.
        self.vtep_table.insert((vni, group));
        self.fib_handle
            .mdb_add(vni, group, source, ifindex, seq)
            .await;
    }

    async fn mdb_del(&mut self, vni: u32, group: IpAddr, source: Option<IpAddr>, ifindex: u32) {
        self.vtep_table.remove(&(vni, group));
        self.fib_handle.mdb_del(vni, group, source, ifindex).await;
    }

    /// Resolve a VNI to its local `(bridge ifindex, VXLAN-port ifindex)`
    /// — the VXLAN link carrying `vni` is the bridge port, and its
    /// `master` is the bridge. `None` when the VNI has no local VXLAN
    /// enslaved to a bridge.
    fn vni_to_bridge_vxlan(&self, vni: u32) -> Option<(u32, u32)> {
        self.links.iter().find_map(|(ifindex, link)| {
            if link.vni == Some(vni) {
                link.master.map(|bridge| (bridge, *ifindex))
            } else {
                None
            }
        })
    }

    /// Program (or remove) a selective EVPN multicast forwarding entry
    /// in the kernel bridge MDB from a received Type-6 SMET route.
    /// vid 0 (non-VLAN-aware bridge) for now — per-VLAN mapping is a
    /// follow-up. No-op when the VNI has no local VXLAN bridge.
    async fn smet_install(
        &self,
        vni: u32,
        group: IpAddr,
        source: Option<IpAddr>,
        dst: IpAddr,
        add: bool,
    ) {
        let Some((bridge_ifindex, vxlan_ifindex)) = self.vni_to_bridge_vxlan(vni) else {
            return;
        };
        self.fib_handle
            .mdb_install(
                bridge_ifindex,
                vxlan_ifindex,
                0,
                group,
                source,
                dst,
                vni,
                add,
            )
            .await;
    }

    /// React to a kernel netlink receive-queue overrun
    /// ([`FibMessage::Overrun`]): the kernel dropped an unknown number
    /// of monitor notifications, so the local link / address / neighbor
    /// mirrors may have silently diverged. Re-dump the replay-safe
    /// kernel tables through `fib_resync` — see its doc for what is
    /// replayed and why routes are excluded.
    ///
    /// Rate-limited: the kernel raises one ENOBUFS per congestion
    /// episode, and a sustained storm produces episodes back-to-back —
    /// while the re-dump itself keeps the receive queue busy. An
    /// overrun inside the cool-down is only logged; the state it
    /// signals is covered by the previous re-dump or by the next
    /// overrun after the window.
    async fn netlink_overrun_resync(&mut self) {
        const COOLDOWN: std::time::Duration = std::time::Duration::from_secs(10);
        if let Some(last) = self.overrun_resync_last
            && last.elapsed() < COOLDOWN
        {
            tracing::warn!(
                "netlink receive-queue overrun within resync cool-down; re-dump skipped"
            );
            return;
        }
        self.overrun_resync_last = Some(std::time::Instant::now());
        tracing::warn!(
            "netlink receive-queue overrun: kernel dropped notifications; re-dumping kernel state"
        );
        if let Err(err) = fib_resync(self).await {
            tracing::warn!("netlink overrun resync failed: {err}");
        }
        // The loopback may have gone down and come up unseen.
        self.fib_handle.vrf_unreachable_defaults_restore().await;
    }

    pub async fn event_loop(&mut self) {
        // Before FIB interaction, apply the baseline sysctls. A knob that
        // can't be set (its backing module isn't loaded, or this kernel
        // lacks the feature) is reported rather than fatal, so the operator
        // knows which feature is inactive.
        let errs = sysctl_enable();
        if !errs.is_empty() {
            tracing::warn!(
                "some baseline sysctls could not be set; a required kernel \
                 module may not be loaded (e.g. `vrf`, `mpls_router`)"
            );
            for err in errs {
                tracing::warn!("{err}");
            }
        }

        // Read before the dump, which it sorts the DHCP client's and the
        // RA host's leftovers out of.
        self.route_record
            .load(crate::dhcpc::lease::default_dir().join(super::route_record::FILE));
        if let Err(_err) = fib_dump(self).await {
            // warn!("FIB dump error {}", err);
        }
        // Leftovers of an earlier run (a crash, or a stop without cleanup)
        // stay in place while the protocols reinstall: each protocol's own
        // route replaces its leftover. Sweep the rest after a grace period,
        // as FRR does after its `-K` window.
        let tx = self.tx.clone();
        let grace = self.leftover_sweep_time;
        tokio::spawn(async move {
            tokio::time::sleep(grace).await;
            let _ = tx.send(Message::SweepLeftovers);
        });

        // The fib_dump above populated `self.links`; we can now decide
        // whether sr0 already exists or needs to be created.
        self.ensure_sr0_dummy().await;
        // And it found the VRF devices an earlier run left, before the
        // configuration's first VRF is made.
        self.vrf_leftovers_note();

        loop {
            tokio::select! {
                Some(msg) = self.rx.recv() => {
                    // Legacy / internal channel. Every `rib_tx`
                    // sender drives the default routing table — the
                    // `Subscribe`, `VrfAdd`, `LinkVrfBind` and self-
                    // re-schedule paths have no VRF semantics —
                    // so `RT_TABLE_MAIN` is unconditional here.
                    self.process_msg(msg, RT_TABLE_MAIN).await;
                }
                Some(env) = self.inbound_rx.recv() => {
                    self.process_inbound(env).await;
                }
                Some(msg) = self.fib.rx.recv() => {
                    // Overrun is intercepted here rather than inside
                    // `process_fib_msg`: the resync re-dump feeds its
                    // results back through `process_fib_msg`, so
                    // handling it there would be async recursion.
                    if matches!(msg, FibMessage::Overrun) {
                        self.netlink_overrun_resync().await;
                    } else {
                        self.process_fib_msg(msg).await;
                    }
                }
                Some(msg) = self.cm.rx.recv() => {
                    self.process_cm_msg(msg).await;
                }
                Some(msg) = self.show.rx.recv() => {
                    self.process_show_msg(msg).await;
                }
            }
            self.schedule_sid_throws_retry();
        }
    }
}

impl Rib {
    /// Handle an envelope from a protocol instance. An envelope from an
    /// instance that has been cleaned up is dropped
    /// (`ClientRegistry::is_retired`): it was sent before the instance
    /// stopped and was still queued when the cleanup ran on the other
    /// channel. One from an instance whose `Subscribe`, also on the
    /// other channel, isn't handled yet is held until it is
    /// (`ClientRegistry::defer`).
    async fn process_inbound(&mut self, env: crate::rib::client::RibInbound) {
        if self.client_registry.is_retired(env.from) {
            // A pool that outlived its instance's cleanup gives its labels
            // back: the cleanup withdrew the instance's ILM entries, so
            // they are free.
            if let Message::LocalLabelRelease { label } = env.msg {
                let freed = self.label_space.lock().free_releasing(env.from, label);
                if freed {
                    self.notify_label_events();
                }
                return;
            }
            tracing::debug!(from = %env.from, "rib: dropping an envelope from a retired instance");
            return;
        }
        if !self.client_registry.contains(env.from) {
            self.client_registry.defer(env);
            return;
        }
        // Look up the sender's VRF binding from `client_registry` and
        // translate to the kernel `rtm_table` id. `vrf_id == 0` is
        // default-VRF (= `RT_TABLE_MAIN`); a non-zero value flows
        // straight through as the kernel table id — that's what
        // `VrfIdAllocator` hands out and what `vrf_tables` is keyed by.
        let vrf_id = self.client_registry.vrf_id_for(env.from);
        let table_id = if vrf_id == 0 { RT_TABLE_MAIN } else { vrf_id };
        tracing::trace!(
            from = %env.from,
            vrf_id,
            table_id,
            "rib: inbound envelope",
        );
        let mut msg = env.msg;
        match &mut msg {
            // The owner comes from the envelope, never from the sender's
            // own claim.
            Message::IlmAdd { ilm, .. } | Message::IlmDel { ilm, .. } => {
                ilm.owner = Some(env.from);
            }
            Message::LocalLabelRelease { label } => {
                self.local_label_release(env.from, *label);
                return;
            }
            _ => {}
        }
        self.process_msg(msg, table_id).await;
    }

    /// `owner`'s pool gave `label` back. Every ILM message the owner sent
    /// before has been handled, so if it has no entry at the label now the
    /// label is free; otherwise it is `Draining` until `ilm_del`.
    fn local_label_release(&mut self, owner: crate::rib::client::ProtoId, label: u32) {
        let installed = self
            .ilm
            .get(&label)
            .is_some_and(|entries| entries.iter().any(|e| e.owner == Some(owner)));
        let freed = self
            .label_space
            .lock()
            .release_handled(owner, label, installed);
        if freed {
            self.notify_label_events();
        }
    }

    /// Tell instances what happened to their local labels: an instance
    /// whose pool found none that labels were freed (`LocalLabelsFreed`), a
    /// holder that a configured SID claimed its label (`LabelRevoked`), a
    /// claimant that it now has the label it claimed (`LabelGranted`).
    pub(super) fn notify_label_events(&mut self) {
        let (starved, revoked, granted) = {
            let mut space = self.label_space.lock();
            (
                space.take_starved(),
                space.take_revoked(),
                space.take_granted(),
            )
        };
        let send = |id, msg| {
            if let Some(sub) = self.client_registry.subscriber(id) {
                let _ = sub.rib_rx_tx.send(msg);
            }
        };
        for id in starved {
            send(id, RibRx::LocalLabelsFreed);
        }
        for (id, label) in revoked {
            send(id, RibRx::LabelRevoked { label });
        }
        for (id, label) in granted {
            send(id, RibRx::LabelGranted { label });
        }
    }
}

impl Rib {
    /// Withdraw the leftover ILMs of an earlier run (`IlmEntry::stale`)
    /// that `sweep` picks: no live entry replaced them, so they lead
    /// nowhere now. Each leaves the kernel, and its label the label space's
    /// stale set, so it can be handed out again; an owner that found no
    /// label is told.
    pub(super) async fn ilm_sweep_leftovers(&mut self, sweep: impl Fn(&IlmEntry) -> bool) {
        // A leftover is alone at its label: a live entry replaces it.
        let labels: Vec<u32> = self
            .ilm
            .iter()
            .filter(|(_, entries)| entries.iter().any(|e| e.stale && sweep(e)))
            .map(|(label, _)| *label)
            .collect();
        if labels.is_empty() {
            return;
        }
        for label in &labels {
            if let Some(entries) = self.ilm.remove(label) {
                for entry in entries.iter().filter(|e| e.selected) {
                    self.fib_handle.ilm_del(*label, entry).await;
                }
            }
            self.label_space.lock().unstale(*label);
        }
        tracing::info!("removed {} MPLS label(s) an earlier run left", labels.len());
        self.notify_label_events();
    }
}

/// Whether an ILM entry forwards to IPv6 gateways. Tells OSPFv3's
/// entries from OSPFv2's at cleanup: both carry `RibType::Ospf`, and
/// each version's gateways are of its own family.
fn ilm_gateways_v6(entry: &IlmEntry) -> bool {
    match &entry.nexthop {
        Nexthop::Uni(uni) => uni.addr.is_ipv6(),
        Nexthop::Multi(multi) => multi.nexthops.iter().any(|uni| uni.addr.is_ipv6()),
        _ => false,
    }
}

/// A behavior installed on the SID device: one with no outgoing
/// interface of its own, which the RIB therefore gives a device
/// ([`Rib::resolve_sid_device_ifindex`]).
fn rides_sid_device(behavior: SidBehavior) -> bool {
    matches!(
        behavior,
        SidBehavior::End
            | SidBehavior::UN
            | SidBehavior::EndDT4
            | SidBehavior::EndDT6
            | SidBehavior::EndDT46
            | SidBehavior::EndM
            | SidBehavior::EndT
            | SidBehavior::UT
            | SidBehavior::EndB6Encap
    )
}

/// A behavior whose device the RIB chooses, and moves when its choice
/// changes ([`Rib::sid_device_sync`]): the ones on the SID device, and
/// the cross-connects, which with `--feature sdplane` are on their next
/// hop's interface.
fn follows_device(behavior: SidBehavior) -> bool {
    rides_sid_device(behavior) || matches!(behavior, SidBehavior::EndDX4 | SidBehavior::EndDX6)
}

/// A registry SID's next hop as [`Rib::resolve_sid_ifindex`] takes it.
/// The registry has IPv6 next hops only.
fn sid_next_hop(sid: &Sid) -> IpAddr {
    IpAddr::V6(sid.nh6.unwrap_or(Ipv6Addr::UNSPECIFIED))
}

/// Whether `entry` is a static route with an `action` whose device the
/// RIB chooses ([`follows_device`]).
pub(super) fn is_static_sid_route(entry: &RibEntry) -> bool {
    entry.rtype == RibType::Static
        && matches!(
            &entry.nexthop,
            Nexthop::Uni(uni) if uni.seg6local_action.is_some_and(follows_device)
        )
}

/// The ifindex of `segment-routing sid-interface` while a link of that
/// name is up, and `None` when the leaf is unset, the link is absent or
/// it is down. Also when it names the loopback: the kernel takes a
/// seg6local route on `lo` and strips its encapsulation (see
/// [`Rib::resolve_sid_ifindex`]), which would leave every SID a plain
/// route.
fn sid_interface_ifindex(links: &BTreeMap<u32, Link>, name: Option<&str>) -> Option<u32> {
    let name = name?;
    links
        .values()
        .find(|link| link.name == name && link.is_up() && !link.is_loopback())
        .map(|link| link.index)
}

/// Build a `RibEntry` for an allocated SID. The shape mirrors what
/// the FIB install path would dump back from the kernel: rtype Isis
/// (IS-IS is the only allocator today; broaden when OSPF / BGP
/// follow), distance 115 / metric 0, and a single `Uni` nexthop
/// carrying `seg6local_action` so the show callback can render
/// `seg6local <action> [nh6 <addr>]`.
fn sid_rib_entry(sid: &Sid) -> RibEntry {
    // Attribute the entry to the SID's owning protocol so the show
    // table renders the right code letter and distance (an OSPFv3 SID
    // used to show as `i ... [115/0]`).
    let rtype = sid.owner.rib_type();
    let mut entry = RibEntry::new(rtype);
    entry.distance = match rtype {
        RibType::Ospf => 110,
        RibType::Bgp => 200,
        _ => 115,
    };
    entry.metric = 0;
    entry.set_valid(true);
    entry.set_selected(true);
    entry.set_fib(true);
    entry.ifindex = sid.ifindex;

    let addr = match sid.nh6 {
        Some(a) => IpAddr::V6(a),
        None => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    entry.nexthop = Nexthop::Uni(NexthopUni {
        addr,
        ifindex_origin: (sid.ifindex != 0).then_some(sid.ifindex),
        seg6local_action: Some(sid.behavior),
        valid: true,
        ..Default::default()
    });
    entry
}

/// True when this RibEntry was inserted by `sid_rib_insert` — single
/// `Uni` nexthop with `seg6local_action` set. Lets `sid_rib_remove`
/// scrub only its own entries when an install gets replaced or the
/// SID is withdrawn.
fn is_seg6local_entry(entry: &RibEntry) -> bool {
    matches!(&entry.nexthop, Nexthop::Uni(uni) if uni.seg6local_action.is_some())
}

/// Build a `NeighborKey` from a `FibNeighbor` so the entry can be inserted
/// into / removed from `Rib::neighbors`. Returns `None` when the entry
/// lacks the discriminator the family requires (no `dst` for ARP/NDP, no
/// `lladdr` for FDB) — those are dropped silently rather than stored
/// under an ambiguous key.
/// Build an `FdbEntry` for the api-side fan-out from a `FibNeighbor`.
///
/// Returns `None` when the neighbor isn't a publishable FDB row:
///   - non-`AF_BRIDGE` family (covered by `RibRx::FdbAdd` only)
///   - no MAC address attached
///   - a row of a device's own FDB rather than a bridge's: only a
///     bridge row places a station on a port. The kernel names the
///     bridge in `NDA_MASTER` on every bridge row it reports, learned
///     or added (`fdb_fill_info`, br_fdb.c), and on no vxlan row
///     (`vxlan_fdb_info`).
///   - the master bridge has no VXLAN slave with a known VNI — until
///     the bridge is wired to VXLAN, an EVPN advertise consumer
///     wouldn't have anywhere to put the route, so dropping early
///     keeps the message stream tidy.
fn fdb_entry_from_neighbor(rib: &Rib, nbr: &FibNeighbor) -> Option<FdbEntry> {
    use netlink_packet_route::AddressFamily;
    use netlink_packet_route::neighbour::{NeighbourFlags, NeighbourState};
    if nbr.flags.contains(NeighbourFlags::ExtLearned) {
        return None;
    }
    if matches!(nbr.family, AddressFamily::Inet | AddressFamily::Inet6) {
        let ip = nbr.dst?;
        let mac = nbr.lladdr?;
        if ip.is_unspecified()
            || ip.is_multicast()
            || matches!(ip, IpAddr::V6(addr) if addr.is_unicast_link_local())
            || matches!(
                nbr.state,
                NeighbourState::None | NeighbourState::Incomplete | NeighbourState::Failed
            )
        {
            return None;
        }
        let bridge = if rib.vni_for_bridge(nbr.ifindex).is_some() {
            nbr.ifindex
        } else {
            rib.links.get(&nbr.ifindex)?.master?
        };
        for row in rib
            .local_neighbors
            .get(&mac)
            .into_iter()
            .flat_map(|rows| rows.values())
            .filter(|row| row.family == AddressFamily::Bridge)
        {
            if let Some(mut entry) = fdb_entry_from_neighbor(rib, row)
                && entry.bridge_ifindex == bridge
            {
                entry.ip = Some(ip);
                return Some(entry);
            }
        }
        return None;
    }
    if nbr.family != AddressFamily::Bridge {
        return None;
    }
    let bridge_ifindex = nbr.master?;
    let mac = nbr.lladdr?;
    // Skip multicast / broadcast MACs. The kernel's bridge FDB
    // contains rows for every multicast group the local device
    // joined (`33:33:..` for IPv6, `01:00:5e:..` for IPv4, plus
    // reserved-link addresses like `01:80:c2:..`); these are
    // local-reception filters, not remote hosts, and have no
    // meaning as EVPN Type-2 MAC advertisements.
    if mac.is_multicast() {
        return None;
    }
    // Skip the rows that are this node's own devices rather than
    // stations behind a port. The kernel keeps the bridge's own
    // address and every enslaved port's own address in the same FDB
    // (`fdb_add_local`: BR_FDB_LOCAL, reported as NUD_PERMANENT) so
    // it can deliver frames for them locally. They are not hosts an
    // EVPN peer should learn: FRR drops them for the same reason
    // (`netlink_macfdb_change`, "Dropping entry because of
    // NUD_PERMANENT") and re-adds an SVI or gateway MAC only through
    // its opt-in `advertise-svi-ip` / `advertise-default-gw`, while
    // originating them as plain MAC-only Type-2s made every peer
    // install our SVI address as a remote station (#2362). Operator
    // `static` rows (NUD_NOARP) stay eligible — that is how a host
    // is parked on a port by hand.
    if is_local_device_row(nbr) {
        return None;
    }
    // Skip MACs the bridge learned on a VXLAN port — those are
    // remote hosts whose frames came in over a tunnel; advertising
    // them as locally-originated would loop the route back to
    // peers. NTF_EXT_LEARNED catches operator-installed entries
    // but NOT data-plane learns (kernel sets neither flag on a
    // dynamically learned bridge FDB row), so the slave-port type
    // is the authoritative signal: any link with a `vni` is a
    // VXLAN device.
    if let Some(slave) = rib.links.get(&nbr.ifindex)
        && slave.vni.is_some()
    {
        return None;
    }
    let vni = rib.vni_for_bridge(bridge_ifindex)?;
    let vxlan_local = rib.vxlan_local_for_bridge(bridge_ifindex);
    Some(FdbEntry {
        ip: None,
        vni,
        mac,
        ifindex: nbr.ifindex,
        bridge_ifindex,
        flags: nbr.flags.bits(),
        vxlan_local,
    })
}

/// Whether a bridge-FDB row records one of this node's own addresses —
/// the bridge device itself or a port enslaved to it — rather than a
/// station learned behind a port. The kernel marks those `BR_FDB_LOCAL`
/// and reports them as `NUD_PERMANENT` (`fdb_to_nud`, br_fdb.c); a
/// learned row carries `NUD_REACHABLE` / `NUD_STALE` and an operator
/// `bridge fdb add ... static` row `NUD_NOARP`. An operator can also
/// declare a row local with `bridge fdb add ... permanent`; that lands
/// here too, which is the kernel's own meaning of the word.
///
/// Only meaningful for a bridge row (`NeighborKey::Bridge`). A VXLAN
/// device's own row for a remote MAC, the one `mac_add` installs, is
/// `NUD_PERMANENT` too, but maps the MAC to its VTEP.
fn is_local_device_row(nbr: &FibNeighbor) -> bool {
    use netlink_packet_route::neighbour::NeighbourState;
    nbr.state == NeighbourState::Permanent
}

/// Whether a cached row can back a local binding: a bridge row or an
/// ARP/ND row that no controller installed (`NTF_EXT_LEARNED`). A
/// device's own row maps a MAC to a VTEP and never does.
fn is_local_row(key: &NeighborKey, nbr: &FibNeighbor) -> bool {
    use netlink_packet_route::neighbour::NeighbourFlags;
    !matches!(key, NeighborKey::Device { .. }) && !nbr.flags.contains(NeighbourFlags::ExtLearned)
}

/// The bridge on which `mac` is one of this node's own addresses within
/// the bridge domain of `vni`, or `None` when it is not local there.
///
/// Guards the EVPN receive path: a remote Type-2 for a MAC the kernel
/// holds as a local row must never be programmed. A `bridge fdb` upsert
/// on the VXLAN port moves the local row onto that port (the kernel's
/// external-learn path keeps BR_FDB_LOCAL, so delivery still works),
/// and the matching delete on withdraw then removes the row outright —
/// after which frames for the SVI's own address are flooded instead of
/// delivered and the gateway is unreachable from its own hosts (#2362).
/// The route that does this is an ordinary one for an anycast gateway:
/// every PE holds the same SVI address, so a peer advertising its own
/// is advertising ours.
///
/// Only the rows of this bridge's FDB count — the same address being
/// local on some other bridge says nothing about this bridge domain.
/// Pure over the two tables so it is testable.
fn local_device_mac_bridge(
    links: &BTreeMap<u32, Link>,
    neighbors: &BTreeMap<NeighborKey, FibNeighbor>,
    vni: u32,
    mac: MacAddr,
) -> Option<u32> {
    let bridge = links
        .values()
        .find(|link| link.vni == Some(vni))
        .and_then(|link| link.master)?;
    neighbors
        .range(bridge_rows(bridge, mac))
        .any(|(_, nbr)| is_local_device_row(nbr))
        .then_some(bridge)
}

/// A VXLAN entry's state and flags belong to the entry, not to one of its
/// destinations, yet the kernel reports a change to them against a single
/// destination: the one just appended, or else the first. When `nbr`
/// reports a destination of an all-zero or multicast entry, copy its state
/// and flags onto the entry's other cached rows. `NTF_OFFLOADED` is the
/// exception: the vxlan driver keeps it per destination, so each row keeps
/// its own.
fn share_entry_state(
    neighbors: &mut BTreeMap<NeighborKey, FibNeighbor>,
    key: &NeighborKey,
    nbr: &FibNeighbor,
) {
    use netlink_packet_route::neighbour::NeighbourFlags;
    let NeighborKey::Device {
        ifindex,
        mac,
        vlan,
        src_vni,
        remote: Some(_),
    } = *key
    else {
        return;
    };
    let entry = (ifindex, mac, vlan, src_vni);
    let first = NeighborKey::Device {
        ifindex,
        mac,
        vlan,
        src_vni,
        remote: None,
    };
    let shared = nbr.flags - NeighbourFlags::Offloaded;
    let rows = neighbors.range_mut(first..).take_while(|(key, _)| {
        matches!(key, NeighborKey::Device { ifindex, mac, vlan, src_vni, .. }
            if (*ifindex, *mac, *vlan, *src_vni) == entry)
    });
    for (_, row) in rows {
        row.state = nbr.state;
        row.flags = shared | (row.flags & NeighbourFlags::Offloaded);
    }
}

/// Every VLAN's row for `mac` in the FDB of `bridge`: the key orders
/// `vlan` last, with `None` (the untagged row) first.
fn bridge_rows(bridge: u32, mac: MacAddr) -> std::ops::RangeInclusive<NeighborKey> {
    let key = |vlan| NeighborKey::Bridge { bridge, mac, vlan };
    key(None)..=key(Some(u16::MAX))
}

fn neighbor_key(nbr: &FibNeighbor) -> Option<NeighborKey> {
    use netlink_packet_route::AddressFamily;
    match nbr.family {
        AddressFamily::Inet | AddressFamily::Inet6 => {
            let addr = nbr.dst?;
            Some(NeighborKey::Inet {
                ifindex: nbr.ifindex,
                addr,
            })
        }
        AddressFamily::Bridge => {
            let mac = nbr.lladdr?;
            Some(match nbr.master {
                Some(bridge) => NeighborKey::Bridge {
                    bridge,
                    mac,
                    vlan: nbr.vlan,
                },
                None => NeighborKey::Device {
                    ifindex: nbr.ifindex,
                    mac,
                    vlan: nbr.vlan,
                    src_vni: nbr.src_vni,
                    remote: FdbRemote::of(mac, nbr),
                },
            })
        }
        _ => None,
    }
}

/// Resolve the effective cradle tee endpoint from the two `system cradle`
/// knobs. The tee is active only when `system cradle enabled` is true; the
/// endpoint is the `system cradle grpc-endpoint` override if set, else the
/// `unix:cradle/grpc` default. `system cradle grpc-endpoint` on its own does not enable
/// the tee — it only points an already-enabled tee somewhere else.
fn cradle_effective_endpoint(enabled: bool, grpc: Option<&str>) -> Option<String> {
    if enabled {
        Some(grpc.unwrap_or("unix:cradle/grpc").to_string())
    } else {
        None
    }
}

/// The signals zebra-rs stops in order at: it takes back what it would
/// not find again (the VRF devices it made, their routes, …) and exits.
///
/// SIGTERM is among them because it is what stops a process unless
/// something else is asked for — `kill`, a container runtime, and
/// systemd, which sends it right behind the unit's
/// `ExecStop=kill -INT`: left to its default it ended the process
/// before the SIGINT ahead of it was acted on.
const STOP_SIGNALS: [SignalKind; 2] = [SignalKind::interrupt(), SignalKind::terminate()];

/// Listen for `kinds` from now on, and resolve at the first of them.
///
/// The listening starts here and not at the first poll, and it never
/// ends: tokio keeps a signal it was once asked for away from its
/// default action for the life of the process. So a second stop signal
/// (systemd's SIGTERM behind the SIGINT) does not cut the first one's
/// shutdown short.
fn stop_signal(kinds: [SignalKind; 2]) -> std::io::Result<impl Future<Output = ()>> {
    let [first, second] = kinds;
    let (mut first, mut second) = (signal(first)?, signal(second)?);
    Ok(async move {
        tokio::select! {
            _ = first.recv() => {}
            _ = second.recv() => {}
        }
    })
}

pub fn serve(mut rib: Rib) {
    let rib_tx = rib.tx.clone();
    tokio::spawn(async move {
        rib.event_loop().await;
    });
    let stop = stop_signal(STOP_SIGNALS);
    tokio::spawn(async move {
        let Ok(stop) = stop else {
            return;
        };
        stop.await;
        let (tx, rx) = oneshot::channel::<()>();
        let _ = rib_tx.send(Message::Shutdown { tx });
        // If the event loop is already gone (e.g. panicked earlier),
        // `rx` resolves to `Err(RecvError)`. Exit anyway — there's
        // nothing left to wait for.
        let _ = rx.await;
        std::process::exit(0);
    });
}

#[cfg(test)]
mod stop_signal_tests {
    use super::*;
    use std::time::Duration;

    /// SIGINT and SIGTERM both: the second is what `kill`, a container
    /// runtime and systemd send.
    #[test]
    fn the_daemon_stops_in_order_at_sigint_and_at_sigterm() {
        assert_eq!(
            STOP_SIGNALS,
            [SignalKind::interrupt(), SignalKind::terminate()]
        );
    }

    /// Either of the two signals ends the wait, the second one named as
    /// well as the first.
    ///
    /// SIGUSR1 and SIGUSR2 stand in for the real pair: a test that
    /// listened for SIGINT would leave the test binary deaf to Ctrl-C.
    /// The test listens for both itself first, so that a `stop_signal`
    /// that left one out fails the test and does not end the process.
    /// For the same reason it cannot show that the listening starts in
    /// `stop_signal` and not at the first poll: with the test's own
    /// listeners in place nothing tells the two apart.
    #[tokio::test]
    async fn the_first_of_the_stop_signals_ends_the_wait() {
        let pair = [SignalKind::user_defined1(), SignalKind::user_defined2()];
        let _held = (signal(pair[0]).unwrap(), signal(pair[1]).unwrap());
        for raised in [libc::SIGUSR1, libc::SIGUSR2] {
            let stop = stop_signal(pair).unwrap();
            assert_eq!(unsafe { libc::raise(raised) }, 0);
            tokio::time::timeout(Duration::from_secs(5), stop)
                .await
                .unwrap_or_else(|_| panic!("signal {raised} did not end the wait"));
        }
        // And without a signal the wait goes on.
        let stop = stop_signal(pair).unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(100), stop)
                .await
                .is_err()
        );
    }
}

#[cfg(test)]
#[path = "tests/kernel_exchange.rs"]
mod kernel_exchange_tests;

#[cfg(test)]
#[path = "tests/nht_install.rs"]
pub(crate) mod nht_install_tests;

#[cfg(test)]
#[path = "tests/nexthop_sync.rs"]
mod nexthop_sync_tests;

#[cfg(test)]
#[path = "tests/scope_link.rs"]
mod scope_link_tests;

/// The two decisions #2362 added: which kernel FDB rows are this node's
/// own devices (never originated), and whether a remote MAC is one of
/// them in its bridge domain (never programmed). Both pure over their
/// inputs, since a live `Rib` needs a netlink socket.
#[cfg(test)]
mod local_device_mac_tests {
    use super::*;
    use netlink_packet_route::AddressFamily;
    use netlink_packet_route::neighbour::{NeighbourFlags, NeighbourState};
    use std::str::FromStr;

    const BR10: u32 = 3;
    const VXLAN10: u32 = 4;
    const HOST0: u32 = 5;
    const BR20: u32 = 6;
    const VXLAN20: u32 = 7;

    #[tokio::test]
    async fn evpn_local_dual_stack_binding_order_and_withdrawal() {
        for fdb_first in [true, false] {
            let mut rib = Rib::new(false).unwrap();
            rib.links = tables().0;
            let mac = mac("aa:bb:cc:dd:ee:01");
            let fdb = row(HOST0, "aa:bb:cc:dd:ee:01", None, NeighbourState::Noarp);
            let ipv4 = FibNeighbor {
                family: AddressFamily::Inet,
                ifindex: BR10,
                dst: Some("10.10.0.101".parse().unwrap()),
                lladdr: Some(mac),
                state: NeighbourState::Noarp,
                ..Default::default()
            };
            let ipv6 = FibNeighbor {
                family: AddressFamily::Inet6,
                dst: Some("2001:db8:10::101".parse().unwrap()),
                ..ipv4.clone()
            };
            let rows = if fdb_first {
                vec![fdb.clone(), ipv4.clone(), ipv6.clone()]
            } else {
                vec![ipv4.clone(), ipv6.clone(), fdb.clone()]
            };
            for row in rows {
                rib.process_fib_msg(FibMessage::NewNeighbor(row)).await;
            }
            assert_eq!(rib.local_bindings.len(), 3);
            rib.process_fib_msg(FibMessage::NewNeighbor(ipv6.clone()))
                .await;
            assert_eq!(
                rib.local_bindings.len(),
                3,
                "duplicate notification is idempotent"
            );
            rib.process_fib_msg(FibMessage::DelNeighbor(ipv4.clone()))
                .await;
            assert_eq!(rib.local_bindings.len(), 2);
            assert!(rib.local_bindings.contains_key(&(mac, 10, ipv6.dst)));
            let remote = FibNeighbor {
                flags: NeighbourFlags::ExtLearned,
                ..ipv4
            };
            rib.process_fib_msg(FibMessage::NewNeighbor(remote)).await;
            assert_eq!(
                rib.local_bindings.len(),
                2,
                "remote neighbors are not exported"
            );
            rib.process_fib_msg(FibMessage::DelNeighbor(fdb)).await;
            assert!(
                rib.local_bindings.is_empty(),
                "without local FDB ownership no IP may be exported"
            );
        }
    }

    /// The kernel reports a bridge row that changes port only for the new
    /// port. A local row an install took over, or one taken over by a
    /// local learn, must leave or enter the local bindings accordingly.
    #[tokio::test]
    async fn evpn_bridge_row_moving_port_moves_the_binding() {
        let mut rib = Rib::new(false).unwrap();
        rib.links = tables().0;
        let mac = mac("aa:bb:cc:dd:ee:01");
        let local = row(HOST0, "aa:bb:cc:dd:ee:01", None, NeighbourState::Reachable);
        rib.process_fib_msg(FibMessage::NewNeighbor(local.clone()))
            .await;
        assert!(rib.local_bindings.contains_key(&(mac, 10, None)));
        // An install moved it onto the VXLAN port.
        let remote = FibNeighbor {
            flags: NeighbourFlags::ExtLearned,
            ..row(
                VXLAN10,
                "aa:bb:cc:dd:ee:01",
                None,
                NeighbourState::Reachable,
            )
        };
        rib.process_fib_msg(FibMessage::NewNeighbor(remote)).await;
        assert!(rib.local_bindings.is_empty());
        // The VXLAN device's own row and another VLAN's row do not move it.
        rib.process_fib_msg(FibMessage::NewNeighbor(local.clone()))
            .await;
        rib.process_fib_msg(FibMessage::NewNeighbor(self_row(
            VXLAN10,
            "aa:bb:cc:dd:ee:01",
        )))
        .await;
        let other_vlan = FibNeighbor {
            flags: NeighbourFlags::ExtLearned,
            ..row(
                VXLAN10,
                "aa:bb:cc:dd:ee:01",
                Some(1),
                NeighbourState::Reachable,
            )
        };
        rib.process_fib_msg(FibMessage::NewNeighbor(other_vlan))
            .await;
        assert!(rib.local_bindings.contains_key(&(mac, 10, None)));
    }

    /// A remote MAC installed on the VXLAN port whose host then turns up
    /// behind a local port: the bridge's one row moved, and the kernel
    /// reports only the new port. When the station leaves, the kernel
    /// deletes the row on that port, and no row of the MAC is left.
    #[tokio::test]
    async fn a_moved_bridge_row_goes_with_its_delete() {
        let mut rib = Rib::new(false).unwrap();
        rib.links = tables().0;
        let mac = mac("aa:bb:cc:dd:ee:01");
        let remote = FibNeighbor {
            flags: NeighbourFlags::ExtLearned,
            ..row(VXLAN10, "aa:bb:cc:dd:ee:01", None, NeighbourState::Noarp)
        };
        let local = row(HOST0, "aa:bb:cc:dd:ee:01", None, NeighbourState::Reachable);
        let key = NeighborKey::Bridge {
            bridge: BR10,
            mac,
            vlan: None,
        };
        rib.process_fib_msg(FibMessage::NewNeighbor(remote)).await;
        rib.process_fib_msg(FibMessage::NewNeighbor(local.clone()))
            .await;
        assert_eq!(rib.neighbors.len(), 1);
        assert_eq!(rib.neighbors[&key].ifindex, HOST0);
        assert_eq!(rib.local_bindings[&(mac, 10, None)].ifindex, HOST0);
        rib.process_fib_msg(FibMessage::DelNeighbor(local)).await;
        assert!(rib.neighbors.is_empty());
        assert!(rib.local_bindings.is_empty());
    }

    /// A MAC/IP binding follows the MAC's bridge row from port to port,
    /// and goes while the MAC sits on the VXLAN port.
    #[tokio::test]
    async fn a_mac_ip_binding_follows_the_bridge_row() {
        const HOST1: u32 = 8;
        let mut rib = Rib::new(false).unwrap();
        rib.links = tables().0;
        rib.links
            .insert(HOST1, link(HOST1, "host1", Some(BR10), None));
        let mac = mac("aa:bb:cc:dd:ee:01");
        let ip: IpAddr = "10.10.0.101".parse().unwrap();
        let arp = FibNeighbor {
            family: AddressFamily::Inet,
            ifindex: BR10,
            dst: Some(ip),
            lladdr: Some(mac),
            state: NeighbourState::Reachable,
            ..Default::default()
        };
        let at = |ifindex| {
            row(
                ifindex,
                "aa:bb:cc:dd:ee:01",
                None,
                NeighbourState::Reachable,
            )
        };
        rib.process_fib_msg(FibMessage::NewNeighbor(at(HOST0)))
            .await;
        rib.process_fib_msg(FibMessage::NewNeighbor(arp)).await;
        assert_eq!(rib.local_bindings[&(mac, 10, Some(ip))].ifindex, HOST0);
        rib.process_fib_msg(FibMessage::NewNeighbor(at(HOST1)))
            .await;
        assert_eq!(rib.local_bindings[&(mac, 10, Some(ip))].ifindex, HOST1);
        assert_eq!(rib.local_bindings.len(), 2);
        let remote = FibNeighbor {
            flags: NeighbourFlags::ExtLearned,
            ..at(VXLAN10)
        };
        rib.process_fib_msg(FibMessage::NewNeighbor(remote)).await;
        assert!(rib.local_bindings.is_empty());
    }

    /// A unicast VXLAN row re-pointed at another VTEP is the same row: the
    /// vxlan driver rewrites its destination in place.
    #[tokio::test]
    async fn a_repointed_vxlan_row_replaces_itself() {
        let at = |vtep: &str| FibNeighbor {
            dst: Some(vtep.parse().unwrap()),
            vni: Some(10),
            ..self_row(VXLAN10, "aa:bb:cc:dd:ee:01")
        };
        let mut rib = Rib::new(false).unwrap();
        rib.links = tables().0;
        rib.process_fib_msg(FibMessage::NewNeighbor(at("192.0.2.2")))
            .await;
        rib.process_fib_msg(FibMessage::NewNeighbor(at("192.0.2.3")))
            .await;
        assert_eq!(rib.neighbors.len(), 1);
        let row = rib.neighbors.values().next().unwrap();
        assert_eq!(row.dst, Some("192.0.2.3".parse().unwrap()));
    }

    /// A VXLAN device in metadata mode keeps one row per source VNI for the
    /// same MAC, as for a router MAC shared by two L3 VNIs.
    #[tokio::test]
    async fn vxlan_rows_of_two_source_vnis_are_apart() {
        let in_vni = |vni| FibNeighbor {
            dst: Some("192.0.2.2".parse().unwrap()),
            src_vni: Some(vni),
            ..self_row(VXLAN10, "aa:bb:cc:dd:ee:01")
        };
        let mut rib = Rib::new(false).unwrap();
        rib.links = tables().0;
        for vni in [10, 20] {
            rib.process_fib_msg(FibMessage::NewNeighbor(in_vni(vni)))
                .await;
        }
        assert_eq!(rib.neighbors.len(), 2);
        rib.process_fib_msg(FibMessage::DelNeighbor(in_vni(10)))
            .await;
        let left: Vec<_> = rib.neighbors.values().map(|row| row.src_vni).collect();
        assert_eq!(left, [Some(20)]);
    }

    /// An all-zero or multicast VXLAN entry lists a destination per remote
    /// VTEP, and the kernel reports and deletes each on its own: one row
    /// each, and deleting one leaves the rest.
    #[tokio::test]
    async fn a_bum_entry_keeps_a_row_per_remote() {
        for bum in ["00:00:00:00:00:00", "01:00:5e:00:00:01"] {
            let to = |vtep: &str| FibNeighbor {
                dst: Some(vtep.parse().unwrap()),
                ..self_row(VXLAN10, bum)
            };
            let mut rib = Rib::new(false).unwrap();
            rib.links = tables().0;
            for vtep in ["192.0.2.2", "192.0.2.3"] {
                rib.process_fib_msg(FibMessage::NewNeighbor(to(vtep))).await;
            }
            assert_eq!(rib.neighbors.len(), 2, "{bum}");
            rib.process_fib_msg(FibMessage::DelNeighbor(to("192.0.2.2")))
                .await;
            let left: Vec<_> = rib.neighbors.values().map(|row| row.dst).collect();
            assert_eq!(left, [Some("192.0.2.3".parse().unwrap())], "{bum}");
            assert!(rib.local_bindings.is_empty());
        }
    }

    /// Two destinations of an entry can share the VTEP and differ only in
    /// the UDP port, the VNI or the interface towards it.
    #[tokio::test]
    async fn bum_remotes_differing_in_port_vni_or_via_are_apart() {
        let base = FibNeighbor {
            dst: Some("192.0.2.2".parse().unwrap()),
            ..self_row(VXLAN10, "00:00:00:00:00:00")
        };
        let variants = [
            base.clone(),
            FibNeighbor {
                port: Some(4790),
                ..base.clone()
            },
            FibNeighbor {
                vni: Some(20),
                ..base.clone()
            },
            FibNeighbor {
                via: Some(HOST0),
                ..base.clone()
            },
        ];
        let mut rib = Rib::new(false).unwrap();
        rib.links = tables().0;
        for row in &variants {
            rib.process_fib_msg(FibMessage::NewNeighbor(row.clone()))
                .await;
        }
        assert_eq!(rib.neighbors.len(), 4);
        rib.process_fib_msg(FibMessage::DelNeighbor(variants[1].clone()))
            .await;
        let left: Vec<_> = rib
            .neighbors
            .values()
            .map(|row| (row.port, row.vni, row.via))
            .collect();
        assert_eq!(
            left,
            [
                (None, None, None),
                (None, None, Some(HOST0)),
                (None, Some(20), None)
            ]
        );
    }

    /// A change of an entry's state or flags is reported against one of
    /// its destinations only, but holds for all of them; `NTF_OFFLOADED`
    /// is per destination and stays with its row.
    #[tokio::test]
    async fn a_bum_entry_change_reaches_every_remote() {
        let to = |vtep: &str| FibNeighbor {
            dst: Some(vtep.parse().unwrap()),
            ..self_row(VXLAN10, "00:00:00:00:00:00")
        };
        let mut rib = Rib::new(false).unwrap();
        rib.links = tables().0;
        rib.process_fib_msg(FibMessage::NewNeighbor(to("192.0.2.2")))
            .await;
        let offloaded = FibNeighbor {
            flags: NeighbourFlags::Own | NeighbourFlags::ExtLearned | NeighbourFlags::Offloaded,
            ..to("192.0.2.3")
        };
        rib.process_fib_msg(FibMessage::NewNeighbor(offloaded))
            .await;
        let changed = FibNeighbor {
            state: NeighbourState::Noarp,
            flags: NeighbourFlags::Own,
            ..to("192.0.2.2")
        };
        rib.process_fib_msg(FibMessage::NewNeighbor(changed)).await;
        let rows: Vec<_> = rib
            .neighbors
            .values()
            .map(|row| (row.state, row.flags))
            .collect();
        assert_eq!(
            rows,
            [
                (NeighbourState::Noarp, NeighbourFlags::Own),
                (
                    NeighbourState::Noarp,
                    NeighbourFlags::Own | NeighbourFlags::Offloaded
                ),
            ]
        );
    }

    /// The bridge's own report of a `self` add on itself is a row of its
    /// FDB, not a station: it backs no binding, and the generic copy that
    /// follows adds no row.
    #[tokio::test]
    async fn the_bridge_device_row_is_a_bridge_row() {
        let mut rib = Rib::new(false).unwrap();
        rib.links = tables().0;
        let own = row(BR10, "02:00:00:00:fe:01", None, NeighbourState::Permanent);
        rib.process_fib_msg(FibMessage::NewNeighbor(own.clone()))
            .await;
        rib.process_fib_msg(FibMessage::NewNeighbor(generic_copy(
            BR10,
            "02:00:00:00:fe:01",
        )))
        .await;
        assert_eq!(rib.neighbors.len(), 1);
        assert!(rib.neighbors.contains_key(&NeighborKey::Bridge {
            bridge: BR10,
            mac: mac("02:00:00:00:fe:01"),
            vlan: None,
        }));
        assert!(rib.local_bindings.is_empty());
    }

    /// Reconciling a MAC re-programs the kernel only when the winning
    /// binding changed: withdrawing one of several equal remote routes
    /// leaves the installed state alone.
    #[tokio::test]
    async fn evpn_unchanged_winner_is_not_reprogrammed() {
        let mut rib = Rib::new(false).unwrap();
        let entry = MacEntry::new(
            Some(MacDest::Vxlan {
                vtep: "192.0.2.1".parse().unwrap(),
            }),
            None,
            0,
            3,
        );
        let mut same = entry.clone();
        assert!(same.programs_as(&entry));
        same.seq = 4;
        assert!(!same.programs_as(&entry), "a newer route retakes the row");
        let mut moved = entry.clone();
        moved.dests = [MacDest::Vxlan {
            vtep: "192.0.2.2".parse().unwrap(),
        }]
        .into_iter()
        .collect();
        assert!(!moved.programs_as(&entry));
        let mac = mac("aa:bb:cc:dd:ee:01");
        rib.mac_table.insert((10, mac), entry.clone());
        assert!(!rib.mac_reprogram(10, mac, Some(entry.clone())).await);
        assert!(rib.mac_reprogram(10, mac, Some(moved)).await);
        assert!(rib.mac_reprogram(10, mac, None).await, "a new MAC");
    }

    /// When the kernel deletes the local row that had displaced a remote
    /// MAC's (the host left this node), the bridge has no row for it, and
    /// the next reprogram installs the remote one even though its binding
    /// is unchanged. A duplicate address released by `clear` is re-run
    /// unchanged: the unchanged check skipped it, and the MAC flooded.
    #[tokio::test]
    async fn a_row_the_kernel_lost_is_reprogrammed_unchanged() {
        let mut rib = Rib::new(false).unwrap();
        rib.links = tables().0;
        let mac = mac("aa:bb:cc:dd:ee:01");
        let entry = MacEntry::new(
            Some(MacDest::Vxlan {
                vtep: "192.0.2.1".parse().unwrap(),
            }),
            None,
            0,
            3,
        );
        rib.mac_table.insert((10, mac), entry.clone());
        let local = row(HOST0, "aa:bb:cc:dd:ee:01", None, NeighbourState::Reachable);
        rib.process_fib_msg(FibMessage::NewNeighbor(local.clone()))
            .await;
        assert!(
            !rib.mac_table[&(10, mac)].kernel_row_lost,
            "displaced, not lost: a reprogram must not move it back"
        );
        rib.process_fib_msg(FibMessage::DelNeighbor(local)).await;
        let previous = rib.mac_table[&(10, mac)].clone();
        assert!(previous.kernel_row_lost);
        assert!(rib.mac_reprogram(10, mac, Some(previous)).await);
    }

    #[tokio::test]
    async fn evpn_remote_bindings_have_independent_lifetimes() {
        use crate::rib::evpn::{MacRoute, MacRouteKey};
        let mut rib = Rib::new(false).unwrap();
        let mac = mac("aa:bb:cc:dd:ee:01");
        let rd = "65000:10".parse().unwrap();
        let ips = [
            None,
            Some("10.10.0.101".parse().unwrap()),
            Some("2001:db8:10::101".parse().unwrap()),
        ];
        for ip in ips {
            rib.process_msg(
                Message::EvpnMacAdd(MacRoute {
                    key: MacRouteKey::new(rd, 10, mac, ip),
                    tunnel_endpoint: Some("192.0.2.1".parse().unwrap()),
                    flags: 0,
                    seq: 0,
                    esi: None,
                    srv6_sid: None,
                    mpls_label: None,
                    local_port: None,
                }),
                RT_TABLE_MAIN,
            )
            .await;
        }
        assert_eq!(rib.evpn_mac_routes.len(), 3);
        for (remaining, ip) in [(2, ips[1]), (1, ips[0]), (0, ips[2])] {
            rib.process_msg(
                Message::EvpnMacDel(MacRouteKey::new(rd, 10, mac, ip)),
                RT_TABLE_MAIN,
            )
            .await;
            assert_eq!(rib.evpn_mac_routes.len(), remaining);
            assert_eq!(rib.mac_table.contains_key(&(10, mac)), remaining != 0);
        }
        assert!(rib.evpn_ip_refs.is_empty());
    }

    fn evpn_route(rd: &str, vtep: &str, ip: Option<&str>, flags: u8, seq: u32) -> Message {
        use crate::rib::evpn::{MacRoute, MacRouteKey};
        Message::EvpnMacAdd(MacRoute {
            key: MacRouteKey::new(
                rd.parse().unwrap(),
                10,
                mac("aa:bb:cc:dd:ee:01"),
                ip.map(|ip| ip.parse().unwrap()),
            ),
            tunnel_endpoint: Some(vtep.parse().unwrap()),
            flags,
            seq,
            esi: None,
            srv6_sid: None,
            mpls_label: None,
            local_port: None,
        })
    }

    /// The installed destination of the MAC `evpn_route` advertises, and
    /// whether it is sticky.
    fn evpn_installed(rib: &Rib) -> (Option<MacDest>, bool) {
        let entry = &rib.mac_table[&(10, mac("aa:bb:cc:dd:ee:01"))];
        (entry.installed_dest(), entry.is_sticky())
    }

    fn vxlan(vtep: &str) -> Option<MacDest> {
        Some(MacDest::Vxlan {
            vtep: vtep.parse().unwrap(),
        })
    }

    /// FRR flags only the MAC-only route of a sticky MAC; its MAC+IP route
    /// carries no MAC Mobility community. The MAC stays sticky whichever
    /// arrives first, and when the MAC+IP route carries the higher sequence
    /// number (an IP that moved onto the sticky MAC).
    #[tokio::test]
    async fn evpn_sticky_survives_a_macip_route_without_it() {
        use crate::rib::evpn::MAC_FLAG_STICKY;
        let mac_only = || evpn_route("65000:10", "192.0.2.1", None, MAC_FLAG_STICKY, 0);
        for seq in [0, 4] {
            let mac_ip = || evpn_route("65000:10", "192.0.2.1", Some("10.10.0.101"), 0, seq);
            for routes in [[mac_only(), mac_ip()], [mac_ip(), mac_only()]] {
                let mut rib = Rib::new(false).unwrap();
                for route in routes {
                    rib.process_msg(route, RT_TABLE_MAIN).await;
                }
                assert_eq!(
                    evpn_installed(&rib),
                    (vxlan("192.0.2.1"), true),
                    "the MAC must stay sticky"
                );
            }
        }
    }

    /// RFC 7432 §15.2: a sticky MAC, advertised with sequence number zero,
    /// wins over a higher-numbered route from another PE, whichever arrives
    /// first. Once it is withdrawn, the other PE's route is installed, and
    /// is not sticky.
    #[tokio::test]
    async fn evpn_sticky_wins_over_a_higher_sequence_number() {
        use crate::rib::evpn::{MAC_FLAG_STICKY, MacRouteKey};
        let sticky = || evpn_route("65000:10", "192.0.2.1", None, MAC_FLAG_STICKY, 0);
        let moved = || evpn_route("65000:20", "192.0.2.2", None, 0, 5);
        for routes in [[sticky(), moved()], [moved(), sticky()]] {
            let mut rib = Rib::new(false).unwrap();
            for route in routes {
                rib.process_msg(route, RT_TABLE_MAIN).await;
            }
            assert_eq!(evpn_installed(&rib), (vxlan("192.0.2.1"), true));
            rib.process_msg(
                Message::EvpnMacDel(MacRouteKey::new(
                    "65000:10".parse().unwrap(),
                    10,
                    mac("aa:bb:cc:dd:ee:01"),
                    None,
                )),
                RT_TABLE_MAIN,
            )
            .await;
            assert_eq!(evpn_installed(&rib), (vxlan("192.0.2.2"), false));
        }
    }

    /// A remote sticky MAC's bridge entry has no NTF_EXT_LEARNED, so its
    /// echo arrives like a local row. It sits on the VXLAN port, and a row
    /// there is never a local station: it takes a local row's binding away
    /// as an extern-learned install does, and does not become a local
    /// binding itself, which BGP would advertise with this node as next
    /// hop.
    #[tokio::test]
    async fn evpn_sticky_remote_row_echo_is_not_local() {
        let mut rib = Rib::new(false).unwrap();
        rib.links = tables().0;
        let mac = mac("aa:bb:cc:dd:ee:01");
        let local = row(HOST0, "aa:bb:cc:dd:ee:01", None, NeighbourState::Reachable);
        rib.process_fib_msg(FibMessage::NewNeighbor(local)).await;
        assert!(rib.local_bindings.contains_key(&(mac, 10, None)));
        assert!(!rib.vxlan_fdb_row_sticky(10, mac));
        let sticky = FibNeighbor {
            flags: NeighbourFlags::Sticky,
            ..row(VXLAN10, "aa:bb:cc:dd:ee:01", None, NeighbourState::Noarp)
        };
        rib.process_fib_msg(FibMessage::NewNeighbor(sticky)).await;
        assert!(rib.local_bindings.is_empty());
        assert!(rib.vxlan_fdb_row_sticky(10, mac));
    }

    /// The generic copy of a `self` FDB add: no VTEP, no VNI, `NTF_SELF`
    /// only.
    fn generic_copy(ifindex: u32, mac: &str) -> FibNeighbor {
        FibNeighbor {
            flags: NeighbourFlags::Own,
            generic: true,
            ..self_row(ifindex, mac)
        }
    }

    /// The vxlan driver's report of a remote MAC `mac_add` installed.
    fn vxlan_report(mac: &str) -> FibNeighbor {
        FibNeighbor {
            flags: NeighbourFlags::Own | NeighbourFlags::ExtLearned | NeighbourFlags::Sticky,
            dst: Some("192.0.2.2".parse().unwrap()),
            vni: Some(10),
            ..self_row(VXLAN10, mac)
        }
    }

    /// A generic FDB row is never cached, whether it follows the driver's
    /// report of the same `self` add or comes first, so the MAC stays
    /// remote with the reported VTEP, VNI and flags.
    #[tokio::test]
    async fn a_generic_fdb_row_is_never_cached() {
        let mac = mac("aa:bb:cc:dd:ee:01");
        let report = vxlan_report("aa:bb:cc:dd:ee:01");
        let copy = generic_copy(VXLAN10, "aa:bb:cc:dd:ee:01");
        let key = neighbor_key(&report).unwrap();
        for copy_first in [false, true] {
            let mut rib = Rib::new(false).unwrap();
            rib.links = tables().0;
            let order = if copy_first {
                [copy.clone(), report.clone()]
            } else {
                [report.clone(), copy.clone()]
            };
            for nbr in order {
                rib.process_fib_msg(FibMessage::NewNeighbor(nbr)).await;
            }
            assert_eq!(rib.neighbors.len(), 1, "{copy_first}");
            let cached = &rib.neighbors[&key];
            assert_eq!((cached.dst, cached.vni), (report.dst, Some(10)));
            assert_eq!(cached.flags, report.flags);
            assert!(!rib.local_neighbors.contains_key(&mac));
        }
        let mut rib = Rib::new(false).unwrap();
        rib.links = tables().0;
        rib.process_fib_msg(FibMessage::NewNeighbor(copy)).await;
        assert!(rib.neighbors.is_empty());
    }

    /// The generic copy of a `self` delete, or of a delete on another
    /// device, removes nothing: only the driver's own report does.
    #[tokio::test]
    async fn a_generic_fdb_delete_leaves_the_reported_row() {
        let report = vxlan_report("aa:bb:cc:dd:ee:01");
        let key = neighbor_key(&report).unwrap();
        let mut rib = Rib::new(false).unwrap();
        rib.links = tables().0;
        rib.process_fib_msg(FibMessage::NewNeighbor(report.clone()))
            .await;
        rib.process_fib_msg(FibMessage::DelNeighbor(generic_copy(
            VXLAN10,
            "aa:bb:cc:dd:ee:01",
        )))
        .await;
        assert!(rib.neighbors.contains_key(&key));
        rib.process_fib_msg(FibMessage::DelNeighbor(report)).await;
        assert!(rib.neighbors.is_empty());
    }

    /// A row of the VXLAN device's own FDB that no controller installed,
    /// as an operator's `bridge fdb add ... self` of a remote MAC, maps the
    /// MAC to a VTEP: it is cached, but never indexed as a local row nor
    /// made a binding.
    #[tokio::test]
    async fn a_device_row_is_never_a_local_row() {
        let mac = mac("aa:bb:cc:dd:ee:01");
        let operator = FibNeighbor {
            flags: NeighbourFlags::Own,
            state: NeighbourState::Noarp,
            ..vxlan_report("aa:bb:cc:dd:ee:01")
        };
        let key = neighbor_key(&operator).unwrap();
        let mut rib = Rib::new(false).unwrap();
        rib.links = tables().0;
        rib.process_fib_msg(FibMessage::NewNeighbor(operator.clone()))
            .await;
        assert!(rib.neighbors.contains_key(&key));
        assert!(!rib.local_neighbors.contains_key(&mac));
        assert!(rib.local_bindings.is_empty());
        rib.process_fib_msg(FibMessage::DelNeighbor(operator)).await;
        assert!(rib.neighbors.is_empty());
    }

    /// A station's bridge comes from the row's `NDA_MASTER`, never from
    /// the port's master: a row without it is not the bridge's.
    #[tokio::test]
    async fn the_bridge_comes_from_nda_master_only() {
        let mut rib = Rib::new(false).unwrap();
        rib.links = tables().0;
        let station = row(HOST0, "aa:bb:cc:dd:ee:01", None, NeighbourState::Noarp);
        let entry = fdb_entry_from_neighbor(&rib, &station).unwrap();
        assert_eq!(entry.bridge_ifindex, BR10);
        let unnamed = FibNeighbor {
            master: None,
            ..station
        };
        assert!(fdb_entry_from_neighbor(&rib, &unnamed).is_none());
    }

    /// A port without a VLAN lists a station's MAC in its unicast address
    /// list, which the kernel dumps as a generic `self` row and never
    /// reports deleted. The station's sticky static bridge row alone backs
    /// the binding: it stays sticky in either dump order, and goes when
    /// that row is deleted.
    #[tokio::test]
    async fn a_nic_address_list_row_backs_no_binding() {
        let mac = mac("aa:bb:cc:dd:ee:01");
        let station = FibNeighbor {
            flags: NeighbourFlags::Sticky,
            ..row(HOST0, "aa:bb:cc:dd:ee:01", None, NeighbourState::Noarp)
        };
        let listed = FibNeighbor {
            state: NeighbourState::Permanent,
            ..generic_copy(HOST0, "aa:bb:cc:dd:ee:01")
        };
        for listed_first in [false, true] {
            let mut rib = Rib::new(false).unwrap();
            rib.links = tables().0;
            let order = if listed_first {
                [listed.clone(), station.clone()]
            } else {
                [station.clone(), listed.clone()]
            };
            for nbr in order {
                rib.process_fib_msg(FibMessage::NewNeighbor(nbr)).await;
            }
            let binding = &rib.local_bindings[&(mac, 10, None)];
            assert_ne!(
                binding.flags & NeighbourFlags::Sticky.bits(),
                0,
                "{listed_first}"
            );
            rib.process_fib_msg(FibMessage::DelNeighbor(station.clone()))
                .await;
            assert!(rib.local_bindings.is_empty(), "{listed_first}");
        }
    }

    /// With no VLAN on the VXLAN port, the bridge's row for a remote MAC
    /// and the port's own row differ only in `NTF_SELF`. The cache keeps
    /// both, in the order the kernel reports an install: the bridge's
    /// sticky row survives the port's row and its generic copy, and
    /// deleting the port's row leaves the bridge's.
    #[tokio::test]
    async fn a_bridge_row_and_a_self_row_are_cached_apart() {
        let mac = mac("aa:bb:cc:dd:ee:01");
        let bridge = FibNeighbor {
            flags: NeighbourFlags::Controller | NeighbourFlags::Sticky,
            ..row(VXLAN10, "aa:bb:cc:dd:ee:01", None, NeighbourState::Noarp)
        };
        let port = FibNeighbor {
            dst: Some("192.0.2.2".parse().unwrap()),
            vni: Some(10),
            ..self_row(VXLAN10, "aa:bb:cc:dd:ee:01")
        };
        let copy = FibNeighbor {
            flags: NeighbourFlags::Own,
            generic: true,
            ..self_row(VXLAN10, "aa:bb:cc:dd:ee:01")
        };
        let mut rib = Rib::new(false).unwrap();
        rib.links = tables().0;
        for nbr in [bridge.clone(), port.clone(), copy] {
            rib.process_fib_msg(FibMessage::NewNeighbor(nbr)).await;
        }
        let bridge_key = neighbor_key(&bridge).unwrap();
        let port_key = neighbor_key(&port).unwrap();
        assert_eq!(rib.neighbors[&bridge_key].flags, bridge.flags);
        assert_eq!(rib.neighbors[&port_key].dst, port.dst);
        assert!(rib.vxlan_fdb_row_sticky(10, mac));

        rib.process_fib_msg(FibMessage::DelNeighbor(port)).await;
        assert!(!rib.neighbors.contains_key(&port_key));
        assert!(rib.vxlan_fdb_row_sticky(10, mac));
        rib.process_fib_msg(FibMessage::DelNeighbor(bridge)).await;
        assert!(!rib.neighbors.contains_key(&bridge_key));
    }

    /// A `sticky` mark on the VXLAN self entry, as an earlier run left it,
    /// does not count: the kernel never clears it, and only the bridge
    /// master entry pins the MAC. Counting it would take the master entry
    /// out on every reinstall of a MAC that is no longer sticky. The master
    /// entry has VLAN 1 on a single VXLAN device and none on a port without
    /// a VLAN.
    #[tokio::test]
    async fn a_sticky_self_entry_does_not_make_the_mac_sticky() {
        let mac = mac("aa:bb:cc:dd:ee:01");
        for vlan in [Some(1), None] {
            let mut rib = Rib::new(false).unwrap();
            rib.links = tables().0;
            let stale = FibNeighbor {
                flags: NeighbourFlags::Own | NeighbourFlags::ExtLearned | NeighbourFlags::Sticky,
                dst: Some("192.0.2.2".parse().unwrap()),
                vni: Some(10),
                ..self_row(VXLAN10, "aa:bb:cc:dd:ee:01")
            };
            let master = FibNeighbor {
                flags: NeighbourFlags::Controller | NeighbourFlags::ExtLearned,
                ..row(
                    VXLAN10,
                    "aa:bb:cc:dd:ee:01",
                    vlan,
                    NeighbourState::Reachable,
                )
            };
            rib.process_fib_msg(FibMessage::NewNeighbor(master.clone()))
                .await;
            rib.process_fib_msg(FibMessage::NewNeighbor(stale)).await;
            assert!(!rib.vxlan_fdb_row_sticky(10, mac), "{vlan:?}");

            let pinned = FibNeighbor {
                flags: NeighbourFlags::Controller | NeighbourFlags::Sticky,
                state: NeighbourState::Noarp,
                ..master
            };
            rib.process_fib_msg(FibMessage::NewNeighbor(pinned)).await;
            assert!(rib.vxlan_fdb_row_sticky(10, mac), "{vlan:?}");
        }
    }

    /// A sticky row of the MAC behind a local port is not the one an
    /// install pins: it does not make the installed MAC sticky.
    #[tokio::test]
    async fn a_sticky_row_on_a_local_port_does_not_make_the_mac_sticky() {
        let mut rib = Rib::new(false).unwrap();
        rib.links = tables().0;
        let parked = FibNeighbor {
            flags: NeighbourFlags::Sticky,
            ..row(HOST0, "aa:bb:cc:dd:ee:01", None, NeighbourState::Noarp)
        };
        rib.process_fib_msg(FibMessage::NewNeighbor(parked)).await;
        assert!(!rib.vxlan_fdb_row_sticky(10, mac("aa:bb:cc:dd:ee:01")));
    }

    /// One PE's sticky flag does not make another PE's route for the same
    /// MAC sticky, even under the same RD: an operator may configure one RD
    /// on every PE.
    #[tokio::test]
    async fn evpn_sticky_does_not_spread_across_originators() {
        use crate::rib::evpn::MAC_FLAG_STICKY;
        let sticky = || evpn_route("65000:10", "192.0.2.1", None, MAC_FLAG_STICKY, 0);
        let other = || evpn_route("65000:10", "192.0.2.2", Some("10.10.0.101"), 0, 0);
        for routes in [[sticky(), other()], [other(), sticky()]] {
            let mut rib = Rib::new(false).unwrap();
            for route in routes {
                rib.process_msg(route, RT_TABLE_MAIN).await;
            }
            assert_eq!(evpn_installed(&rib), (vxlan("192.0.2.1"), true));
        }
    }

    #[tokio::test]
    async fn evpn_ip_bound_to_two_macs_tracks_each_binding() {
        use crate::rib::evpn::{MacRoute, MacRouteKey};
        let mut rib = Rib::new(false).unwrap();
        let rd = "65000:10".parse().unwrap();
        let ip: IpAddr = "10.10.0.101".parse().unwrap();
        let (m1, m2) = (mac("aa:bb:cc:dd:ee:01"), mac("aa:bb:cc:dd:ee:02"));
        for (mac, seq) in [(m2, 0), (m1, 1)] {
            rib.process_msg(
                Message::EvpnMacAdd(MacRoute {
                    key: MacRouteKey::new(rd, 10, mac, Some(ip)),
                    tunnel_endpoint: Some("192.0.2.1".parse().unwrap()),
                    flags: 0,
                    seq,
                    esi: None,
                    srv6_sid: None,
                    mpls_label: None,
                    local_port: None,
                }),
                RT_TABLE_MAIN,
            )
            .await;
        }
        assert_eq!(rib.evpn_ip_refs[&(10, ip)].len(), 2);
        // Withdrawing the newer binding leaves the IP owned by the other
        // MAC, not dangling on the withdrawn one.
        rib.process_msg(
            Message::EvpnMacDel(MacRouteKey::new(rd, 10, m1, Some(ip))),
            RT_TABLE_MAIN,
        )
        .await;
        let owners: Vec<_> = rib.evpn_ip_refs[&(10, ip)].iter().map(|k| k.mac).collect();
        assert_eq!(owners, vec![m2]);
        rib.process_msg(
            Message::EvpnMacDel(MacRouteKey::new(rd, 10, m2, Some(ip))),
            RT_TABLE_MAIN,
        )
        .await;
        assert!(rib.evpn_ip_refs.is_empty());
    }

    #[tokio::test]
    async fn evpn_kernel_routes_survive_startup_before_vrf_adoption() {
        let mut rib = Rib::new(false).unwrap();
        let mut vrf = link(9, "tenant100", None, None);
        vrf.vrf_table = Some(100);
        rib.links.insert(9, vrf);
        for prefix in ["10.20.0.0/24", "2001:db8:20::/64"] {
            let prefix: IpNet = prefix.parse().unwrap();
            let mut entry = RibEntry::new(RibType::Kernel);
            entry.nexthop = Nexthop::blackhole(1000);
            entry.metric = 1000;
            entry.set_valid(true);
            let route = crate::fib::FibRoute {
                prefix,
                entry,
                kernel_protocol: None,
                legacy_static: false,
                table_id: 100,
            };
            rib.process_fib_msg(FibMessage::NewRoute(crate::fib::FibRoute {
                prefix: route.prefix,
                entry: route.entry.clone(),
                kernel_protocol: route.kernel_protocol,
                legacy_static: route.legacy_static,
                table_id: route.table_id,
            }))
            .await;
            let table = rib.vrf_tables.get(&100).unwrap();
            match prefix {
                IpNet::V4(p) => assert!(table.table.get(&p).is_some()),
                IpNet::V6(p) => assert!(table.table_v6.get(&p).is_some()),
            }
            rib.process_fib_msg(FibMessage::DelRoute(route)).await;
            let table = rib.vrf_tables.get(&100).unwrap();
            match prefix {
                IpNet::V4(p) => {
                    assert!(table.table.get(&p).is_none_or(|entries| entries.is_empty()))
                }
                IpNet::V6(p) => {
                    assert!(
                        table
                            .table_v6
                            .get(&p)
                            .is_none_or(|entries| entries.is_empty())
                    )
                }
            }
        }
    }

    fn link(index: u32, name: &str, master: Option<u32>, vni: Option<u32>) -> Link {
        Link {
            index,
            name: name.to_string(),
            mtu: 1500,
            original_mtu: 1500,
            metric: 1,
            flags: Default::default(),
            link_type: crate::rib::LinkType::Ethernet,
            label: false,
            mac: None,
            addr4: Vec::new(),
            addr6: Vec::new(),
            master,
            vni,
            vrf_table: None,
            bridge: vni.is_none() && master.is_none(),
            has_port: false,
            vxlan_local: None,
            vxlan_metadata: None,
            parent: None,
            vlan_id: None,
            mtu_error: None,
        }
    }

    fn row(ifindex: u32, mac: &str, vlan: Option<u16>, state: NeighbourState) -> FibNeighbor {
        FibNeighbor {
            family: AddressFamily::Bridge,
            ifindex,
            state,
            lladdr: Some(MacAddr::from_str(mac).unwrap()),
            vlan,
            master: Some(BR10),
            ..Default::default()
        }
    }

    /// The VXLAN device's own FDB row for a remote MAC, as `mac_add`
    /// installs it: `NTF_SELF | NTF_EXT_LEARNED`, permanent, no master.
    fn self_row(ifindex: u32, mac: &str) -> FibNeighbor {
        FibNeighbor {
            family: AddressFamily::Bridge,
            ifindex,
            state: NeighbourState::Permanent,
            flags: NeighbourFlags::Own | NeighbourFlags::ExtLearned,
            lladdr: Some(MacAddr::from_str(mac).unwrap()),
            ..Default::default()
        }
    }

    fn mac(s: &str) -> MacAddr {
        MacAddr::from_str(s).unwrap()
    }

    /// Two bridge domains: br10/vxlan10 (VNI 10) with an access port, and
    /// br20/vxlan20 (VNI 20). br10 owns fe:01, host0 owns 0a:01, and a
    /// station aa:..:01 is parked on host0 by hand.
    fn tables() -> (BTreeMap<u32, Link>, BTreeMap<NeighborKey, FibNeighbor>) {
        let links: BTreeMap<u32, Link> = [
            link(BR10, "br10", None, None),
            link(VXLAN10, "vxlan10", Some(BR10), Some(10)),
            link(HOST0, "host0", Some(BR10), None),
            link(BR20, "br20", None, None),
            link(VXLAN20, "vxlan20", Some(BR20), Some(20)),
        ]
        .into_iter()
        .map(|l| (l.index, l))
        .collect();
        let rows = [
            row(BR10, "02:00:00:00:fe:01", None, NeighbourState::Permanent),
            row(
                BR10,
                "02:00:00:00:fe:01",
                Some(1),
                NeighbourState::Permanent,
            ),
            row(
                HOST0,
                "02:00:00:00:0a:01",
                Some(1),
                NeighbourState::Permanent,
            ),
            row(HOST0, "aa:bb:cc:dd:ee:01", None, NeighbourState::Noarp),
            row(HOST0, "aa:bb:cc:dd:ee:02", None, NeighbourState::Reachable),
            self_row(VXLAN10, "aa:bb:cc:dd:ee:03"),
        ];
        let neighbors = rows
            .into_iter()
            .map(|nbr| (neighbor_key(&nbr).unwrap(), nbr))
            .collect();
        (links, neighbors)
    }

    #[test]
    fn only_permanent_rows_are_local_devices() {
        let local = |state| is_local_device_row(&row(HOST0, "02:00:00:00:0a:01", None, state));
        assert!(local(NeighbourState::Permanent), "the kernel's own rows");
        assert!(
            !local(NeighbourState::Noarp),
            "`bridge fdb add ... static` is a station"
        );
        assert!(!local(NeighbourState::Reachable), "a data-plane learn");
        assert!(
            !local(NeighbourState::Stale),
            "an aged learn is still a station"
        );
        assert!(!local(NeighbourState::None));
    }

    #[test]
    fn bridge_and_port_addresses_are_local_in_their_domain() {
        let (links, neighbors) = tables();
        assert_eq!(
            local_device_mac_bridge(&links, &neighbors, 10, mac("02:00:00:00:fe:01")),
            Some(BR10),
            "the bridge's own (SVI) address"
        );
        assert_eq!(
            local_device_mac_bridge(&links, &neighbors, 10, mac("02:00:00:00:0a:01")),
            Some(BR10),
            "an enslaved port's own address, found through the tagged row"
        );
    }

    #[test]
    fn stations_are_not_local() {
        let (links, neighbors) = tables();
        assert_eq!(
            local_device_mac_bridge(&links, &neighbors, 10, mac("aa:bb:cc:dd:ee:01")),
            None,
            "a static row is a host the operator parked"
        );
        assert_eq!(
            local_device_mac_bridge(&links, &neighbors, 10, mac("aa:bb:cc:dd:ee:02")),
            None,
            "a learned row"
        );
        assert_eq!(
            local_device_mac_bridge(&links, &neighbors, 10, mac("11:22:33:44:55:66")),
            None,
            "an address with no row at all"
        );
        assert_eq!(
            local_device_mac_bridge(&links, &neighbors, 10, mac("aa:bb:cc:dd:ee:03")),
            None,
            "a remote MAC we programmed onto the VXLAN port stays remote"
        );
    }

    #[test]
    fn locality_is_per_bridge_domain() {
        let (links, neighbors) = tables();
        assert_eq!(
            local_device_mac_bridge(&links, &neighbors, 20, mac("02:00:00:00:fe:01")),
            None,
            "br10's address is a valid remote station in br20's domain"
        );
        assert_eq!(
            local_device_mac_bridge(&links, &neighbors, 30, mac("02:00:00:00:fe:01")),
            None,
            "a VNI with no local bridge has no local addresses"
        );
    }
}

#[cfg(test)]
mod cradle_endpoint_tests {
    use super::cradle_effective_endpoint;

    #[test]
    fn disabled_without_override_is_none() {
        assert_eq!(cradle_effective_endpoint(false, None), None);
    }

    #[test]
    fn enabled_without_override_uses_default() {
        assert_eq!(
            cradle_effective_endpoint(true, None).as_deref(),
            Some("unix:cradle/grpc"),
        );
    }

    #[test]
    fn override_wins_when_enabled() {
        assert_eq!(
            cradle_effective_endpoint(true, Some("unix:/tmp/c.sock")).as_deref(),
            Some("unix:/tmp/c.sock"),
        );
    }

    #[test]
    fn override_alone_does_not_enable_tee() {
        // `system cradle grpc-endpoint` without `system cradle enabled` is inert.
        assert_eq!(
            cradle_effective_endpoint(false, Some("127.0.0.1:50151")),
            None
        );
    }
}

#[cfg(test)]
mod ttl_model_tests {
    use super::TtlModel;

    #[test]
    fn from_yang_maps_both_models() {
        assert_eq!(TtlModel::from_yang("pipe"), Some(TtlModel::Pipe));
        assert_eq!(TtlModel::from_yang("uniform"), Some(TtlModel::Uniform));
        assert_eq!(TtlModel::from_yang("bogus"), None);
    }

    #[test]
    fn default_is_pipe() {
        // Must mirror the YANG `default "pipe"` and preserve prior behavior.
        assert_eq!(TtlModel::default(), TtlModel::Pipe);
    }

    #[test]
    fn is_pipe_reflects_the_model() {
        // pipe -> mpls_pipe_ttl=true / ttl_uniform=false at the tee;
        // uniform -> the inverse.
        assert!(TtlModel::Pipe.is_pipe());
        assert!(!TtlModel::Uniform.is_pipe());
    }
}

/// `MacEntry`'s coexist-vs-replace rule (RFC 7432 §7.7 / §8.4). Pure over
/// the entry so the decision is testable without a live `Rib` — it is the
/// whole of MAC multihoming state, and it used to be an unconditional
/// overwrite buried in an async method.
#[cfg(test)]
mod mac_entry_tests {
    use super::*;

    const ESI_A: [u8; 10] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99];
    const ESI_B: [u8; 10] = [0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02, 0x03];

    fn sid(s: &str) -> MacDest {
        MacDest::Srv6 {
            sid: s.parse().unwrap(),
        }
    }

    fn vtep(s: &str) -> MacDest {
        MacDest::Vxlan {
            vtep: s.parse().unwrap(),
        }
    }

    /// The case the whole change exists for: two PEs on one segment are
    /// both valid, so the second advertisement joins the first.
    #[test]
    fn same_segment_advertisements_coexist() {
        let mut e = MacEntry::new(Some(sid("fcbb:bbbb:1:e000::")), Some(ESI_A), 0, 0);
        assert!(e.absorb(Some(sid("fcbb:bbbb:2:e000::")), Some(ESI_A), 0, 0));
        assert_eq!(e.dests.len(), 2);
        assert_eq!(e.esi, Some(ESI_A));
    }

    /// A different segment is a move, not multihoming — the old
    /// destination must not linger and draw traffic to a PE the MAC left.
    #[test]
    fn different_segment_replaces_rather_than_joins() {
        let mut e = MacEntry::new(Some(sid("fcbb:bbbb:1:e000::")), Some(ESI_A), 0, 0);
        assert!(e.absorb(Some(sid("fcbb:bbbb:2:e000::")), Some(ESI_B), 0, 1));
        assert_eq!(e.dests.len(), 1);
        assert_eq!(e.installed_dest(), Some(sid("fcbb:bbbb:2:e000::")));
        assert_eq!(e.esi, Some(ESI_B));
    }

    /// Two single-homed advertisements are a move however often they
    /// repeat: with no segment there is nothing to be multihomed to.
    #[test]
    fn single_homed_never_coexists() {
        let mut e = MacEntry::new(Some(vtep("10.0.0.1")), None, 0, 0);
        assert!(e.absorb(Some(vtep("10.0.0.2")), None, 0, 1));
        assert_eq!(e.dests.len(), 1);
        assert_eq!(e.installed_dest(), Some(vtep("10.0.0.2")));
    }

    /// The all-zero ESI is "no segment". Two unrelated single-homed MACs
    /// both carrying it must not read as segment mates.
    #[test]
    fn zero_esi_is_not_a_segment() {
        let mut e = MacEntry::new(Some(vtep("10.0.0.1")), Some([0u8; 10]), 0, 0);
        assert_eq!(e.esi, None);
        assert!(e.absorb(Some(vtep("10.0.0.2")), Some([0u8; 10]), 0, 1));
        assert_eq!(e.dests.len(), 1, "zero ESI must not make these coexist");
    }

    /// Mobility still arbitrates by sequence number when the segment
    /// changed — a late lower-seq advertisement is ignored outright.
    #[test]
    fn stale_mobility_advertisement_is_ignored() {
        let mut e = MacEntry::new(Some(vtep("10.0.0.2")), None, 0, 5);
        assert!(!e.absorb(Some(vtep("10.0.0.1")), None, 0, 4));
        assert_eq!(e.installed_dest(), Some(vtep("10.0.0.2")));
        assert_eq!(e.seq, 5);
    }

    /// Sequence numbers must NOT arbitrate between segment mates: a PE on
    /// the same segment advertising a lower seq is still a valid path, and
    /// dropping it is exactly how a multihomed MAC gets pinned to one PE.
    #[test]
    fn lower_seq_on_the_same_segment_still_coexists() {
        let mut e = MacEntry::new(Some(sid("fcbb:bbbb:1:e000::")), Some(ESI_A), 0, 5);
        assert!(e.absorb(Some(sid("fcbb:bbbb:2:e000::")), Some(ESI_A), 0, 4));
        assert_eq!(e.dests.len(), 2);
        assert_eq!(e.seq, 5, "the higher sequence number is kept");
    }

    /// Re-advertising a destination already held is a refresh, so it must
    /// not knock the entry out of its installed state and cause a
    /// pointless FIB rewrite on every BGP refresh.
    #[test]
    fn readvertising_a_held_destination_keeps_it_installed() {
        let mut e = MacEntry::new(Some(sid("fcbb:bbbb:1:e000::")), Some(ESI_A), 0, 0);
        e.installed = true;
        assert!(e.absorb(Some(sid("fcbb:bbbb:1:e000::")), Some(ESI_A), 0, 0));
        assert!(e.installed, "a duplicate must not dirty the entry");
        assert_eq!(e.dests.len(), 1, "and must not duplicate the destination");
    }

    /// A genuinely new segment mate does dirty it — the FIB has not seen
    /// the new destination.
    #[test]
    fn a_new_segment_mate_marks_the_entry_uninstalled() {
        let mut e = MacEntry::new(Some(sid("fcbb:bbbb:1:e000::")), Some(ESI_A), 0, 0);
        e.installed = true;
        assert!(e.absorb(Some(sid("fcbb:bbbb:2:e000::")), Some(ESI_A), 0, 0));
        assert!(!e.installed);
    }

    /// Selection is by order, not arrival: whichever PE advertised first,
    /// the same destination is installed. Otherwise the datapath would
    /// depend on BGP arrival order.
    #[test]
    fn installed_destination_is_arrival_order_independent() {
        let (a, b) = (sid("fcbb:bbbb:1:e000::"), sid("fcbb:bbbb:2:e000::"));
        let mut first = MacEntry::new(Some(a), Some(ESI_A), 0, 0);
        first.absorb(Some(b), Some(ESI_A), 0, 0);
        let mut second = MacEntry::new(Some(b), Some(ESI_A), 0, 0);
        second.absorb(Some(a), Some(ESI_A), 0, 0);
        assert_eq!(first.installed_dest(), second.installed_dest());
    }
}

#[cfg(test)]
mod kernel_nexthop_tests {
    use super::*;
    use crate::rib::NexthopUni;

    /// A next-hop object the kernel held at startup keeps its id: no
    /// group this run makes is given it. An earlier run's routes still
    /// forward through such objects, and `NLM_F_REPLACE` on the same id
    /// would have re-pointed them at ours. The ids below it are free.
    #[tokio::test]
    async fn a_kernel_nexthop_keeps_its_id() {
        let mut rib = Rib::new(false).expect("rib");
        let nexthop = FibNexthop {
            id: 3,
            ours: true,
            gateway: Some("192.0.2.2".parse().unwrap()),
            ifindex: Some(3),
            group: vec![],
        };
        rib.process_fib_msg(FibMessage::KernelNexthop(nexthop))
            .await;
        let gids: Vec<_> = (3..6)
            .map(|last| {
                let uni = NexthopUni {
                    addr: std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, last)),
                    ..Default::default()
                };
                rib.nmap
                    .fetch_uni(&uni, RT_TABLE_MAIN)
                    .map(|group| group.gid())
            })
            .collect();
        assert_eq!(gids, [Some(1), Some(2), Some(4)], "3 is the kernel's");
    }

    fn object(id: u32, ours: bool) -> FibNexthop {
        FibNexthop {
            id,
            ours,
            gateway: None,
            ifindex: Some(3),
            group: vec![],
        }
    }

    /// Only our own object marks a group installed. Another program's
    /// object with the same id does not: the group would never be
    /// installed, and our routes would forward through that object.
    #[tokio::test]
    async fn another_programs_object_does_not_mark_ours_installed() {
        let mut rib = Rib::new(false).expect("rib");
        let uni = NexthopUni {
            addr: "192.0.2.2".parse().unwrap(),
            ..Default::default()
        };
        let gid = rib
            .nmap
            .fetch_uni(&uni, RT_TABLE_MAIN)
            .map(|group| group.gid())
            .expect("a group");
        let installed = |rib: &Rib| rib.nmap.get(gid).is_some_and(|group| group.is_installed());
        rib.process_fib_msg(FibMessage::NewNexthop(object(gid as u32, false)))
            .await;
        assert!(!installed(&rib), "another program's");
        rib.process_fib_msg(FibMessage::NewNexthop(object(gid as u32, true)))
            .await;
        assert!(installed(&rib), "the echo of ours");
    }

    /// An object another program makes while we run keeps its id from
    /// the groups made after it.
    #[tokio::test]
    async fn another_programs_object_keeps_its_id() {
        let mut rib = Rib::new(false).expect("rib");
        rib.process_fib_msg(FibMessage::NewNexthop(object(2, false)))
            .await;
        let gids: Vec<_> = (3..6)
            .map(|last| {
                let uni = NexthopUni {
                    addr: std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, last)),
                    ..Default::default()
                };
                rib.nmap
                    .fetch_uni(&uni, RT_TABLE_MAIN)
                    .map(|group| group.gid())
            })
            .collect();
        assert_eq!(gids, [Some(1), Some(3), Some(4)], "2 is another's");
    }
}

#[cfg(test)]
mod proto_cleanup_sid_tests {
    use super::*;

    fn sid(addr: &str, proto: &str) -> Sid {
        Sid {
            addr: addr.parse().unwrap(),
            behavior: SidBehavior::EndDT6,
            context: SidContext::None,
            owner: SidOwner::new(proto, 0),
            locator: "LOC1".to_string(),
            allocation_type: crate::rib::SidAllocationType::Dynamic,
            ifindex: 0,
            nh6: None,
            structure: None,
            table_id: 0,
            segs: Vec::new(),
            flavors: 0,
        }
    }

    /// A protocol's cleanup releases the SRv6 SIDs it held, and only
    /// those. A despawned protocol's task is aborted right after its
    /// config deletes are queued, so its own `SidDel` may never go out:
    /// its SIDs stayed for good. `ospfv3`'s cleanup has no route type to
    /// walk, and releases its SIDs all the same.
    #[tokio::test]
    async fn a_protocols_cleanup_releases_its_sids() {
        let mut rib = Rib::new(false).expect("rib");
        for (addr, proto) in [
            ("fcbb:bbbb:1:40::", "bgp"),
            ("fcbb:bbbb:1:41::", "bgp"),
            ("fcbb:bbbb:1:e000::", "isis"),
            ("fcbb:bbbb:1:e001::", "ospfv3"),
        ] {
            rib.sid_install(sid(addr, proto)).await;
        }
        let owners = |rib: &Rib| -> Vec<String> {
            rib.sids.values().map(|s| s.owner.proto.clone()).collect()
        };
        assert_eq!(owners(&rib).len(), 4, "installed");

        rib.proto_cleanup("bgp".to_string()).await;
        assert_eq!(owners(&rib), ["isis", "ospfv3"], "bgp's released");

        rib.proto_cleanup("ospfv3".to_string()).await;
        assert_eq!(owners(&rib), ["isis"], "ospfv3's released");
    }

    /// A protocol's envelopes ride a different channel from its cleanup,
    /// so one it sent before it stopped can be handled after the cleanup.
    /// Such an envelope is dropped. Here it is a `SidAdd` from BGP's
    /// instance, which would re-install the SID the cleanup had just
    /// released, and nothing would remove it again.
    #[tokio::test]
    async fn a_cleaned_up_instance_installs_nothing_more() {
        use crate::rib::client::{ProtoId, RibInbound};
        let mut rib = Rib::new(false).expect("rib");
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let bgp = ProtoId::from_raw(90);
        rib.client_registry
            .register_with_id(bgp, "bgp", tx, 0, false);
        rib.proto_cleanup("bgp".to_string()).await;
        let queued = RibInbound {
            from: bgp,
            msg: Message::SidAdd {
                sid: sid("fcbb:bbbb:1:40::", "bgp"),
            },
        };
        rib.process_inbound(queued).await;
        assert!(rib.sids.is_empty(), "dropped");
    }

    /// A respawned instance's `Subscribe` is queued behind its
    /// predecessor's cleanup, while its installs ride the other
    /// channel and can be handled first. The cleanup matches by name,
    /// so it would release the new instance's SID; the install is held
    /// until the `Subscribe` is handled, after the cleanup.
    #[tokio::test]
    async fn a_predecessors_cleanup_spares_the_respawned_instance() {
        use crate::rib::client::{ProtoId, RibInbound};
        let mut rib = Rib::new(false).expect("rib");
        let (old_tx, _old_rx) = tokio::sync::mpsc::unbounded_channel();
        rib.subscribe(ProtoId::from_raw(96), old_tx, "bgp".to_string(), 0, false);
        let new = ProtoId::from_raw(97);
        let install = RibInbound {
            from: new,
            msg: Message::SidAdd {
                sid: sid("fcbb:bbbb:1:40::", "bgp"),
            },
        };
        rib.process_inbound(install).await;
        assert!(rib.sids.is_empty(), "held");
        rib.proto_cleanup("bgp".to_string()).await;
        let (new_tx, _new_rx) = tokio::sync::mpsc::unbounded_channel();
        let subscribe = Message::Subscribe {
            proto_id: new,
            tx: new_tx,
            proto: "bgp".to_string(),
            vrf_id: 0,
            global_links: false,
        };
        rib.process_msg(subscribe, RT_TABLE_MAIN).await;
        assert_eq!(rib.sids.len(), 1, "installed once subscribed");
    }

    /// An instance can stop before RIB handles its `Subscribe`. It is
    /// then never registered, so its cleanup, which retires by name,
    /// can't find it (and a respawned per-VRF task's first instance
    /// gets no cleanup at all). The failed subscription itself retires
    /// the id, and an install the instance queued before it stopped is
    /// dropped.
    #[tokio::test]
    async fn an_instance_gone_before_its_subscribe_installs_nothing() {
        use crate::rib::client::{ProtoId, RibInbound};
        let mut rib = Rib::new(false).expect("rib");
        let bgp = ProtoId::from_raw(93);
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        drop(rx);
        rib.subscribe(bgp, tx, "bgp".to_string(), 0, false);
        let queued = RibInbound {
            from: bgp,
            msg: Message::SidAdd {
                sid: sid("fcbb:bbbb:1:40::", "bgp"),
            },
        };
        rib.process_inbound(queued).await;
        assert!(rib.sids.is_empty(), "dropped");
    }
}

#[cfg(test)]
mod proto_cleanup_ospf_tests {
    use super::*;
    use crate::rib::NexthopMulti;

    /// An OSPF route of the shape of an `area range` discard.
    fn discard() -> RibEntry {
        let mut rib = RibEntry::new(RibType::Ospf);
        rib.distance = 110;
        rib.nexthop = Nexthop::blackhole(10);
        rib
    }

    /// An OSPF ILM entry swapping toward `gateways` (ECMP when several).
    fn ilm(label: u32, gateways: &[&str]) -> IlmEntry {
        let mut unis: Vec<NexthopUni> = gateways
            .iter()
            .map(|gateway| NexthopUni {
                addr: gateway.parse().unwrap(),
                mpls_label: vec![label],
                ..Default::default()
            })
            .collect();
        let nexthop = if unis.len() == 1 {
            Nexthop::Uni(unis.remove(0))
        } else {
            Nexthop::Multi(NexthopMulti {
                nexthops: unis,
                ..Default::default()
            })
        };
        IlmEntry {
            ilm_type: IlmType::Node(1),
            nexthop,
            ..IlmEntry::new(RibType::Ospf)
        }
    }

    const V4: &str = "10.10.0.0/16";
    const V6: &str = "2001:db8:10::/48";

    /// A RIB holding an OSPFv2 route and ILM entry (IPv4, label 16001)
    /// and an OSPFv3 route and ILM entry (IPv6, label 16002).
    async fn both_versions() -> Rib {
        let mut rib = Rib::new(false).expect("rib");
        for msg in [
            Message::Ipv4Add {
                prefix: V4.parse().unwrap(),
                rib: discard(),
            },
            Message::Ipv6Add {
                prefix: V6.parse().unwrap(),
                rib: discard(),
            },
            Message::IlmAdd {
                label: 16001,
                ilm: ilm(16001, &["10.0.0.2"]),
            },
            Message::IlmAdd {
                label: 16002,
                ilm: ilm(16002, &["fe80::2", "fe80::3"]),
            },
        ] {
            rib.process_msg(msg, RT_TABLE_MAIN).await;
        }
        rib
    }

    /// Whether the main tables hold the OSPF route for `V4` and `V6`,
    /// and the labels with an OSPF ILM entry.
    fn ospf(rib: &Rib) -> (bool, bool, Vec<u32>) {
        let is_ospf = |entries: &RibEntries| entries.iter().any(|e| e.rtype == RibType::Ospf);
        let labels = rib
            .ilm
            .iter()
            .filter(|(_, entries)| entries.iter().any(|e| e.rtype == RibType::Ospf))
            .map(|(label, _)| *label)
            .collect();
        (
            rib.table.get(&V4.parse().unwrap()).is_some_and(is_ospf),
            rib.table_v6.get(&V6.parse().unwrap()).is_some_and(is_ospf),
            labels,
        )
    }

    /// OSPFv2 and OSPFv3 both install `RibType::Ospf`, v2 in IPv4 and v3
    /// in IPv6. Each version's cleanup withdraws its own routes and ILM
    /// entries, and leaves the other's, whichever goes first.
    #[tokio::test]
    async fn an_ospf_versions_cleanup_takes_only_its_own() {
        let mut rib = both_versions().await;
        assert_eq!(ospf(&rib), (true, true, vec![16001, 16002]));
        rib.proto_cleanup("ospf".to_string()).await;
        assert_eq!(ospf(&rib), (false, true, vec![16002]), "v2's, v3's left");
        rib.proto_cleanup("ospfv3".to_string()).await;
        assert_eq!(ospf(&rib), (false, false, vec![]), "v3's");

        let mut rib = both_versions().await;
        rib.proto_cleanup("ospfv3".to_string()).await;
        assert_eq!(ospf(&rib), (true, false, vec![16001]), "v3's, v2's left");
        rib.proto_cleanup("ospf".to_string()).await;
        assert_eq!(ospf(&rib), (false, false, vec![]), "v2's");
    }
}

#[cfg(test)]
mod label_space_tests {
    use super::*;
    use crate::rib::client::ProtoId;
    use tokio::sync::mpsc::UnboundedReceiver;

    fn subscribe_bgp(rib: &mut Rib, id: u32) -> UnboundedReceiver<RibRx> {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        rib.subscribe(ProtoId::from_raw(id), tx, "bgp".to_string(), 0, false);
        rx
    }

    /// Take a block for "bgp" from the label space, as BGP's label chunks
    /// do.
    fn request(rib: &mut Rib, size: u32) -> Option<(u32, u32)> {
        let block = rib.label_space.lock().alloc("bgp", size)?;
        Some((block.start, block.end - block.start))
    }

    #[tokio::test]
    async fn bgp_label_blocks_come_from_24000_up() {
        let mut rib = Rib::new(false).expect("rib");
        let _rx = subscribe_bgp(&mut rib, 1);
        assert_eq!(request(&mut rib, 1024), Some((24000, 1024)));
        assert_eq!(request(&mut rib, 1024), Some((25024, 1024)));
    }

    /// A deleted block's SRGB stays reserved for the Prefix-SID move hold
    /// (`srgb_hold_tests`); nothing is installed in it, so it is free after.
    #[tokio::test(start_paused = true)]
    async fn a_configured_sr_block_is_stepped_around_until_deleted() {
        let mut rib = Rib::new(false).expect("rib");
        let _rx = subscribe_bgp(&mut rib, 1);
        let config = BlockConfig {
            global_start: Some(24500),
            global_range: Some(1000),
            ..Default::default()
        };
        let add = Message::BlockAdd {
            name: "core".to_string(),
            config,
        };
        rib.process_msg(add, RT_TABLE_MAIN).await;
        assert_eq!(request(&mut rib, 1024), Some((25500, 1024)));
        let del = Message::BlockDel {
            name: "core".to_string(),
        };
        rib.process_msg(del, RT_TABLE_MAIN).await;
        assert_eq!(request(&mut rib, 1024), Some((26524, 1024)));
        tokio::time::advance(crate::spf::ilm_hold::SID_MOVE_HOLD).await;
        rib.process_msg(Message::ReserveSrBlocks, RT_TABLE_MAIN)
            .await;
        assert_eq!(request(&mut rib, 1024), Some((24000, 1024)));
    }

    #[tokio::test]
    async fn cleanup_returns_a_protocols_blocks() {
        let mut rib = Rib::new(false).expect("rib");
        let _rx = subscribe_bgp(&mut rib, 1);
        assert_eq!(request(&mut rib, 1024), Some((24000, 1024)));
        rib.proto_cleanup("bgp".to_string()).await;
        let _rx = subscribe_bgp(&mut rib, 2);
        assert_eq!(request(&mut rib, 1024), Some((24000, 1024)));
    }
}

#[cfg(test)]
mod label_claim_tests {
    use tokio::sync::mpsc::UnboundedReceiver;

    use super::*;
    use crate::rib::client::{ProtoId, RibClient};
    use crate::rib::label_space::Claim;

    /// A subscribed instance: its RIB channel, and what the RIB tells it.
    fn instance(rib: &mut Rib, id: u32, proto: &str) -> (RibClient, UnboundedReceiver<RibRx>) {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let id = ProtoId::from_raw(id);
        rib.subscribe(id, tx, proto.to_string(), 0, false);
        while rx.try_recv().is_ok() {}
        (RibClient::new(rib.inbound_tx.clone(), id), rx)
    }

    /// Handle every envelope the instances have sent.
    async fn drain(rib: &mut Rib) {
        while let Ok(env) = rib.inbound_rx.try_recv() {
            rib.process_inbound(env).await;
        }
    }

    /// OSPF's configured Adj-SID claims the label an IS-IS adjacency
    /// holds: IS-IS is told to let it go, and OSPF that it has it, once
    /// IS-IS's entry at the label is gone.
    #[tokio::test]
    async fn a_claim_moves_a_label_between_instances() {
        let mut rib = Rib::new(false).expect("rib");
        let (isis, mut isis_rx) = instance(&mut rib, 1, "isis");
        let (ospf, mut ospf_rx) = instance(&mut rib, 2, "ospf");
        let mut holder = rib.label_space.pool_for(15000, 15999, &isis);
        assert_eq!(holder.allocate(), Some(15000));
        let entry = IlmEntry {
            ilm_type: IlmType::Adjacency(0),
            nexthop: Nexthop::Uni(NexthopUni {
                addr: "10.0.0.2".parse().unwrap(),
                ..Default::default()
            }),
            ..IlmEntry::new(RibType::Isis)
        };
        let _ = isis.send(Message::IlmAdd {
            label: 15000,
            ilm: entry.clone(),
        });
        drain(&mut rib).await;

        let mut claimant = rib.label_space.pool_for(15000, 15999, &ospf);
        assert_eq!(claimant.claim(15000), Claim::Pending);
        drain(&mut rib).await;
        assert!(matches!(
            isis_rx.try_recv(),
            Ok(RibRx::LabelRevoked { label: 15000 })
        ));

        // IS-IS lets it go: its release, then the withdrawal of its entry.
        holder.release(15000);
        drain(&mut rib).await;
        assert!(
            ospf_rx.try_recv().is_err(),
            "IS-IS's entry is still installed"
        );
        let _ = isis.send(Message::IlmDel {
            label: 15000,
            ilm: entry,
        });
        drain(&mut rib).await;
        assert!(matches!(
            ospf_rx.try_recv(),
            Ok(RibRx::LabelGranted { label: 15000 })
        ));
        assert_eq!(holder.allocate(), Some(15001), "15000 is OSPF's");
    }
}

#[cfg(test)]
mod srgb_hold_tests {
    use super::*;
    use crate::spf::ilm_hold::SID_MOVE_HOLD;

    fn srgb_at(start: u32) -> Message {
        Message::BlockAdd {
            name: DEFAULT_BLOCK_NAME.to_string(),
            config: BlockConfig {
                delete: false,
                global_start: Some(start),
                global_range: Some(8000),
                local_start: Some(15000),
                local_range: Some(1000),
            },
        }
    }

    /// An SRGB a change drops stays reserved while the IGPs' old
    /// Prefix-SID labels in it keep forwarding, then is free again.
    #[tokio::test(start_paused = true)]
    async fn a_dropped_srgb_stays_reserved_for_the_hold() {
        let mut rib = Rib::new(false).expect("rib");
        // SRGBs inside the dynamic region, where blocks are handed out.
        rib.process_msg(srgb_at(30000), RT_TABLE_MAIN).await;
        rib.process_msg(srgb_at(40000), RT_TABLE_MAIN).await;
        let below = rib.label_space.lock().alloc("bgp", 6000).unwrap();
        assert_eq!(below.start, 24000);
        let next = rib.label_space.lock().alloc("bgp", 16).unwrap();
        assert_eq!(next.start, 38000, "30000..38000 is still held");
        assert!(rib.retired_srgb_timer.is_some());

        tokio::time::advance(SID_MOVE_HOLD).await;
        rib.process_msg(Message::ReserveSrBlocks, RT_TABLE_MAIN)
            .await;
        let freed = rib.label_space.lock().alloc("bgp", 16).unwrap();
        assert_eq!(freed.start, 30000);
        assert!(rib.retired_srgb_timer.is_none());
    }

    /// Moving back to a retired SRGB keeps it reserved past the old hold:
    /// it is configured again.
    #[tokio::test(start_paused = true)]
    async fn a_retired_srgb_configured_again_stays_reserved() {
        let mut rib = Rib::new(false).expect("rib");
        rib.process_msg(srgb_at(30000), RT_TABLE_MAIN).await;
        rib.process_msg(srgb_at(40000), RT_TABLE_MAIN).await;
        rib.process_msg(srgb_at(30000), RT_TABLE_MAIN).await;
        tokio::time::advance(SID_MOVE_HOLD).await;
        rib.process_msg(Message::ReserveSrBlocks, RT_TABLE_MAIN)
            .await;
        rib.label_space.lock().alloc("bgp", 6000).unwrap();
        let next = rib.label_space.lock().alloc("bgp", 16).unwrap();
        assert_eq!(next.start, 38000, "30000..38000 is the SRGB again");
    }

    /// The hold alone does not free a retired SRGB: an IGP starts its own
    /// hold once the update reaches it, so its old label can outlive the
    /// RIB's timer. Withdrawing the last entry in it frees the SRGB.
    #[tokio::test(start_paused = true)]
    async fn a_retired_srgb_waits_for_its_last_ilm_entry() {
        let mut rib = Rib::new(false).expect("rib");
        rib.process_msg(srgb_at(30000), RT_TABLE_MAIN).await;
        let mut held = IlmEntry::new(RibType::Isis);
        held.owner = Some(crate::rib::client::ProtoId::from_raw(5));
        held.ilm_type = IlmType::Node(1);
        rib.ilm_add(30001, held.clone()).await;
        rib.process_msg(srgb_at(40000), RT_TABLE_MAIN).await;

        tokio::time::advance(SID_MOVE_HOLD).await;
        rib.process_msg(Message::ReserveSrBlocks, RT_TABLE_MAIN)
            .await;
        rib.label_space.lock().alloc("bgp", 6000).unwrap();
        let next = rib.label_space.lock().alloc("bgp", 16).unwrap();
        assert_eq!(next.start, 38000, "30001 is still installed");

        rib.ilm_del(30001, held).await;
        let freed = rib.label_space.lock().alloc("bgp", 16).unwrap();
        assert_eq!(freed.start, 30000);
    }
}

#[cfg(test)]
mod ilm_owner_tests {
    use super::*;
    use crate::rib::client::{ProtoId, RibClient};

    /// An OSPF ILM entry at `label`, forwarding to `gateway`.
    fn ilm(label: u32, gateway: &str) -> IlmEntry {
        IlmEntry {
            ilm_type: IlmType::Adjacency(1),
            nexthop: Nexthop::Uni(NexthopUni {
                addr: gateway.parse().unwrap(),
                mpls_label: vec![label],
                ..Default::default()
            }),
            ..IlmEntry::new(RibType::Ospf)
        }
    }

    /// A subscribed OSPF instance's RIB channel.
    fn instance(rib: &mut Rib, id: u32, proto: &str) -> RibClient {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        Box::leak(Box::new(rx));
        let id = ProtoId::from_raw(id);
        rib.subscribe(id, tx, proto.to_string(), 0, false);
        RibClient::new(rib.inbound_tx.clone(), id)
    }

    /// Handle every envelope the instances have sent.
    async fn drain(rib: &mut Rib) {
        while let Ok(env) = rib.inbound_rx.try_recv() {
            rib.process_inbound(env).await;
        }
    }

    fn owners(rib: &Rib, label: u32) -> Vec<Option<ProtoId>> {
        rib.ilm
            .get(&label)
            .map(|entries| entries.iter().map(|e| e.owner).collect())
            .unwrap_or_default()
    }

    /// OSPFv2 and OSPFv3 both install as `RibType::Ospf`. A stale
    /// withdrawal from one used to remove the other's entry at the label;
    /// now each owner's candidate is its own.
    #[tokio::test]
    async fn a_withdrawal_removes_only_its_owners_entry() {
        let mut rib = Rib::new(false).expect("rib");
        let v2 = instance(&mut rib, 1, "ospf");
        let v3 = instance(&mut rib, 2, "ospfv3");
        v2.send(Message::IlmAdd {
            label: 15003,
            ilm: ilm(15003, "10.0.0.2"),
        })
        .unwrap();
        v3.send(Message::IlmAdd {
            label: 15003,
            ilm: ilm(15003, "fe80::2"),
        })
        .unwrap();
        drain(&mut rib).await;
        let (a, b) = (Some(v2.proto_id()), Some(v3.proto_id()));
        assert_eq!(
            owners(&rib, 15003),
            vec![a, b],
            "the envelope stamps the owner"
        );
        v2.send(Message::IlmDel {
            label: 15003,
            ilm: ilm(15003, "10.0.0.2"),
        })
        .unwrap();
        drain(&mut rib).await;
        assert_eq!(owners(&rib, 15003), vec![b]);
        assert!(rib.ilm[&15003][0].selected, "OSPFv3's entry is installed");
    }

    /// A label an instance gave back stays out of reach while its ILM
    /// entry is still installed, and is free once the entry goes; one it
    /// never installed is free at once.
    #[tokio::test]
    async fn a_released_label_waits_for_its_owners_entry_to_go() {
        let mut rib = Rib::new(false).expect("rib");
        let v2 = instance(&mut rib, 1, "ospf");
        let mut pool = rib.label_space.pool_for(15000, 15009, &v2);
        let mut other = rib.label_space.pool(15000, 15009);
        assert_eq!(pool.allocate(), Some(15000));
        assert_eq!(pool.allocate(), Some(15001));
        v2.send(Message::IlmAdd {
            label: 15000,
            ilm: ilm(15000, "10.0.0.2"),
        })
        .unwrap();
        pool.release(15000);
        pool.release(15001);
        drain(&mut rib).await;
        // 15001 was never installed: free. 15000 still is: Releasing.
        assert_eq!(other.allocate(), Some(15001));
        assert_eq!(other.allocate(), Some(15002));
        v2.send(Message::IlmDel {
            label: 15000,
            ilm: ilm(15000, "10.0.0.2"),
        })
        .unwrap();
        drain(&mut rib).await;
        assert_eq!(other.allocate(), Some(15000));
    }

    /// An instance's cleanup withdraws its entries; what its pool was
    /// giving back is free once its release, queued behind its earlier
    /// messages, is handled, even though the instance is gone by then.
    #[tokio::test]
    async fn cleanup_frees_what_an_instance_was_giving_back() {
        let mut rib = Rib::new(false).expect("rib");
        let v2 = instance(&mut rib, 1, "ospf");
        let mut pool = rib.label_space.pool_for(15000, 15009, &v2);
        assert_eq!(pool.allocate(), Some(15000));
        v2.send(Message::IlmAdd {
            label: 15000,
            ilm: ilm(15000, "10.0.0.2"),
        })
        .unwrap();
        drain(&mut rib).await;
        // The instance stops: its pool is dropped, its release queued.
        drop(pool);
        rib.proto_cleanup("ospf".to_string()).await;
        assert!(!rib.ilm.contains_key(&15000));
        let mut other = rib.label_space.pool(15000, 15009);
        assert_eq!(other.allocate(), Some(15001), "its release is still queued");
        drain(&mut rib).await;
        assert_eq!(other.allocate(), Some(15000));
    }

    /// A withdrawal queued ahead of the pool's release must not free the
    /// label: an install queued between them re-adds the owner's entry.
    /// Only the release, handled after both, decides.
    #[tokio::test]
    async fn a_queued_withdrawal_cannot_free_a_label_ahead_of_its_release() {
        let mut rib = Rib::new(false).expect("rib");
        let v2 = instance(&mut rib, 1, "ospf");
        let mut pool = rib.label_space.pool_for(15000, 15000, &v2);
        let mut other = rib.label_space.pool(15000, 15000);
        assert_eq!(pool.allocate(), Some(15000));
        v2.send(Message::IlmAdd {
            label: 15000,
            ilm: ilm(15000, "10.0.0.2"),
        })
        .unwrap();
        drain(&mut rib).await;
        v2.send(Message::IlmDel {
            label: 15000,
            ilm: ilm(15000, "10.0.0.2"),
        })
        .unwrap();
        v2.send(Message::IlmAdd {
            label: 15000,
            ilm: ilm(15000, "10.0.0.3"),
        })
        .unwrap();
        drop(pool);
        let withdrawal = rib.inbound_rx.try_recv().unwrap();
        rib.process_inbound(withdrawal).await;
        assert_eq!(other.allocate(), None, "an install is queued behind it");
        drain(&mut rib).await;
        assert_eq!(other.allocate(), None, "the re-added entry is installed");
        v2.send(Message::IlmDel {
            label: 15000,
            ilm: ilm(15000, "10.0.0.3"),
        })
        .unwrap();
        drain(&mut rib).await;
        assert_eq!(other.allocate(), Some(15000));
    }

    /// An instance whose pool found no free label is told when one is
    /// freed, so it can try again.
    #[tokio::test]
    async fn a_starved_instance_is_told_when_labels_are_freed() {
        let mut rib = Rib::new(false).expect("rib");
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let id = ProtoId::from_raw(1);
        rib.subscribe(id, tx, "isis".to_string(), 0, false);
        let isis = RibClient::new(rib.inbound_tx.clone(), id);
        while rx.try_recv().is_ok() {}
        let mut pool = rib.label_space.pool_for(15000, 15000, &isis);
        assert_eq!(pool.allocate(), Some(15000));
        isis.send(Message::IlmAdd {
            label: 15000,
            ilm: ilm(15000, "10.0.0.2"),
        })
        .unwrap();
        pool.release(15000);
        assert_eq!(pool.allocate(), None, "15000 is on its way back");
        drain(&mut rib).await;
        assert!(rx.try_recv().is_err(), "nothing freed yet");
        isis.send(Message::IlmDel {
            label: 15000,
            ilm: ilm(15000, "10.0.0.2"),
        })
        .unwrap();
        drain(&mut rib).await;
        assert!(matches!(rx.try_recv(), Ok(RibRx::LocalLabelsFreed)));
        assert_eq!(pool.allocate(), Some(15000));
    }

    /// Returning a dynamic block frees its labels for local pools too (an
    /// SRLB configured over a block BGP holds): an IGP pool that found
    /// none is told, by the release and by the protocol's cleanup.
    #[tokio::test]
    async fn a_returned_block_wakes_a_starved_pool() {
        let mut rib = Rib::new(false).expect("rib");
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let id = ProtoId::from_raw(1);
        rib.subscribe(id, tx, "isis".to_string(), 0, false);
        while rx.try_recv().is_ok() {}
        let isis = RibClient::new(rib.inbound_tx.clone(), id);
        for cleanup in [false, true] {
            let block = rib.label_space.lock().alloc("bgp", 16).unwrap();
            let mut pool = rib.label_space.pool_for(block.start, block.end - 1, &isis);
            assert_eq!(pool.allocate(), None, "the block covers the pool");
            if cleanup {
                rib.proto_cleanup("bgp".to_string()).await;
            } else {
                let msg = Message::LabelBlockRelease {
                    proto: "bgp".to_string(),
                    start: block.start,
                    size: 16,
                };
                rib.process_msg(msg, RT_TABLE_MAIN).await;
            }
            assert!(
                matches!(rx.try_recv(), Ok(RibRx::LocalLabelsFreed)),
                "cleanup: {cleanup}"
            );
            assert_eq!(pool.allocate(), Some(block.start));
        }
    }

    /// An instance whose subscription fails never registers, so the RIB
    /// never handles what it sent, its pool's release included. It
    /// installed no ILM entry either, so what it was giving back is free.
    #[tokio::test]
    async fn a_failed_subscription_frees_what_its_pool_gave_back() {
        let mut rib = Rib::new(false).expect("rib");
        let id = ProtoId::from_raw(7);
        let client = RibClient::new(rib.inbound_tx.clone(), id);
        let mut pool = rib.label_space.pool_for(15000, 15009, &client);
        assert_eq!(pool.allocate(), Some(15000));
        drop(pool);
        drain(&mut rib).await; // deferred: not registered yet
        let mut other = rib.label_space.pool(15000, 15009);
        assert_eq!(
            other.allocate(),
            Some(15001),
            "15000 is still on its way back"
        );
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        drop(rx);
        rib.subscribe(id, tx, "ospf".to_string(), 0, false);
        assert_eq!(other.allocate(), Some(15000));
    }
}

#[cfg(test)]
mod label_wake_tests {
    use super::*;
    use crate::rib::client::ProtoId;

    /// A RIB with BGP subscribed, and BGP's end of the channel.
    fn rib_with_bgp() -> (Rib, UnboundedReceiver<RibRx>) {
        let mut rib = Rib::new(false).unwrap();
        let (tx, rx) = mpsc::unbounded_channel();
        rib.client_registry
            .register_with_id(ProtoId::from_raw(3), "bgp", tx, 0, false);
        (rib, rx)
    }

    /// Whether BGP was told that room returned.
    fn told(rx: &mut UnboundedReceiver<RibRx>) -> bool {
        std::iter::from_fn(|| rx.try_recv().ok()).any(|msg| matches!(msg, RibRx::LocalLabelsFreed))
    }

    /// An owner that found the dynamic range full (a BGP label chunk) is
    /// told when a commit ends — the commit may have grown the range —
    /// and when a segment-routing block goes, not only when labels are
    /// released: nothing else would wake it.
    #[tokio::test]
    async fn a_starved_owner_is_told_at_commit_end_and_on_a_block_change() {
        let (mut rib, mut rx) = rib_with_bgp();
        let bgp = ProtoId::from_raw(3);
        rib.label_space.lock().starve(bgp);
        rib.process_cm_msg(ConfigRequest::new(Vec::new(), ConfigOp::CommitEnd))
            .await;
        assert!(told(&mut rx), "at commit end");
        rib.process_cm_msg(ConfigRequest::new(Vec::new(), ConfigOp::CommitEnd))
            .await;
        assert!(!told(&mut rx), "once per starving");

        rib.label_space.lock().starve(bgp);
        rib.reserve_sr_blocks();
        assert!(told(&mut rx), "on a block change");
    }
}

#[cfg(test)]
mod ilm_leftover_tests {
    //! ILMs an earlier run of zebra-rs left in the kernel's MPLS table
    //! (docs/design/mpls-label-allocation.md §4, kernel seeding): found by
    //! the startup dump, kept stale and out of the label space until a live
    //! ILM replaces one or a sweep removes it.
    use super::*;
    use crate::rib::label_space::{EntryKind, EntryState};

    fn live(rtype: RibType, gateway: &str) -> IlmEntry {
        IlmEntry {
            ilm_type: IlmType::Node(1),
            nexthop: Nexthop::Uni(NexthopUni {
                addr: gateway.parse().unwrap(),
                ..Default::default()
            }),
            ..IlmEntry::new(rtype)
        }
    }

    /// The labels the label space lists as an earlier run's leftovers.
    fn stale(rib: &Rib) -> Vec<(u32, u32)> {
        rib.label_space
            .lock()
            .entries()
            .into_iter()
            .filter(|e| e.kind == EntryKind::Leftover && e.state == EntryState::Stale)
            .map(|e| (e.first, e.last))
            .collect()
    }

    /// A leftover enters the table installed and stale, and its label is
    /// handed out to nobody: a pool over it, and a dynamic block, step
    /// around it.
    #[tokio::test]
    async fn a_leftover_is_kept_out_of_the_label_space() {
        let mut rib = Rib::new(false).expect("rib");
        rib.ilm_leftover(15000, RibType::Isis, Some("10.0.0.2".parse().unwrap()));
        rib.ilm_leftover(24000, RibType::Bgp, None);
        let entry = &rib.ilm[&15000][0];
        assert!(entry.stale && entry.selected);
        assert_eq!(stale(&rib), vec![(15000, 15000), (24000, 24000)]);
        let mut pool = rib.label_space.pool(15000, 15999);
        assert_eq!(pool.allocate(), Some(15001));
        let block = rib.label_space.lock().alloc("bgp", 128).unwrap();
        assert_eq!(block.start, 24001);
    }

    /// Any live ILM at a leftover's label replaces it — the kernel holds
    /// one route per label — and the label is no leftover any more.
    #[tokio::test]
    async fn a_live_ilm_replaces_a_leftover() {
        let mut rib = Rib::new(false).expect("rib");
        rib.ilm_leftover(16001, RibType::Ospf, Some("10.0.0.2".parse().unwrap()));
        rib.ilm_add(16001, live(RibType::Isis, "10.0.0.3")).await;
        let entries = &rib.ilm[&16001];
        assert_eq!(entries.len(), 1);
        assert!(!entries[0].stale && entries[0].selected);
        assert_eq!(entries[0].rtype, RibType::Isis);
        assert!(stale(&rib).is_empty());
    }

    /// OSPF's sweep, once it has converged, takes its own leftovers, v2's
    /// apart from v3's by their gateways; the grace-period sweep takes
    /// everyone else's, but OSPF's, which may still be restarting.
    #[tokio::test]
    async fn sweeps_take_the_leftovers_nobody_replaced() {
        let mut rib = Rib::new(false).expect("rib");
        rib.ilm_leftover(16001, RibType::Ospf, Some("10.0.0.2".parse().unwrap()));
        rib.ilm_leftover(16002, RibType::Ospf, Some("fe80::2".parse().unwrap()));
        rib.ilm_leftover(16003, RibType::Isis, Some("10.0.0.3".parse().unwrap()));
        rib.ilm_leftover(100, RibType::Static, Some("10.0.0.4".parse().unwrap()));
        let sweep = |v6| Message::SweepStale {
            rtype: RibType::Ospf,
            v6,
        };
        rib.process_msg(sweep(false), RT_TABLE_MAIN).await;
        assert!(!rib.ilm.contains_key(&16001), "OSPFv2's");
        assert!(rib.ilm.contains_key(&16002) && rib.ilm.contains_key(&16003));
        rib.process_msg(Message::SweepLeftovers, RT_TABLE_MAIN)
            .await;
        assert!(!rib.ilm.contains_key(&16003) && !rib.ilm.contains_key(&100));
        assert!(rib.ilm.contains_key(&16002), "OSPF sweeps its own");
        rib.process_msg(sweep(true), RT_TABLE_MAIN).await;
        assert!(rib.ilm.is_empty());
        assert!(stale(&rib).is_empty());
        let mut pool = rib.label_space.pool(16000, 16999);
        assert_eq!(pool.allocate(), Some(16000));
        assert_eq!(pool.allocate(), Some(16001), "swept: free again");
    }

    /// The resync of an engine which kept the state of an earlier zebra-rs
    /// ends when the RIB holds what it wants forwarded: with the leftover
    /// sweep for a zebra-rs which has just started, and with the replay
    /// once that is past.
    #[tokio::test]
    async fn the_resync_of_the_engine_ends_with_the_leftover_sweep() {
        const ENGINE: &str = "unix:/nonexistent/zebra-rs-test/cradle.sock";
        let up = |resync| Message::CradleEngineUp {
            endpoint: ENGINE.to_string(),
            resync,
        };
        let mut rib = Rib::new(false).expect("rib");
        rib.fib_handle.set_cradle(Some(ENGINE));
        let stats = rib.fib_handle.cradle.as_ref().unwrap().tee_stats();
        let queued = || stats.queued.load(std::sync::atomic::Ordering::Relaxed);
        assert!(!rib.fib_handle.cradle_open(), "no word of the engine yet");

        // The engine is up and a resync is begun: the tee sends, and the
        // end waits for the sweep.
        rib.process_msg(up(true), RT_TABLE_MAIN).await;
        assert!(rib.fib_handle.cradle_open());
        assert!(rib.cradle_resync_open);
        let before = queued();
        rib.process_msg(Message::SweepLeftovers, RT_TABLE_MAIN)
            .await;
        assert!(!rib.cradle_resync_open);
        assert_eq!(queued(), before + 1, "ResyncEnd");

        // An engine which comes back later: the end follows the replay.
        rib.process_msg(up(true), RT_TABLE_MAIN).await;
        assert!(!rib.cradle_resync_open);
        assert_eq!(queued(), before + 2);

        // One which began no resync is not told that one ends.
        rib.process_msg(up(false), RT_TABLE_MAIN).await;
        assert_eq!(queued(), before + 2);
    }

    /// The engine is not told of a leftover: the RIB knows its label and
    /// its gateway and no more, and an engine which was given that would
    /// pop where the kernel swaps. The walk for an engine which came up
    /// passes it by, and names an ILM which is live.
    #[tokio::test]
    async fn the_walk_for_the_engine_passes_a_leftover_by() {
        const ENGINE: &str = "unix:/nonexistent/zebra-rs-test/cradle.sock";
        let up = || Message::CradleEngineUp {
            endpoint: ENGINE.to_string(),
            resync: true,
        };
        let mut rib = Rib::new(false).expect("rib");
        rib.fib_handle.set_cradle(Some(ENGINE));
        let stats = rib.fib_handle.cradle.as_ref().unwrap().tee_stats();
        let queued = || stats.queued.load(std::sync::atomic::Ordering::Relaxed);

        // What an engine which comes up is sent when there is no label.
        rib.process_msg(up(), RT_TABLE_MAIN).await;
        let before = queued();
        rib.process_msg(up(), RT_TABLE_MAIN).await;
        let without = queued() - before;

        rib.ilm_leftover(16003, RibType::Isis, Some("10.0.0.2".parse().unwrap()));
        let before = queued();
        rib.process_msg(up(), RT_TABLE_MAIN).await;
        assert_eq!(queued() - before, without, "nothing for the leftover");

        // One the tee has not seen, as one installed before the tee was
        // there: that is what the walk is for.
        let mut entry = live(RibType::Isis, "10.0.0.3");
        entry.selected = true;
        rib.ilm.insert(16004, vec![entry]);
        let before = queued();
        rib.process_msg(up(), RT_TABLE_MAIN).await;
        assert!(queued() - before > without, "the live one is sent");
    }

    /// The word that the engine is up and the tee to it follow from the
    /// same configuration, in either order.
    #[tokio::test]
    async fn a_tee_made_after_the_engine_came_up_sends() {
        const ENGINE: &str = "unix:/nonexistent/zebra-rs-test/cradle.sock";
        let mut rib = Rib::new(false).expect("rib");
        let up = Message::CradleEngineUp {
            endpoint: ENGINE.to_string(),
            resync: true,
        };
        rib.process_msg(up, RT_TABLE_MAIN).await;
        assert!(rib.cradle_resync_open, "nothing to end it through yet");
        rib.fib_handle.set_cradle(Some(ENGINE));
        assert!(rib.fib_handle.cradle_open());
        // To another engine it does not, until that one is up.
        rib.fib_handle
            .set_cradle(Some("unix:/nonexistent/other.sock"));
        assert!(!rib.fib_handle.cradle_open());
    }

    /// A VRF's sweep (its table) leaves the global MPLS table alone.
    #[tokio::test]
    async fn a_vrf_instances_sweep_leaves_the_leftovers() {
        let mut rib = Rib::new(false).expect("rib");
        rib.ilm_leftover(16001, RibType::Ospf, Some("10.0.0.2".parse().unwrap()));
        let msg = Message::SweepStale {
            rtype: RibType::Ospf,
            v6: false,
        };
        rib.process_msg(msg, 1000).await;
        assert!(rib.ilm.contains_key(&16001));
    }

    /// The dump's parser: an AF_MPLS route under one of our protocol
    /// numbers is a leftover, with its gateway; anything else is not.
    #[test]
    fn the_dump_takes_ilms_under_our_protocol_numbers() {
        use crate::fib::netlink::ilm_leftover_from_msg;
        use netlink_packet_route::AddressFamily;
        use netlink_packet_route::route::{
            MplsLabel, RouteAddress, RouteAttribute, RouteMessage, RouteNextHop, RouteProtocol,
            RouteVia,
        };
        let route = |protocol, via: Option<RouteAttribute>| {
            let mut msg = RouteMessage::default();
            msg.header.address_family = AddressFamily::Mpls;
            msg.header.protocol = protocol;
            msg.attributes
                .push(RouteAttribute::Destination(RouteAddress::Mpls(MplsLabel {
                    label: 100,
                    traffic_class: 0,
                    bottom_of_stack: true,
                    ttl: 0,
                })));
            msg.attributes.extend(via);
            msg
        };
        let v4 = RouteAttribute::Via(RouteVia::Inet("192.0.2.1".parse().unwrap()));
        assert_eq!(
            ilm_leftover_from_msg(&route(RouteProtocol::Zebra, Some(v4.clone()))),
            Some((100, RibType::Static, Some("192.0.2.1".parse().unwrap())))
        );
        assert_eq!(
            ilm_leftover_from_msg(&route(RouteProtocol::Bgp, None)),
            Some((100, RibType::Bgp, None))
        );
        let mut nh = RouteNextHop::default();
        nh.attributes.push(RouteAttribute::Via(RouteVia::Inet6(
            "fe80::1".parse().unwrap(),
        )));
        let multipath = RouteAttribute::MultiPath(vec![nh]);
        assert_eq!(
            ilm_leftover_from_msg(&route(RouteProtocol::Ospf, Some(multipath))),
            Some((100, RibType::Ospf, Some("fe80::1".parse().unwrap())))
        );
        // An operator's (`ip -M route add`, proto boot) is not ours.
        assert_eq!(
            ilm_leftover_from_msg(&route(RouteProtocol::Boot, Some(v4))),
            None
        );
        let mut ipv4 = route(RouteProtocol::Isis, None);
        ipv4.header.address_family = AddressFamily::Inet;
        assert_eq!(ilm_leftover_from_msg(&ipv4), None);
    }
}

#[cfg(test)]
mod system_hostname_tests {
    //! `system hostname` reaching the system's host name through the
    //! commit path, on the file-backed stand-in (`rib::hostname`,
    //! docs/design/system-hostname.md).
    use super::*;
    use crate::rib::hostname::SystemHostname;
    use crate::rib::show::hostname_show;
    use std::collections::VecDeque;
    use std::path::PathBuf;

    /// A stand-in directory of this test's own, removed on drop.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(test: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "zebra-rs-rib-hostname-{}-{test}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            Self(dir)
        }

        fn read(&self, file: &str) -> Option<String> {
            std::fs::read_to_string(self.0.join(file)).ok()
        }

        /// The stand-in's kernel name, trimmed.
        fn kernel(&self) -> Option<String> {
            self.read("kernel").map(|name| name.trim().to_string())
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// A RIB started with `--feature insomnia` on `scratch`.
    fn rib_on(scratch: &Scratch) -> Rib {
        let mut rib = Rib::new(false).unwrap();
        rib.system_hostname = Some(SystemHostname::stub(&scratch.0));
        rib
    }

    fn set(rib: &mut Rib, name: &str) {
        let args = Args(VecDeque::from([name.to_string()]));
        rib.hostname_config_exec(args, ConfigOp::Set).unwrap();
    }

    fn delete(rib: &mut Rib, name: &str) {
        let args = Args(VecDeque::from([name.to_string()]));
        rib.hostname_config_exec(args, ConfigOp::Delete).unwrap();
    }

    async fn commit_end(rib: &mut Rib) {
        rib.process_cm_msg(ConfigRequest::new(Vec::new(), ConfigOp::CommitEnd))
            .await;
    }

    fn show(rib: &Rib) -> String {
        hostname_show(rib, Args(VecDeque::new()), false)
    }

    fn show_json(rib: &Rib) -> serde_json::Value {
        serde_json::from_str(&hostname_show(rib, Args(VecDeque::new()), true)).unwrap()
    }

    /// The name is the system's when the commit ends, not at the `set`
    /// line: a candidate edit, or half a commit, changes nothing.
    #[tokio::test]
    async fn the_name_is_applied_when_the_commit_ends() {
        let scratch = Scratch::new("commit-end");
        let mut rib = rib_on(&scratch);
        set(&mut rib, "r1");
        assert_eq!(scratch.kernel(), None, "before the commit ends");
        commit_end(&mut rib).await;
        assert_eq!(scratch.kernel().as_deref(), Some("r1"));
        assert_eq!(scratch.read("hostname").as_deref(), Some("r1\n"));
        assert_eq!(show(&rib), "r1\n");
        assert_eq!(
            show_json(&rib),
            serde_json::json!({"hostname": "r1", "managed": true, "os": "r1", "reason": null})
        );
    }

    /// A commit that replaces the name sends a delete and a set. The saved
    /// name must not be restored in between: it would be written to the
    /// system, and the record removed, for the length of a commit.
    #[tokio::test]
    async fn replacing_the_name_does_not_pass_through_the_saved_one() {
        let scratch = Scratch::new("replace");
        let mut rib = rib_on(&scratch);
        set(&mut rib, "r1");
        commit_end(&mut rib).await;
        let record = scratch.read("saved.json").expect("a record");

        delete(&mut rib, "r1");
        assert_eq!(scratch.kernel().as_deref(), Some("r1"), "after the delete");
        set(&mut rib, "r2");
        commit_end(&mut rib).await;
        assert_eq!(scratch.kernel().as_deref(), Some("r2"));
        assert_eq!(scratch.read("saved.json"), Some(record));
    }

    #[tokio::test]
    async fn deleting_the_name_restores_the_saved_one() {
        let scratch = Scratch::new("delete");
        let mut rib = rib_on(&scratch);
        set(&mut rib, "r1");
        commit_end(&mut rib).await;
        delete(&mut rib, "r1");
        commit_end(&mut rib).await;
        // The stand-in's name before anything set one.
        assert_eq!(scratch.kernel().as_deref(), Some("localhost"));
        assert_eq!(scratch.read("hostname"), None);
        assert_eq!(scratch.read("saved.json"), None);
        assert_eq!(show(&rib), "localhost\n");
    }

    /// The line was removed from the config while zebra-rs was down: the
    /// startup commit carries no hostname at all, and still gives the saved
    /// name back.
    #[tokio::test]
    async fn a_startup_commit_without_the_name_restores_the_saved_one() {
        let scratch = Scratch::new("startup");
        let mut rib = rib_on(&scratch);
        set(&mut rib, "r1");
        commit_end(&mut rib).await;
        drop(rib);

        let mut rib = rib_on(&scratch);
        assert_eq!(scratch.kernel().as_deref(), Some("r1"), "before the commit");
        commit_end(&mut rib).await;
        assert_eq!(scratch.kernel().as_deref(), Some("localhost"));
        assert_eq!(scratch.read("saved.json"), None);
    }

    /// Only a commit touching the name syncs: somebody else's later change
    /// to the system's name is reported, and stays until then.
    #[tokio::test]
    async fn a_commit_that_leaves_the_name_alone_does_not_sync() {
        let scratch = Scratch::new("untouched");
        let mut rib = rib_on(&scratch);
        set(&mut rib, "r1");
        commit_end(&mut rib).await;
        std::fs::write(scratch.0.join("kernel"), "other\n").unwrap();
        commit_end(&mut rib).await;
        assert_eq!(scratch.kernel().as_deref(), Some("other"));
        assert_eq!(
            show(&rib),
            "r1\n% not applied to the system: the system's host name is other\n"
        );
        let json = show_json(&rib);
        assert_eq!(json["os"], "other");
        assert_eq!(json["reason"], "the system's host name is other");
    }

    /// A failed sync is tried again by the next commit, whatever that
    /// commit is about: the operator cannot commit the same name twice.
    #[tokio::test]
    async fn a_failed_sync_is_retried_by_the_next_commit() {
        let scratch = Scratch::new("retry");
        std::fs::create_dir_all(scratch.0.join("hostname")).unwrap();
        let mut rib = rib_on(&scratch);
        set(&mut rib, "r1");
        commit_end(&mut rib).await;
        assert_eq!(scratch.kernel(), None);
        assert!(
            show(&rib).starts_with("r1\n% not applied to the system: "),
            "{}",
            show(&rib)
        );

        std::fs::remove_dir(scratch.0.join("hostname")).unwrap();
        commit_end(&mut rib).await;
        assert_eq!(scratch.kernel().as_deref(), Some("r1"));
        assert_eq!(show(&rib), "r1\n");
    }

    /// Without `--feature insomnia` the name is a label: nothing is
    /// written anywhere, and `show hostname` says nothing of the system.
    #[tokio::test]
    async fn without_the_feature_nothing_is_applied() {
        let mut rib = Rib::new(false).unwrap();
        assert!(rib.system_hostname.is_none());
        set(&mut rib, "r1");
        commit_end(&mut rib).await;
        assert_eq!(show(&rib), "r1\n");
        let json = show_json(&rib);
        assert_eq!(json["hostname"], "r1");
        assert_eq!(json["managed"], false);
        assert_eq!(json["reason"], serde_json::Value::Null);
    }

    /// A protocol subscribed to `rib`, in the VRF of table `vrf_id` (0:
    /// the default one): its end of the channel.
    fn subscribe(rib: &mut Rib, id: u32, vrf_id: u32) -> UnboundedReceiver<RibRx> {
        let (tx, rx) = mpsc::unbounded_channel();
        rib.subscribe(
            crate::rib::client::ProtoId::from_raw(id),
            tx,
            "isis".to_string(),
            vrf_id,
            false,
        );
        rx
    }

    /// The system hostnames `rx` was told since the last call, in order.
    fn told(rx: &mut UnboundedReceiver<RibRx>) -> Vec<Option<String>> {
        std::iter::from_fn(|| rx.try_recv().ok())
            .filter_map(|msg| match msg {
                RibRx::HostnameUpdate(hostname) => Some(hostname),
                _ => None,
            })
            .collect()
    }

    fn name(name: &str) -> Option<String> {
        Some(name.to_string())
    }

    /// The protocols are told the name when the commit ends, once, with
    /// or without `--feature insomnia`: it is what IS-IS and BGP
    /// advertise when they have no hostname of their own.
    #[tokio::test]
    async fn the_protocols_are_told_the_name_when_the_commit_ends() {
        let mut rib = Rib::new(false).unwrap();
        let mut rx = subscribe(&mut rib, 1, 0);
        // A protocol in a VRF is told as well: the name is the router's.
        let mut vrf_rx = subscribe(&mut rib, 2, 100);
        assert_eq!(told(&mut rx), []);

        set(&mut rib, "r1");
        assert_eq!(told(&mut rx), [], "before the commit ends");
        commit_end(&mut rib).await;
        assert_eq!(told(&mut rx), [name("r1")]);
        assert_eq!(told(&mut vrf_rx), [name("r1")]);

        // A commit about something else says nothing.
        commit_end(&mut rib).await;
        assert_eq!(told(&mut rx), []);

        delete(&mut rib, "r1");
        commit_end(&mut rib).await;
        assert_eq!(told(&mut rx), [None]);
        assert_eq!(told(&mut vrf_rx), [None]);
    }

    /// A commit replacing the name tells the new one only. "No name" in
    /// between would have IS-IS regenerate its LSP with the OS name, and
    /// again with the new one.
    #[tokio::test]
    async fn a_replacing_commit_tells_the_new_name_only() {
        let mut rib = Rib::new(false).unwrap();
        let mut rx = subscribe(&mut rib, 1, 0);
        set(&mut rib, "r1");
        commit_end(&mut rib).await;
        assert_eq!(told(&mut rx), [name("r1")]);

        delete(&mut rib, "r1");
        set(&mut rib, "r2");
        commit_end(&mut rib).await;
        assert_eq!(told(&mut rx), [name("r2")]);

        // The same name set again is no news.
        delete(&mut rib, "r2");
        set(&mut rib, "r2");
        commit_end(&mut rib).await;
        assert_eq!(told(&mut rx), []);
    }

    /// A protocol spawned after the commit that set the name was not
    /// there to be told: it is told when it subscribes, in whatever VRF.
    /// What it is told is the committed name, not a line of a commit
    /// still under way.
    #[tokio::test]
    async fn a_later_subscriber_is_told_the_committed_name() {
        let mut rib = Rib::new(false).unwrap();
        // No name: nothing to tell.
        assert_eq!(told(&mut subscribe(&mut rib, 1, 0)), []);

        set(&mut rib, "r1");
        commit_end(&mut rib).await;
        assert_eq!(told(&mut subscribe(&mut rib, 2, 0)), [name("r1")]);
        assert_eq!(told(&mut subscribe(&mut rib, 3, 100)), [name("r1")]);

        delete(&mut rib, "r1");
        set(&mut rib, "r2");
        let mut rx = subscribe(&mut rib, 4, 0);
        assert_eq!(told(&mut rx), [name("r1")], "mid-commit");
        commit_end(&mut rib).await;
        assert_eq!(told(&mut rx), [name("r2")]);
    }

    /// With `--feature insomnia` the commit both renames the system and
    /// tells the protocols, and tells them once: the rename is not a
    /// second piece of news when the name itself is new.
    #[tokio::test]
    async fn with_the_feature_the_protocols_are_told_once_per_commit() {
        let scratch = Scratch::new("told-once");
        let mut rib = rib_on(&scratch);
        let mut rx = subscribe(&mut rib, 1, 0);
        set(&mut rib, "r1");
        commit_end(&mut rib).await;
        assert_eq!(told(&mut rx), [name("r1")]);
        assert_eq!(scratch.kernel().as_deref(), Some("r1"));

        delete(&mut rib, "r1");
        commit_end(&mut rib).await;
        assert_eq!(told(&mut rx), [None]);
        assert_eq!(scratch.kernel().as_deref(), Some("localhost"));
    }

    /// The system's name changes at a commit that does not change the
    /// config's: the retry of a failed sync. The protocols are told
    /// again, though the name they are told is the same, because one
    /// with neither a hostname of its own nor a system hostname
    /// advertises the OS name, and that is what moved.
    #[tokio::test]
    async fn a_system_renamed_by_a_retry_is_told_again() {
        let scratch = Scratch::new("told-retry");
        std::fs::create_dir_all(scratch.0.join("hostname")).unwrap();
        let mut rib = rib_on(&scratch);
        let mut rx = subscribe(&mut rib, 1, 0);
        set(&mut rib, "r1");
        commit_end(&mut rib).await;
        // The config's name is news whether or not the system took it.
        assert_eq!(told(&mut rx), [name("r1")]);
        assert_eq!(scratch.kernel(), None);

        std::fs::remove_dir(scratch.0.join("hostname")).unwrap();
        commit_end(&mut rib).await;
        assert_eq!(scratch.kernel().as_deref(), Some("r1"));
        assert_eq!(told(&mut rx), [name("r1")]);

        commit_end(&mut rib).await;
        assert_eq!(told(&mut rx), []);
    }

    /// With the feature, outside the default network namespace: the name
    /// stays a label, and `show hostname` says why.
    #[tokio::test]
    async fn outside_the_default_namespace_show_says_why() {
        let reason = "zebra-rs is not in the default network namespace";
        let mut rib = Rib::new(false).unwrap();
        rib.system_hostname = Some(SystemHostname::refused(reason));
        // Nothing configured: nothing to say.
        commit_end(&mut rib).await;
        assert!(!show(&rib).contains('%'), "{}", show(&rib));

        set(&mut rib, "r1");
        commit_end(&mut rib).await;
        assert_eq!(
            show(&rib),
            format!("r1\n% not applied to the system: {reason}\n")
        );
        let json = show_json(&rib);
        assert_eq!(json["managed"], false);
        assert_eq!(json["reason"], reason);
    }
}

/// `segment-routing sid-interface` (`--feature sdplane`): the device of
/// the local SIDs that have no outgoing interface, and their move when
/// that device changes.
#[cfg(test)]
mod sid_device_tests {
    use super::*;
    use crate::rib::link_ext::LinkFlagsExt;
    use netlink_packet_route::link::LinkFlags;
    use std::collections::VecDeque;

    // No link of the host has these, so the kernel refuses whatever a
    // test asks for on them, also when the tests run as root.
    const SR0: u32 = 4_000_001;
    const RIF0: u32 = 4_000_002;
    const RIF1: u32 = 4_000_003;
    const ADJ: u32 = 4_000_004;
    const LO: u32 = 4_000_005;

    fn link(index: u32, name: &str, up: bool) -> Link {
        let flags = if up {
            LinkFlags::Up | LinkFlags::LowerUp
        } else {
            LinkFlags::empty()
        };
        assert_eq!(flags.is_up(), up);
        Link {
            index,
            name: name.to_string(),
            mtu: 1500,
            original_mtu: 1500,
            metric: 1,
            flags,
            link_type: crate::rib::LinkType::Ethernet,
            label: false,
            mac: None,
            addr4: Vec::new(),
            addr6: Vec::new(),
            master: None,
            vni: None,
            vrf_table: None,
            bridge: false,
            has_port: false,
            vxlan_local: None,
            vxlan_metadata: None,
            parent: None,
            vlan_id: None,
            mtu_error: None,
        }
    }

    fn sid(addr: &str, behavior: SidBehavior) -> Sid {
        Sid {
            addr: addr.parse().unwrap(),
            behavior,
            context: SidContext::None,
            owner: SidOwner::new("isis", 0),
            locator: "LOC1".to_string(),
            allocation_type: crate::rib::SidAllocationType::Dynamic,
            ifindex: 0,
            nh6: None,
            structure: None,
            table_id: 0,
            segs: Vec::new(),
            flavors: 0,
        }
    }

    /// A RIB whose link table has the sr0 dummy and `rif0`.
    fn rib(rif0_up: bool) -> Rib {
        let mut rib = Rib::new(false).expect("rib");
        rib.links.insert(SR0, link(SR0, SR0_DUMMY_NAME, true));
        rib.links.insert(RIF0, link(RIF0, "rif0", rif0_up));
        rib
    }

    fn set_link_up(rib: &mut Rib, ifindex: u32, up: bool) {
        let name = rib.links[&ifindex].name.clone();
        rib.links.insert(ifindex, link(ifindex, &name, up));
    }

    /// The device of a SID of `behavior` that has no next hop.
    fn device(rib: &Rib, behavior: SidBehavior) -> Option<u32> {
        rib.resolve_sid_ifindex(behavior, IpAddr::V6(Ipv6Addr::UNSPECIFIED))
    }

    /// The device of an End.DX6, or an End.DX4, whose next hop is `nh`.
    fn dx_device(rib: &Rib, nh: &str) -> Option<u32> {
        let nh: IpAddr = nh.parse().unwrap();
        let behavior = if nh.is_ipv4() {
            SidBehavior::EndDX4
        } else {
            SidBehavior::EndDX6
        };
        rib.resolve_sid_ifindex(behavior, nh)
    }

    /// Put a route of `rtype` to `prefix` on `ifindex` in the main table.
    fn route(rib: &mut Rib, rtype: RibType, prefix: &str, ifindex: u32) {
        let mut entry = RibEntry::new(rtype);
        entry.set_valid(true);
        if rtype == RibType::Connected {
            entry.ifindex = ifindex;
        } else {
            entry.nexthop = Nexthop::Uni(NexthopUni {
                addr: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                ifindex_origin: Some(ifindex),
                valid: true,
                ..Default::default()
            });
        }
        match prefix.parse::<IpNet>().unwrap() {
            IpNet::V4(prefix) => rib.table.entry(prefix).or_default().push(entry),
            IpNet::V6(prefix) => rib.table_v6.entry(prefix).or_default().push(entry),
        }
    }

    fn connected(rib: &mut Rib, prefix: &str, ifindex: u32) {
        route(rib, RibType::Connected, prefix, ifindex);
    }

    /// Take the connected route to `prefix` out of the main table.
    fn disconnect(rib: &mut Rib, prefix: &str) {
        let connected = |e: &RibEntry| e.rtype == RibType::Connected;
        match prefix.parse::<IpNet>().unwrap() {
            IpNet::V4(prefix) => {
                if let Some(entries) = rib.table.get_mut(&prefix) {
                    entries.retain(|e| !connected(e));
                }
            }
            IpNet::V6(prefix) => {
                if let Some(entries) = rib.table_v6.get_mut(&prefix) {
                    entries.retain(|e| !connected(e));
                }
            }
        }
    }

    fn device_of(rib: &Rib, addr: &str) -> u32 {
        rib.sids[&addr.parse::<Ipv6Addr>().unwrap()].ifindex
    }

    /// The device of the static route to `prefix`.
    fn static_device(rib: &Rib, prefix: &str) -> Option<u32> {
        let prefix: Ipv6Net = prefix.parse().unwrap();
        let entries = rib.table_v6.get(&prefix)?;
        let entry = entries.iter().find(|e| e.rtype == RibType::Static)?;
        match &entry.nexthop {
            Nexthop::Uni(uni) => uni.ifindex_origin,
            _ => None,
        }
    }

    fn static_action(action: SidBehavior, nh6: Option<&str>) -> RibEntry {
        let mut entry = RibEntry::new(RibType::Static);
        entry.distance = 1;
        entry.nexthop = Nexthop::Uni(NexthopUni {
            addr: IpAddr::V6(nh6.map_or(Ipv6Addr::UNSPECIFIED, |a| a.parse().unwrap())),
            weight: 1,
            seg6local_action: Some(action),
            ..Default::default()
        });
        entry
    }

    /// Without the leaf every behavior is where it was: the SIDs with no
    /// outgoing interface and the cross-connects on sr0, the rest on lo
    /// (which this link table has none of).
    #[tokio::test]
    async fn without_the_leaf_the_device_is_sr0() {
        let rib = rib(true);
        for behavior in [
            SidBehavior::End,
            SidBehavior::UN,
            SidBehavior::EndDT4,
            SidBehavior::EndDT6,
            SidBehavior::EndDT46,
            SidBehavior::EndM,
            SidBehavior::EndT,
            SidBehavior::EndB6Encap,
            SidBehavior::EndDX4,
            SidBehavior::EndDX6,
        ] {
            assert_eq!(device(&rib, behavior), Some(SR0), "{behavior:?}");
        }
        assert_eq!(device(&rib, SidBehavior::EndDT2U), None);
    }

    /// With the leaf the SIDs with no outgoing interface are on the
    /// named interface while it is up. The cross-connects stay on sr0:
    /// their device is read as where to send.
    #[tokio::test]
    async fn the_leaf_names_the_device_while_it_is_up() {
        let mut rib = rib(true);
        rib.sid_interface = Some("rif0".to_string());
        for behavior in [
            SidBehavior::End,
            SidBehavior::UN,
            SidBehavior::EndDT4,
            SidBehavior::EndDT6,
            SidBehavior::EndDT46,
            SidBehavior::EndM,
            SidBehavior::EndT,
            SidBehavior::EndB6Encap,
        ] {
            assert_eq!(device(&rib, behavior), Some(RIF0), "{behavior:?}");
        }
        for behavior in [SidBehavior::EndDX4, SidBehavior::EndDX6] {
            assert_eq!(device(&rib, behavior), Some(SR0), "{behavior:?}");
        }

        // The loopback is not taken: the kernel strips a seg6local
        // encapsulation there.
        let mut lo = link(LO, "lo", true);
        lo.flags |= LinkFlags::Loopback;
        rib.links.insert(LO, lo);
        rib.sid_interface = Some("lo".to_string());
        assert_eq!(device(&rib, SidBehavior::End), Some(SR0));
        rib.links.remove(&LO);
        rib.sid_interface = Some("rif0".to_string());

        // Down: the kernel takes no route on it.
        set_link_up(&mut rib, RIF0, false);
        assert_eq!(device(&rib, SidBehavior::End), Some(SR0));
        // Absent, and another name than any link's.
        rib.links.remove(&RIF0);
        assert_eq!(device(&rib, SidBehavior::End), Some(SR0));
    }

    /// A registry SID follows the device: to the interface when the leaf
    /// names it, to sr0 while the interface is down, and back. A SID
    /// whose owner named its interface (End.X) never moves.
    #[tokio::test]
    async fn a_registry_sid_follows_the_device() {
        let mut rib = rib(true);
        rib.links.insert(ADJ, link(ADJ, "adj", true));
        rib.sid_install(sid("fcbb:1::", SidBehavior::End)).await;
        rib.sid_install(sid("fcbb:1:0:0:d6::", SidBehavior::EndDT6))
            .await;
        let mut endx = sid("fcbb:1:0:0:e000::", SidBehavior::EndX);
        endx.ifindex = ADJ;
        endx.nh6 = Some("fe80::2".parse().unwrap());
        rib.sid_install(endx).await;
        assert_eq!(device_of(&rib, "fcbb:1::"), SR0);
        assert_eq!(device_of(&rib, "fcbb:1:0:0:d6::"), SR0);
        assert_eq!(rib.sid_device_sids.len(), 2, "End.X is not one");

        // The commit of `segment-routing sid-interface rif0`.
        let args = Args(VecDeque::from(["rif0".to_string()]));
        rib.sid_interface_config_exec(args, ConfigOp::Set);
        assert_eq!(
            device_of(&rib, "fcbb:1::"),
            SR0,
            "not before the commit's end"
        );
        rib.sid_interface_commit().await;
        assert_eq!(device_of(&rib, "fcbb:1::"), RIF0);
        assert_eq!(device_of(&rib, "fcbb:1:0:0:d6::"), RIF0);
        assert_eq!(device_of(&rib, "fcbb:1:0:0:e000::"), ADJ);
        // The line of `show ipv6 route` moved with it.
        let prefix: Ipv6Net = "fcbb:1::/128".parse().unwrap();
        assert_eq!(rib.table_v6.get(&prefix).unwrap()[0].ifindex, RIF0);

        // The interface goes down, and comes back.
        set_link_up(&mut rib, RIF0, false);
        rib.sid_device_link_event("rif0").await;
        assert_eq!(device_of(&rib, "fcbb:1::"), SR0);
        set_link_up(&mut rib, RIF0, true);
        rib.sid_device_link_event("rif0").await;
        assert_eq!(device_of(&rib, "fcbb:1::"), RIF0);

        // Another link's event moves nothing, whatever its state.
        set_link_up(&mut rib, RIF0, false);
        rib.sid_device_link_event("adj").await;
        assert_eq!(device_of(&rib, "fcbb:1::"), RIF0, "not rif0's event");
        set_link_up(&mut rib, RIF0, true);

        // The leaf names another interface, then none.
        rib.links.insert(RIF1, link(RIF1, "rif1", true));
        let args = Args(VecDeque::from(["rif1".to_string()]));
        rib.sid_interface_config_exec(args, ConfigOp::Set);
        rib.sid_interface_commit().await;
        assert_eq!(device_of(&rib, "fcbb:1::"), RIF1);
        let args = Args(VecDeque::from(["rif1".to_string()]));
        rib.sid_interface_config_exec(args, ConfigOp::Delete);
        rib.sid_interface_commit().await;
        assert_eq!(device_of(&rib, "fcbb:1::"), SR0);
        assert_eq!(device_of(&rib, "fcbb:1:0:0:d6::"), SR0);
        assert_eq!(device_of(&rib, "fcbb:1:0:0:e000::"), ADJ);
    }

    /// A SID installed after the leaf is on the interface at once, and
    /// one whose interface appears later moves when it does.
    #[tokio::test]
    async fn a_sid_waits_on_sr0_for_the_interface() {
        let mut rib = rib(true);
        rib.links.remove(&RIF0);
        rib.sid_interface = Some("rif0".to_string());
        rib.sid_install(sid("fcbb:1::", SidBehavior::End)).await;
        assert_eq!(device_of(&rib, "fcbb:1::"), SR0);

        rib.links.insert(RIF0, link(RIF0, "rif0", true));
        rib.sid_device_link_event("rif0").await;
        assert_eq!(device_of(&rib, "fcbb:1::"), RIF0);

        rib.sid_install(sid("fcbb:1:0:0:d4::", SidBehavior::EndDT4))
            .await;
        assert_eq!(device_of(&rib, "fcbb:1:0:0:d4::"), RIF0);
    }

    /// The next-hop group of a SID is held by its device: a move lets
    /// go of the old one, and an uninstall after it of the new one.
    #[tokio::test]
    async fn a_move_carries_the_group_reference() {
        let mut rib = rib(true);
        rib.sid_install(sid("fcbb:1::", SidBehavior::End)).await;
        let refs = |rib: &mut Rib, ifindex: u32| {
            let uni = NexthopUni {
                addr: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                ifindex_origin: Some(ifindex),
                seg6local_action: Some(SidBehavior::End),
                ..Default::default()
            };
            rib.nmap
                .fetch(&uni, RT_TABLE_MAIN)
                .map_or(0, |group| group.refcnt())
        };
        assert_eq!((refs(&mut rib, SR0), refs(&mut rib, RIF0)), (1, 0));

        rib.sid_interface = Some("rif0".to_string());
        rib.sid_device_sync().await;
        assert_eq!((refs(&mut rib, SR0), refs(&mut rib, RIF0)), (0, 1));

        rib.sid_uninstall("fcbb:1::".parse().unwrap()).await;
        assert_eq!((refs(&mut rib, SR0), refs(&mut rib, RIF0)), (0, 0));
        assert!(rib.sid_device_sids.is_empty());
    }

    /// A SID redirected to its protector has no seg6local route to move.
    /// It stays redirected, and its device of record is the new one, for
    /// the restore.
    #[tokio::test]
    async fn a_redirected_sid_moves_on_record_only() {
        let mut rib = rib(true);
        let addr: Ipv6Addr = "fcbb:1:0:0:46::".parse().unwrap();
        rib.sid_install(sid("fcbb:1:0:0:46::", SidBehavior::EndDT46))
            .await;
        let mirror: Ipv6Addr = "fcbb:9::1".parse().unwrap();
        rib.redirected_sids.insert(addr, mirror);

        rib.sid_interface = Some("rif0".to_string());
        rib.sid_device_sync().await;
        assert_eq!(rib.sids[&addr].ifindex, RIF0);
        assert_eq!(rib.redirected_sids.get(&addr), Some(&mirror));
        assert!(rib.sid_device_sids.contains(&addr));
    }

    /// A static route whose action and device are those of a registry
    /// SID shares its next-hop group, and is valid as soon as it is
    /// added. The group used to be left for the next next-hop sync to
    /// mark valid, a second later; a move of the device would have taken
    /// such a route away for that second.
    #[tokio::test]
    async fn a_static_route_sharing_a_sids_group_is_valid_at_once() {
        let mut rib = rib(true);
        rib.sid_install(sid("fcbb:1::", SidBehavior::End)).await;
        let prefix: Ipv6Net = "fcbb:1:0:0:1::/128".parse().unwrap();
        rib.ipv6_route_add(
            &prefix,
            static_action(SidBehavior::End, None),
            RT_TABLE_MAIN,
        )
        .await;
        let valid = |rib: &Rib| {
            rib.table_v6.get(&prefix).is_some_and(|entries| {
                entries
                    .iter()
                    .any(|e| e.rtype == RibType::Static && e.is_valid())
            })
        };
        assert!(valid(&rib), "on sr0");

        rib.sid_interface = Some("rif0".to_string());
        rib.sid_device_sync().await;
        assert_eq!(static_device(&rib, "fcbb:1:0:0:1::/128"), Some(RIF0));
        assert!(valid(&rib), "after the move");
    }

    /// A static route with an `action` follows the device as a registry
    /// SID does. An End.DX6 one stays on sr0.
    #[tokio::test]
    async fn a_static_action_route_follows_the_device() {
        let mut rib = rib(true);
        let dt6: Ipv6Net = "fcbb:5::d6/128".parse().unwrap();
        let dx6: Ipv6Net = "fcbb:5::e6/128".parse().unwrap();
        rib.ipv6_route_add(
            &dt6,
            static_action(SidBehavior::EndDT6, None),
            RT_TABLE_MAIN,
        )
        .await;
        rib.ipv6_route_add(
            &dx6,
            static_action(SidBehavior::EndDX6, Some("2001:db8:20::2")),
            RT_TABLE_MAIN,
        )
        .await;
        assert_eq!(static_device(&rib, "fcbb:5::d6/128"), Some(SR0));
        assert_eq!(static_device(&rib, "fcbb:5::e6/128"), Some(SR0));

        rib.sid_interface = Some("rif0".to_string());
        rib.sid_device_sync().await;
        assert_eq!(static_device(&rib, "fcbb:5::d6/128"), Some(RIF0));
        assert_eq!(static_device(&rib, "fcbb:5::e6/128"), Some(SR0));
        // One static entry for the prefix, as before the move.
        let statics = rib.table_v6.get(&dt6).map_or(0, |entries| {
            entries
                .iter()
                .filter(|e| e.rtype == RibType::Static)
                .count()
        });
        assert_eq!(statics, 1);

        set_link_up(&mut rib, RIF0, false);
        rib.sid_device_link_event("rif0").await;
        assert_eq!(static_device(&rib, "fcbb:5::d6/128"), Some(SR0));

        // A static route added while the interface is up is on it.
        set_link_up(&mut rib, RIF0, true);
        rib.sid_device_link_event("rif0").await;
        let end: Ipv6Net = "fcbb:5::1/128".parse().unwrap();
        rib.ipv6_route_add(&end, static_action(SidBehavior::End, None), RT_TABLE_MAIN)
            .await;
        assert_eq!(static_device(&rib, "fcbb:5::1/128"), Some(RIF0));
        assert_eq!(static_device(&rib, "fcbb:5::d6/128"), Some(RIF0));
    }

    /// Without `--feature sdplane` a cross-connect is on sr0 wherever
    /// its next hop is.
    #[tokio::test]
    async fn a_cross_connect_is_on_sr0_without_the_feature() {
        let mut rib = rib(true);
        connected(&mut rib, "2001:db8:20::/64", RIF0);
        connected(&mut rib, "192.0.2.0/24", RIF0);
        assert_eq!(dx_device(&rib, "2001:db8:20::2"), Some(SR0));
        assert_eq!(dx_device(&rib, "192.0.2.2"), Some(SR0));
    }

    /// With the feature a cross-connect is on the interface its next hop
    /// is connected on, End.DX4 by the IPv4 table and End.DX6 by the
    /// IPv6 one, and on sr0 when there is no such interface.
    #[tokio::test]
    async fn the_feature_puts_a_cross_connect_on_its_next_hops_interface() {
        let mut rib = rib(true);
        rib.sdplane = true;
        rib.links.insert(RIF1, link(RIF1, "rif1", true));
        connected(&mut rib, "2001:db8:20::/64", RIF1);
        connected(&mut rib, "192.0.2.0/24", RIF1);
        assert_eq!(dx_device(&rib, "2001:db8:20::2"), Some(RIF1));
        assert_eq!(dx_device(&rib, "192.0.2.2"), Some(RIF1));

        // `sid-interface` is for the SIDs with no outgoing interface: a
        // cross-connect is not on it.
        rib.sid_interface = Some("rif0".to_string());
        assert_eq!(device(&rib, SidBehavior::End), Some(RIF0));
        assert_eq!(dx_device(&rib, "2001:db8:20::2"), Some(RIF1));
        rib.sid_interface = None;

        // No route covers the next hop.
        assert_eq!(dx_device(&rib, "2001:db8:99::2"), Some(SR0));
        assert_eq!(dx_device(&rib, "198.51.100.2"), Some(SR0));
        // No next hop at all.
        assert_eq!(device(&rib, SidBehavior::EndDX6), Some(SR0));
        // Behind a gateway: the route that covers it is not a connected
        // one, and the next hop is no adjacency of the gateway's
        // interface.
        route(&mut rib, RibType::Isis, "2001:db8:30::/64", RIF1);
        route(&mut rib, RibType::Static, "203.0.113.0/24", RIF1);
        assert_eq!(dx_device(&rib, "2001:db8:30::2"), Some(SR0));
        assert_eq!(dx_device(&rib, "203.0.113.2"), Some(SR0));
        // Link-local: every interface has a route for it.
        connected(&mut rib, "fe80::/64", RIF1);
        assert_eq!(dx_device(&rib, "fe80::2"), Some(SR0));

        // The interface is down, or not in the link table.
        set_link_up(&mut rib, RIF1, false);
        assert_eq!(dx_device(&rib, "2001:db8:20::2"), Some(SR0));
        rib.links.remove(&RIF1);
        assert_eq!(dx_device(&rib, "192.0.2.2"), Some(SR0));

        // The loopback: one of the router's own addresses.
        let mut lo = link(LO, "lo", true);
        lo.flags |= LinkFlags::Loopback;
        rib.links.insert(LO, lo);
        connected(&mut rib, "2001:db8:1::1/128", LO);
        assert_eq!(dx_device(&rib, "2001:db8:1::1"), Some(SR0));
    }

    /// A static End.DX6 and End.DX4 follow the connected route of their
    /// next hop: on sr0 until it is there, on its interface while it is,
    /// and on sr0 again when it goes.
    #[tokio::test]
    async fn a_static_cross_connect_follows_its_next_hop() {
        let mut rib = rib(true);
        rib.sdplane = true;
        rib.sid_interface = Some("rif0".to_string());
        rib.links.insert(RIF1, link(RIF1, "rif1", true));
        let dx6: Ipv6Net = "fcbb:5::e6/128".parse().unwrap();
        let dx4: Ipv6Net = "fcbb:5::e4/128".parse().unwrap();
        rib.ipv6_route_add(
            &dx6,
            static_action(SidBehavior::EndDX6, Some("2001:db8:20::2")),
            RT_TABLE_MAIN,
        )
        .await;
        let mut entry = static_action(SidBehavior::EndDX4, None);
        if let Nexthop::Uni(uni) = &mut entry.nexthop {
            uni.addr = "192.0.2.2".parse().unwrap();
        }
        rib.ipv6_route_add(&dx4, entry, RT_TABLE_MAIN).await;
        assert_eq!(static_device(&rib, "fcbb:5::e6/128"), Some(SR0));
        assert_eq!(static_device(&rib, "fcbb:5::e4/128"), Some(SR0));

        // The addresses come: what a resolve of the RIB finds.
        connected(&mut rib, "2001:db8:20::/64", RIF1);
        connected(&mut rib, "192.0.2.0/24", RIF1);
        rib.sid_device_sync().await;
        assert_eq!(static_device(&rib, "fcbb:5::e6/128"), Some(RIF1));
        assert_eq!(static_device(&rib, "fcbb:5::e4/128"), Some(RIF1));
        // The next hops are the configured ones still.
        let nh = |rib: &Rib, prefix: &Ipv6Net| -> Option<IpAddr> {
            let entries = rib.table_v6.get(prefix)?;
            let entry = entries.iter().find(|e| e.rtype == RibType::Static)?;
            match &entry.nexthop {
                Nexthop::Uni(uni) => Some(uni.addr),
                _ => None,
            }
        };
        assert_eq!(nh(&rib, &dx6), Some("2001:db8:20::2".parse().unwrap()));
        assert_eq!(nh(&rib, &dx4), Some("192.0.2.2".parse().unwrap()));

        // One of them goes.
        disconnect(&mut rib, "192.0.2.0/24");
        rib.sid_device_sync().await;
        assert_eq!(static_device(&rib, "fcbb:5::e6/128"), Some(RIF1));
        assert_eq!(static_device(&rib, "fcbb:5::e4/128"), Some(SR0));

        // A route added while the next hop is connected is there at once.
        let other: Ipv6Net = "fcbb:5::e7/128".parse().unwrap();
        rib.ipv6_route_add(
            &other,
            static_action(SidBehavior::EndDX6, Some("2001:db8:20::3")),
            RT_TABLE_MAIN,
        )
        .await;
        assert_eq!(static_device(&rib, "fcbb:5::e7/128"), Some(RIF1));
    }

    /// The static routes with an `action` are known by prefix, for the
    /// sync not to walk the table: in at the add, out when the route is
    /// replaced by one without an action, and out at the delete.
    #[tokio::test]
    async fn the_static_action_routes_are_indexed() {
        let mut rib = rib(true);
        let prefix: Ipv6Net = "fcbb:5::d6/128".parse().unwrap();
        rib.ipv6_route_add(
            &prefix,
            static_action(SidBehavior::EndDT6, None),
            RT_TABLE_MAIN,
        )
        .await;
        assert!(rib.static_sid_routes.contains(&prefix));

        let mut plain = RibEntry::new(RibType::Static);
        plain.distance = 1;
        plain.nexthop = Nexthop::Uni(NexthopUni {
            addr: "2001:db8:20::2".parse().unwrap(),
            weight: 1,
            ..Default::default()
        });
        rib.ipv6_route_add(&prefix, plain.clone(), RT_TABLE_MAIN)
            .await;
        assert!(!rib.static_sid_routes.contains(&prefix), "no action now");

        rib.ipv6_route_add(
            &prefix,
            static_action(SidBehavior::EndDX6, None),
            RT_TABLE_MAIN,
        )
        .await;
        assert!(rib.static_sid_routes.contains(&prefix));
        // Another protocol's route to the prefix is not the static one.
        let mut isis = RibEntry::new(RibType::Isis);
        isis.nexthop = plain.nexthop.clone();
        rib.ipv6_route_del(&prefix, isis, RT_TABLE_MAIN).await;
        assert!(rib.static_sid_routes.contains(&prefix));
        rib.ipv6_route_del(&prefix, RibEntry::new(RibType::Static), RT_TABLE_MAIN)
            .await;
        assert!(rib.static_sid_routes.is_empty());
    }

    /// A cross-connect SID of the registry whose owner named no interface
    /// follows its next hop as a static one does.
    #[tokio::test]
    async fn a_registry_cross_connect_follows_its_next_hop() {
        let mut rib = rib(true);
        rib.sdplane = true;
        rib.links.insert(RIF1, link(RIF1, "rif1", true));
        let mut dx6 = sid("fcbb:1:0:0:e6::", SidBehavior::EndDX6);
        dx6.nh6 = Some("2001:db8:20::2".parse().unwrap());
        rib.sid_install(dx6).await;
        assert_eq!(device_of(&rib, "fcbb:1:0:0:e6::"), SR0);

        connected(&mut rib, "2001:db8:20::/64", RIF1);
        rib.sid_device_sync().await;
        assert_eq!(device_of(&rib, "fcbb:1:0:0:e6::"), RIF1);

        disconnect(&mut rib, "2001:db8:20::/64");
        rib.sid_device_sync().await;
        assert_eq!(device_of(&rib, "fcbb:1:0:0:e6::"), SR0);
    }

    /// A protocol subscribed to `rib`: its end of the channel.
    fn subscribe(rib: &mut Rib, id: u32) -> UnboundedReceiver<RibRx> {
        let (tx, rx) = mpsc::unbounded_channel();
        rib.subscribe(
            crate::rib::client::ProtoId::from_raw(id),
            tx,
            "isis".to_string(),
            0,
            false,
        );
        rx
    }

    /// The SID devices `rx` was told since the last call, in order.
    fn told(rx: &mut UnboundedReceiver<RibRx>) -> Vec<String> {
        std::iter::from_fn(|| rx.try_recv().ok())
            .filter_map(|msg| match msg {
                RibRx::SidDevice(name) => Some(name),
                _ => None,
            })
            .collect()
    }

    /// The protocols are told the SID device when it changes, once each
    /// time, and one that subscribes later is told what it is. While the
    /// SIDs never left sr0 nobody is told anything: sr0 is what a
    /// protocol takes it to be.
    #[tokio::test]
    async fn the_protocols_are_told_the_sid_device() {
        let mut rib = rib(true);
        let mut early = subscribe(&mut rib, 1);
        rib.sid_install(sid("fcbb:1::", SidBehavior::End)).await;
        rib.sid_device_sync().await;
        assert!(told(&mut early).is_empty(), "sr0, and never told");

        let args = Args(VecDeque::from(["rif0".to_string()]));
        rib.sid_interface_config_exec(args, ConfigOp::Set);
        rib.sid_interface_commit().await;
        assert_eq!(told(&mut early), ["rif0"]);
        // Nothing changed: nothing is said.
        rib.sid_device_sync().await;
        rib.sid_device_link_event("rif0").await;
        assert!(told(&mut early).is_empty());

        // Subscribed after the move: told at once.
        let mut late = subscribe(&mut rib, 2);
        assert_eq!(told(&mut late), ["rif0"]);

        // Down, and the SIDs are on sr0: that is said now, since rif0 was.
        set_link_up(&mut rib, RIF0, false);
        rib.sid_device_link_event("rif0").await;
        assert_eq!(told(&mut early), ["sr0"]);
        assert_eq!(told(&mut late), ["sr0"]);
        set_link_up(&mut rib, RIF0, true);
        rib.sid_device_link_event("rif0").await;
        assert_eq!(told(&mut early), ["rif0"]);

        // The leaf is deleted.
        let args = Args(VecDeque::from(["rif0".to_string()]));
        rib.sid_interface_config_exec(args, ConfigOp::Delete);
        rib.sid_interface_commit().await;
        assert_eq!(told(&mut early), ["sr0"]);
        assert_eq!(told(&mut late), ["rif0", "sr0"]);
    }

    /// A local SID is in the IPv6 table for `show ipv6 route` to list, and
    /// it reaches an engine as a SID, from the tee's own record of them
    /// (`CradleFib::replay`). The walk for an engine which came up passes
    /// it by: sent as a route it would be one out of the seg6 device, which
    /// an engine has no port for, or out of the link of an adjacency SID,
    /// which would take the place of the SID.
    #[tokio::test]
    async fn the_walk_for_the_engine_passes_a_local_sid_by() {
        const ENGINE: &str = "unix:/nonexistent/zebra-rs-test/cradle.sock";
        let up = || Message::CradleEngineUp {
            endpoint: ENGINE.to_string(),
            resync: true,
        };
        let mut rib = rib(true);
        rib.fib_handle.set_cradle(Some(ENGINE));
        let stats = rib.fib_handle.cradle.as_ref().unwrap().tee_stats();
        let queued = || stats.queued.load(std::sync::atomic::Ordering::Relaxed);

        // What an engine which comes up is sent when there is no SID.
        rib.process_msg(up(), RT_TABLE_MAIN).await;
        let before = queued();
        rib.process_msg(up(), RT_TABLE_MAIN).await;
        let without = queued() - before;

        let mut decap = sid("fcbb:bbbb:1:40::", SidBehavior::EndDT46);
        decap.ifindex = SR0;
        let mut adj = sid("fcbb:bbbb:1:e000::", SidBehavior::UA);
        adj.ifindex = RIF0;
        adj.nh6 = Some("2001:db8:12::2".parse().unwrap());
        rib.sid_rib_insert(&decap);
        rib.sid_rib_insert(&adj);
        assert_eq!(rib.table_v6.iter().count(), 2);
        let before = queued();
        rib.process_msg(up(), RT_TABLE_MAIN).await;
        assert_eq!(queued() - before, without, "nothing for the SIDs");

        // A route to the same prefix is sent, whichever comes first.
        let prefix: Ipv6Net = "fcbb:bbbb:1:40::/128".parse().unwrap();
        let mut route = RibEntry::new(RibType::Isis);
        route.set_valid(true);
        route.set_selected(true);
        route.set_fib(true);
        route.nexthop = Nexthop::Uni(NexthopUni {
            addr: "fe80::2".parse().unwrap(),
            ifindex_origin: Some(RIF0),
            valid: true,
            ..Default::default()
        });
        rib.table_v6.entry(prefix).or_default().push(route);
        let before = queued();
        rib.process_msg(up(), RT_TABLE_MAIN).await;
        assert!(queued() - before > without, "the route is sent");
    }
}

#[cfg(test)]
mod vrf_going_tests {
    //! A VRF's deletion is announced before it is carried out
    //! (`RibRx::VrfGoing`), and the RIB waits for its subscribers.
    use super::*;
    use crate::rib::api::RibRx;
    use crate::rib::client::ProtoId;
    use std::time::Duration;
    use tokio::sync::mpsc::unbounded_channel;
    use tokio::time::Instant;

    /// A VRF that is not in the kernel: nothing of the host is touched
    /// when it goes.
    const NAME: &str = "zz-ut-vrf-gone";

    /// A VRF record as `Message::VrfAdd` leaves it.
    fn vrf_record() -> crate::rib::vrf::Vrf {
        crate::rib::vrf::Vrf {
            name: NAME.to_string(),
            table_id: 4_000_001,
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
        }
    }

    fn vrf_del() -> Message {
        Message::VrfDel { name: NAME.into() }
    }

    /// The RIB says a VRF is going before it takes it apart, and waits
    /// for its subscribers: `VrfDel` is sent after the last hold is
    /// dropped, not before, and after 200 ms whatever is held.
    #[tokio::test(start_paused = true)]
    async fn a_vrf_is_announced_and_waited_for_before_it_is_deleted() {
        let mut rib = Rib::new(false).expect("rib");
        let (tx, mut rx) = unbounded_channel();
        rib.client_registry
            .register_with_id(ProtoId::from_raw(0), "rpki", tx, 0, false);

        // A VRF that is not known is not announced, and not waited for.
        let started = Instant::now();
        rib.process_msg(vrf_del(), RT_TABLE_MAIN).await;
        assert!(rx.try_recv().is_err());
        assert_eq!(started.elapsed(), Duration::ZERO);

        // The subscriber keeps its hold for 50 ms. Until it lets go the
        // RIB has sent nothing else.
        rib.vrfs.insert(NAME.to_string(), vrf_record());
        let subscriber = tokio::spawn(async move {
            let going = rx.recv().await.expect("told");
            assert!(matches!(&going, RibRx::VrfGoing { name, .. } if name == NAME));
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert!(rx.try_recv().is_err(), "deleted under a hold");
            drop(going);
            let gone = rx.recv().await.expect("told");
            assert_eq!(gone, RibRx::VrfDel { name: NAME.into() });
            rx
        });
        let started = Instant::now();
        rib.process_msg(vrf_del(), RT_TABLE_MAIN).await;
        assert_eq!(started.elapsed(), Duration::from_millis(50));
        assert!(!rib.vrfs.contains_key(NAME));
        let mut rx = subscriber.await.unwrap();

        // A subscriber that does not let go is waited for 200 ms, and
        // the VRF goes all the same.
        rib.vrfs.insert(NAME.to_string(), vrf_record());
        let started = Instant::now();
        rib.process_msg(vrf_del(), RT_TABLE_MAIN).await;
        assert_eq!(started.elapsed(), Duration::from_millis(200));
        assert!(!rib.vrfs.contains_key(NAME));
        let going = rx.try_recv().expect("told");
        assert!(matches!(&going, RibRx::VrfGoing { name, .. } if name == NAME));
        assert_eq!(rx.try_recv(), Ok(RibRx::VrfDel { name: NAME.into() }));
    }

    /// The VRF bindings of a commit are looked at after its VRFs. A VRF
    /// deleted together with its bindings is announced, and deleted,
    /// while its interfaces are still in it; sent as the lines came,
    /// the interface would be out of the VRF first, and what a
    /// subscriber closes at the announcement would have no way out.
    #[tokio::test]
    async fn the_vrf_bindings_of_a_commit_follow_its_vrfs() {
        use crate::config::{Args, ConfigOp, ConfigRequest};
        use std::collections::VecDeque;
        const IFNAME: &str = "zz-ut-if";
        let args = |a: &[&str]| Args(a.iter().map(|s| s.to_string()).collect::<VecDeque<_>>());
        let commit_end = || ConfigRequest::new(Vec::new(), ConfigOp::CommitEnd);
        let sent = |rib: &mut Rib| -> Vec<Message> {
            std::iter::from_fn(|| rib.rx.try_recv().ok()).collect()
        };

        // A commit that binds, with the VRF it binds to: the line sends
        // nothing, and the binding follows the VRF when the commit ends.
        let mut rib = Rib::new(false).expect("rib");
        link_config_exec(
            &mut rib,
            "/interface/vrf".into(),
            args(&[IFNAME, NAME]),
            ConfigOp::Set,
        )
        .await
        .unwrap();
        assert!(sent(&mut rib).is_empty(), "at the line");
        rib.vrf_config
            .exec("/vrf".into(), args(&[NAME]), ConfigOp::Set)
            .unwrap();
        rib.process_cm_msg(commit_end()).await;
        let got = sent(&mut rib);
        assert!(
            matches!(got.first(), Some(Message::VrfAdd { name }) if name == NAME),
            "of {} sent",
            got.len()
        );
        assert!(
            matches!(
                got.last(),
                Some(Message::LinkVrfBind { ifname, vrf: Some(vrf) })
                    if ifname == IFNAME && vrf == NAME
            ),
            "of {} sent",
            got.len()
        );

        // A commit that deletes both, the binding's line first.
        link_config_exec(
            &mut rib,
            "/interface/vrf".into(),
            args(&[IFNAME, NAME]),
            ConfigOp::Delete,
        )
        .await
        .unwrap();
        assert!(sent(&mut rib).is_empty(), "at the line");
        rib.vrf_config
            .exec("/vrf".into(), args(&[NAME]), ConfigOp::Delete)
            .unwrap();
        rib.process_cm_msg(commit_end()).await;
        let got = sent(&mut rib);
        assert!(
            matches!(
                got.as_slice(),
                [Message::VrfDel { name }, Message::LinkVrfBind { ifname, vrf: None }]
                    if name == NAME && ifname == IFNAME
            ),
            "of {} sent",
            got.len()
        );

        // A commit that ends with no binding in it sends none again.
        rib.process_cm_msg(commit_end()).await;
        assert!(sent(&mut rib).is_empty());
    }
}

#[cfg(test)]
#[path = "tests/vrf_leftover.rs"]
mod vrf_leftover_tests;

#[cfg(test)]
#[path = "tests/vrf_foreign.rs"]
mod vrf_foreign_tests;
