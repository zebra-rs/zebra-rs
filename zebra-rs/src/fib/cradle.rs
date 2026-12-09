//! Optional tee of FIB route installs into the **cradle** eBPF data plane.
//!
//! Enabled by `system cradle enabled true`; the endpoint is the
//! `system cradle grpc-endpoint` override or the default `unix:cradle/grpc`
//! (the `CRADLE_GRPC` env var is a startup fallback). When active, the RIB
//! installs are also pushed to a running `cradle` via its gRPC control API, so
//! zebra-rs-computed routes (static, BGP, OSPF, IS-IS, …) program the eBPF FIB
//! in addition to the kernel. This is the zebra-rs side of the cradle-rs
//! integration.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use tokio::sync::Mutex;
use tonic::metadata::MetadataValue;
use tonic::service::interceptor::InterceptedService;
use tonic::transport::Channel;

pub mod pb {
    tonic::include_proto!("cradle.v1");
}
use pb::cradle_client::CradleClient;

mod queue;
pub(crate) use queue::TeeStats;

/// Mirrors `cradle_common::FIB_F_ECMP` (data-plane ABI; kept local so this file
/// has no dependency on the cradle crates).
const FIB_F_ECMP: u32 = 1 << 3;
/// Mirrors `cradle_common::MPLS_OP_*` — the ILM `action` values.
pub const MPLS_OP_SWAP: u32 = 0;
pub const MPLS_OP_POP_L3: u32 = 1;
/// Pop an EVPN-over-MPLS EVI service label and bridge the exposed Ethernet
/// frame; the ILM's `vrf_table_id` carries the bridge domain rather than a
/// VRF table (the same field reuse cradle applies to `End.DT2U`).
pub const MPLS_OP_POP_L2: u32 = 3;

/// An EVPN symmetric-IRB VXLAN L3 encap leg: `(remote VTEP, L3VNI, remote
/// router MAC)`. `Some` on a member marks it a VXLAN-encapsulated nexthop
/// (the underlay adjacency rides in the leg's `gateway`/`oif`); mutually
/// exclusive with `segs`/`labels`.
pub type VxlanLeg = (std::net::IpAddr, u32, [u8; 6]);

/// A teed nexthop leaf: `(link gateway, oif, MPLS out-labels, SRv6 segment
/// list, SRv6 encap mode, VXLAN L3 encap)`. A non-empty `segs` makes it an
/// SRv6 (v6-underlay) nexthop regardless of the route's family; a `Some`
/// VXLAN leg makes it a symmetric-IRB VXLAN nexthop; `labels`/`segs`/`vxlan`
/// are mutually exclusive.
pub type Leaf = (
    Option<IpAddr>,
    u32,
    Vec<u32>,
    Vec<Ipv6Addr>,
    u32,
    Option<VxlanLeg>,
);

/// A teed route member: a leaf plus an optional fast-reroute backup leaf
/// (`Nexthop::Protect` — the backup carries the TI-LFA repair: packed uSID
/// carriers + H.Insert for SRv6, the repair label stack for SR-MPLS).
/// Backups never nest.
type Member = (
    Option<IpAddr>,
    u32,
    Vec<u32>,
    Vec<Ipv6Addr>,
    u32,
    Option<VxlanLeg>,
    Option<Leaf>,
);

/// Desired-state mirror of every teed object class, keyed exactly like the
/// corresponding `*_del` signature. Recorded as ops flow through the tee
/// and replayed wholesale into a fresh engine by [`CradleFib::replay`] — a
/// supervised respawn (or adopted takeover) starts with empty maps, and
/// without a replay the datapath would stay empty until natural route
/// churn. Ports are deliberately absent: the `system ebpf` supervisor task
/// owns port desired-state and re-applies it on the same engine-up edge.
#[derive(Default, Clone)]
struct CradleMirror {
    /// (prefix, kernel table) → route members.
    routes4: HashMap<(Ipv4Net, u32), Vec<Member>>,
    routes6: HashMap<(Ipv6Net, u32), Vec<Member>>,
    /// in-label → (action, vrf_table_id, gw, oif, out-labels).
    ilm: HashMap<u32, (u32, u32, Option<IpAddr>, u32, Vec<u32>)>,
    /// SID prefix → (behavior, DX adjacency, oif) — config-static seg6local.
    static_sids: HashMap<Ipv6Net, (crate::rib::SidBehavior, Option<IpAddr>, u32)>,
    /// (SID address, prefix len) → (registry Sid, ifindex).
    local_sids: HashMap<(Ipv6Addr, u8), (crate::rib::Sid, u32)>,
    /// (outer dst, teid) → decap table (original kernel table id).
    gtp_pdrs: HashMap<(IpAddr, u32, u32), u32>,
    /// (UE prefix, kernel table) → (gtp_src, gtp_dst, teid, underlay gw, oif).
    gtp_encaps: HashMap<(IpNet, u32), (IpAddr, IpAddr, u32, Option<IpAddr>, u32)>,
    /// (bridge domain, mac) → remote End.DT2U/DT2M service SID.
    fdb: HashMap<(u32, [u8; 6]), Ipv6Addr>,
    /// (bridge domain, remote End.DT2M SID) flood-set memberships.
    repl_slots: HashSet<(u32, Ipv6Addr)>,
    /// EVPN/VXLAN counterparts of `fdb`/`repl_slots`: (bridge domain, mac) →
    /// remote VTEP (Type-2), and (bridge domain, remote VTEP) flood-set
    /// memberships (Type-3). A `(vni, mac)` key is in exactly one of `fdb` /
    /// `fdb_vxlan` depending on the received route's encap.
    fdb_vxlan: HashMap<(u32, [u8; 6]), IpAddr>,
    repl_slots_vxlan: HashSet<(u32, IpAddr)>,
    /// EVPN-over-MPLS counterparts: (bridge domain, mac) → (remote PE, that
    /// PE's EVI service label), and the per-(bd, PE) BUM replication slots
    /// with their BUM label. A `(vni, mac)` key lives in exactly one of
    /// `fdb` / `fdb_vxlan` / `fdb_mpls`, per the received route's encap.
    fdb_mpls: HashMap<(u32, [u8; 6]), (IpAddr, u32)>,
    repl_slots_mpls: HashSet<(u32, IpAddr, u32)>,
    /// RFC 7432 §8.3 (MPLS): ESI-label replication slots, per
    /// `(bd, peer PE, its BUM label, ESI, its ESI label for the segment)`.
    repl_slots_mpls_es: HashSet<(u32, IpAddr, u32, String, u32)>,
    /// RFC 9524 Replication segments (operator `replication-segment` config):
    /// local End.Replicate SID → (hop-limit threshold, downstream branches
    /// `(sid, nexthop_id, local)`). Replayed as `SetReplSeg` on engine restart.
    repl_segs: HashMap<Ipv6Addr, (u8, Vec<(Ipv6Addr, u32, bool)>)>,
    /// L2VNI ↔ bridge-domain bindings (bd == vni today) for `SetVni` replay,
    /// and the fabric-wide local VTEP source for `SetVtepSource`.
    vnis: HashMap<u32, u32>,
    /// L3VNI ↔ VRF bindings (symmetric IRB): vni → (vrf_table_id, rmac).
    vnis_l3: HashMap<u32, (u32, [u8; 6])>,
    /// One slot per address family, mirroring cradle's own pair of
    /// `VXLAN_SRC`/`VXLAN_SRC6` slots — a dual-stack fabric sets both and
    /// a respawn replay must restore both.
    vtep_source: Option<Ipv4Addr>,
    vtep_source6: Option<Ipv6Addr>,
    /// (AC port, vid, dx2v table) → (remote endpoint — SID, VTEP+VNI or
    /// PE+label, local decap SID, local decap VNI, local decap label).
    #[allow(clippy::type_complexity)]
    xconnects: HashMap<
        (String, u16, u32),
        (
            crate::rib::XconnectRemote,
            Option<Ipv6Addr>,
            Option<u32>,
            Option<u32>,
        ),
    >,
    /// (mirror context, protected prefix) → reproduction VRF table.
    mirror_routes: HashMap<(u32, Ipv6Net), u32>,
    /// (neighbor ip, oif) → mac. Grow-only, like the upstream tee (no
    /// neighbor delete exists).
    neighbors: HashMap<(IpAddr, u32), [u8; 6]>,
    /// EVPN multihoming: Ethernet Segment (colon-hex ESI) → its local access
    /// port names and our RFC 7432 §8.3 ESI label (0 = none)
    /// (`SetEthernetSegment`, replace semantics).
    es_ports: HashMap<String, (Vec<String>, u32)>,
    /// EVPN multihoming: the `(ESI, bridge domain)` pairs where this PE is
    /// NOT the Designated Forwarder (`SetEsRole{df: false}` — the non-DF BUM
    /// filter). Only non-DF roles are kept: cradle holds no row for a DF
    /// ("no role = forward"), so replaying `df = true` would be a no-op.
    es_nondf: HashMap<(String, u32), bool>,
    /// EVPN multihoming: Ethernet Segment → the other PEs on it (their VTEP
    /// / overlay source addresses, from the Type-4 routes) — `SetEsPeers`,
    /// the split-horizon / local-bias filter's peer list.
    es_peers: HashMap<String, Vec<IpAddr>>,
    /// EVPN multihoming aliasing: `(ESI, bridge domain)` → the nexthop
    /// group's members (`SetEsNhg`, replace semantics).
    /// `(esi, bd)` → `(single_active, ordered members)`.
    es_nhg: HashMap<(String, u32), (bool, Vec<crate::rib::EsNhgMember>)>,
    /// `(bd, mac)` → ESI: overlay FDB entries that resolve through the
    /// segment's group (`FdbRemote.esi`) rather than a single remote.
    fdb_es: HashMap<(u32, [u8; 6]), String>,
    /// `(bd, mac)` → local port: static local entries for MACs on a segment
    /// this node is attached to (`AddFdbLocal`).
    fdb_local: HashMap<(u32, [u8; 6]), String>,
    /// EVPN E-Tree (RFC 8317 §4.1): the overlay FDB entries (`fdb`,
    /// `fdb_vxlan`, `fdb_mpls`, `fdb_es`) whose MAC is behind a leaf AC on
    /// its PE (`FdbRemote.etree_leaf`). A flag of the entry, not a kind of
    /// its own: every installer sets or clears it and `fdb_del` drops it.
    fdb_etree_leaf: HashSet<(u32, [u8; 6])>,
    /// EVPN E-Tree over MPLS (RFC 8317 §4.2): this PE's leaf label
    /// (`SetEtreeLeafLabel`, 0 = none), and the leaf-label replication
    /// slots `(bd, PE)` → `(its BUM label, its leaf label)`.
    etree_leaf_label: u32,
    repl_slots_mpls_leaf: HashMap<(u32, IpAddr), (u32, u32)>,
    /// EVPN E-Tree over VXLAN (the V1+ scheme): the `(bd, remote VTEP)`
    /// pairs whose PE is leaf-only in that bridge domain (`SetEtreeRemote`).
    /// Only the marks are kept; cradle holds no row for any other remote.
    etree_remotes: HashSet<(u32, IpAddr)>,
    /// EVPN E-Tree over SRv6: this PE's leaf argument (`SetEtreeLeafArg`,
    /// 0 = none), and the leaf slots `(bd, PE's End.DT2M SID)` → that SID
    /// with the PE's leaf argument placed.
    etree_leaf_arg: u32,
    repl_slots_srv6_leaf: HashMap<(u32, Ipv6Addr), Ipv6Addr>,
    /// EVPN E-Tree over SRv6 (RFC 9819 §3.2): the End.DT2M SIDs whose PE
    /// gets no leaf BUM at all, its leaf argument not being placeable
    /// (`SetEtreeRootOnly`): their slots serve roots only.
    etree_root_only: HashSet<Ipv6Addr>,
}

/// One step of an engine replay that makes a BUM replication slot, or a
/// restriction on one ([`slot_replay`]).
#[derive(Debug, Clone, PartialEq)]
enum SlotOp {
    EtreeRemote(u32, IpAddr),
    VxlanSlot(u32, IpAddr),
    EtreeLeafLabel(u32),
    MplsLeafSlot(u32, IpAddr, u32, u32),
    MplsEsSlot(u32, IpAddr, u32, String, u32),
    MplsSlot(u32, IpAddr, u32),
    EtreeLeafArg(u32),
    Srv6LeafSlot(u32, Ipv6Addr, Ipv6Addr),
    EtreeRootOnly(Ipv6Addr),
    Srv6Slot(u32, Ipv6Addr),
}

#[derive(Clone, Copy)]
enum SlotFamily {
    Vxlan,
    Mpls,
    Srv6,
}

/// The replay order of a family's flood slots: every restriction before the
/// slot it restricts. A slot floods as soon as cradle makes it, so a plain
/// slot replayed before its restrictions sends what they keep out until
/// they land:
/// - VXLAN: a leaf-only remote's mark (E-Tree V1+) precedes its slot, so
///   cradle restricts the slot to roots as it creates it; after it, a
///   leaf's BUM reaches the leaf-only PE.
/// - MPLS: a PE's slots form one group, and the plain slot's restrictions
///   come from its siblings — the segments it skips (RFC 7432 §8.3) and,
///   with a leaf slot, serving roots only (RFC 8317 §4.2). So the leaf
///   label, the leaf slots and the segment slots come first.
/// - SRv6: likewise, a PE's leaf slot (its End.DT2M SID with its leaf
///   argument) makes its plain slot serve roots only, and so does a
///   root-only mark (RFC 9819 §3.2), so the leaf argument, the leaf slots
///   and the marks come first.
fn slot_replay(m: &CradleMirror, family: SlotFamily) -> Vec<SlotOp> {
    let mut ops = Vec::new();
    match family {
        SlotFamily::Vxlan => {
            ops.extend(
                m.etree_remotes
                    .iter()
                    .map(|(bd, remote)| SlotOp::EtreeRemote(*bd, *remote)),
            );
            ops.extend(
                m.repl_slots_vxlan
                    .iter()
                    .map(|(vni, vtep)| SlotOp::VxlanSlot(*vni, *vtep)),
            );
        }
        SlotFamily::Mpls => {
            if m.etree_leaf_label != 0 {
                ops.push(SlotOp::EtreeLeafLabel(m.etree_leaf_label));
            }
            ops.extend(
                m.repl_slots_mpls_leaf
                    .iter()
                    .map(|((bd, pe), (label, leaf_label))| {
                        SlotOp::MplsLeafSlot(*bd, *pe, *label, *leaf_label)
                    }),
            );
            ops.extend(
                m.repl_slots_mpls_es
                    .iter()
                    .map(|(bd, pe, label, esi, esi_label)| {
                        SlotOp::MplsEsSlot(*bd, *pe, *label, esi.clone(), *esi_label)
                    }),
            );
            ops.extend(
                m.repl_slots_mpls
                    .iter()
                    .map(|(bd, pe, label)| SlotOp::MplsSlot(*bd, *pe, *label)),
            );
        }
        SlotFamily::Srv6 => {
            if m.etree_leaf_arg != 0 {
                ops.push(SlotOp::EtreeLeafArg(m.etree_leaf_arg));
            }
            ops.extend(
                m.repl_slots_srv6_leaf
                    .iter()
                    .map(|((bd, sid), leaf)| SlotOp::Srv6LeafSlot(*bd, *sid, *leaf)),
            );
            ops.extend(
                m.etree_root_only
                    .iter()
                    .map(|sid| SlotOp::EtreeRootOnly(*sid)),
            );
            ops.extend(
                m.repl_slots
                    .iter()
                    .map(|(vni, sid)| SlotOp::Srv6Slot(*vni, *sid)),
            );
        }
    }
    ops
}

impl CradleMirror {
    /// Record whether the overlay FDB entry `key` is behind a leaf AC.
    fn set_etree_leaf(&mut self, key: (u32, [u8; 6]), leaf: bool) {
        if leaf {
            self.fdb_etree_leaf.insert(key);
        } else {
            self.fdb_etree_leaf.remove(&key);
        }
    }
}

/// Whether a local SID's address can stand in as the outer source of our
/// SRv6 encapsulation: one inside the node's locator, which the IGP
/// advertises, so that what a router on the way sends back to it (an ICMP
/// error, "packet too big") arrives. The LIB twin of a uA is not: it is
/// `block:function` with no node in it, the same on every node
/// (`SidBehavior::UALib`).
fn is_encap_source_candidate(sid: &crate::rib::Sid) -> bool {
    sid.behavior != crate::rib::SidBehavior::UALib
}

/// Map zebra's `SidBehavior` to cradle's `SRV6_BH_*` (data-plane ABI). The
/// cradle datapath executes every behavior below; End.B6.Encaps additionally
/// carries its bound policy as a synthesized SRv6 nexthop (see
/// `local_sid_install`).
fn srv6_behavior(b: crate::rib::SidBehavior) -> u32 {
    use crate::rib::SidBehavior::*;
    match b {
        End => 0,
        EndX => 1,
        EndDT4 => 2,
        EndDT6 => 3,
        EndDT46 => 4,
        EndB6Encap => 5,
        UN => 6,
        UA => 7,            // classic End.X at /128 (no shift)
        UALib => 8,         // compressed carrier: shift + adjacency
        EndDT2U => 9,       // EVPN L2 unicast decap+bridge
        EndDT2M => 10,      // EVPN L2 BUM decap+flood
        EndM => 11,         // egress-protection mirror (decap + mirror-context lookup)
        EndRep => 12,       // RFC 9800 REPLACE-C-SID (C-SID rewrite from containers)
        EndXRep => 13,      // REPLACE-C-SID + adjacency cross-connect
        EndT => 14,         // End walk + table-scoped egress lookup (vrf_table_id)
        EndDX4 => 15,       // decap + IPv4 cross-connect (per-CE VPN egress)
        EndDX6 => 16,       // decap + IPv6 cross-connect
        EndDX2 => 17,       // decap + raw L2 emit on the AC (EVPN VPWS egress)
        EndDX2V => 18,      // decap + VLAN-table AC demux (VLAN-scoped VPWS egress)
        EndReplicate => 19, // RFC 9524 SR-P2MP replication segment (REPL_SEG)
        // uT = a uN whose end-of-carrier lookup is table-scoped: cradle
        // models it as UN with a non-zero vrf_id (vrf_table_id below).
        UT => 6,
    }
}

/// Map an `EncapType` to cradle's `encap_mode`: the H.Encaps forms are 0/1
/// (cradle emits the reduced single-SID form regardless, so 1 only
/// annotates); H.Insert — the TI-LFA repair imposition — is 2
/// (`SRV6_ENCAP_MODE_INSERT`: insert an SRH into the existing IPv6 packet,
/// original destination as the final segment).
pub fn srv6_encap_mode(t: Option<isis_packet::srv6::EncapType>) -> u32 {
    use isis_packet::srv6::EncapType;
    match t {
        Some(EncapType::HEncapRed | EncapType::HEncapL2Red) => 1,
        Some(EncapType::HInsert) => 2,
        _ => 0,
    }
}

/// Map a kernel routing-table id to cradle's VRF-table convention: 0 is
/// global, and so is RT_TABLE_MAIN (254) — connected routes arrive with it.
/// Any other value is the RIB-allocated VRF table id, which is byte-identical
/// to the `vrf_table_id` the DecapVrf ILM tee sends.
fn cradle_vrf(table_id: u32) -> u32 {
    match table_id {
        0 | 254 => 0,
        id => id,
    }
}

#[derive(Clone)]
pub struct CradleFib {
    endpoint: String,
    /// The connection of the calls whose caller waits for the answer
    /// ([`Self::direct`]).
    client: Arc<Mutex<Option<CradleClient<CradleChannel>>>>,
    /// Where every other call goes ([`Self::client`]).
    queue: queue::Queue,
    /// Dedup `(gateway, oif, out-label stack, backup id, pipe) -> nexthop id`
    /// so we `SetNexthop` once per distinct nexthop. `pipe` (the RFC 3443 TTL
    /// model) is in the key so two VRFs with different models never alias the
    /// same imposition nexthop.
    nh_ids: Arc<Mutex<HashMap<(u32, u32, Vec<u32>, u32, bool), u32>>>,
    nh_ids6: Arc<Mutex<HashMap<([u8; 16], u32, Vec<u32>, u32, bool), u32>>>,
    /// SRv6 nexthop dedup: `(underlay gateway, oif, segment list) -> id`.
    nh_ids_srv6: Arc<Mutex<HashMap<([u8; 16], u32, Vec<[u8; 16]>), u32>>>,
    /// GTP-U encap nexthop dedup:
    /// `(gtp_src, gtp_dst, teid, underlay gateway, oif) -> id`.
    nh_ids_gtp: Arc<Mutex<HashMap<(IpAddr, IpAddr, u32, Option<IpAddr>, u32), u32>>>,
    /// EVPN symmetric-IRB VXLAN L3 nexthop dedup:
    /// `(underlay gateway, oif, vtep, l3vni, rmac) -> id`.
    nh_ids_vxlan: Arc<Mutex<HashMap<([u8; 4], u32, [u8; 4], u32, [u8; 6]), u32>>>,
    next_id: Arc<AtomicU32>,
    /// The SRv6 H.Encaps source is pushed once (best-effort).
    encap_src_set: Arc<std::sync::atomic::AtomicBool>,
    /// RFC 3443 MPLS label-TTL model (`set mpls ttl propagate`). `true` = pipe
    /// (the default): imposition seeds the label TTL 255 (`mpls_pipe_ttl`) and
    /// disposition preserves the inner IP TTL. `false` = uniform: imposition
    /// seeds from the inner TTL and pop-to-IP writes it back (`ttl_uniform`).
    mpls_pipe: Arc<std::sync::atomic::AtomicBool>,
    /// Per-VRF MPLS TTL-model overrides (`vrf <name> mpls ttl propagate`),
    /// keyed by the cradle VRF table id (`cradle_vrf`). `true` = pipe, `false`
    /// = uniform; an absent entry inherits the global `mpls_pipe`. Applied at
    /// both ends of a VRF's LSPs (imposition seed and pop-to-IP writeback) so
    /// they stay consistent.
    mpls_pipe_vrf: Arc<std::sync::Mutex<HashMap<u32, bool>>>,
    /// Everything this tee has programmed, for [`Self::replay`].
    mirror: Arc<Mutex<CradleMirror>>,
}

/// The gRPC metadata every call to the engine carries: which zebra-rs
/// process is calling. An engine that outlives zebra-rs (VPP) holds what the
/// last process programmed; a call under another value tells it that process
/// is gone, so it drops that state and takes a fresh one. The mirror image of
/// [`ENGINE_START_TIME`], by which zebra-rs notices a restarted engine. The
/// eBPF cradle daemon ignores it.
const CLIENT_INSTANCE: &str = "cradle-client-instance";

/// This process's instance id: when it first asked, in nanoseconds since the
/// Unix epoch. Opaque to the engine — only compared — and never zero, which
/// the engine reads as "not given".
fn client_instance() -> u64 {
    static INSTANCE: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *INSTANCE.get_or_init(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0)
            .max(1)
    })
}

type Intercept = fn(tonic::Request<()>) -> Result<tonic::Request<()>, tonic::Status>;

/// The channel every cradle client calls through: tonic's, with
/// [`CLIENT_INSTANCE`] added to each request.
type CradleChannel = InterceptedService<Channel, Intercept>;

fn with_client_instance(
    mut request: tonic::Request<()>,
) -> Result<tonic::Request<()>, tonic::Status> {
    request
        .metadata_mut()
        .insert(CLIENT_INSTANCE, MetadataValue::from(client_instance()));
    Ok(request)
}

fn cradle_client(channel: Channel) -> CradleClient<CradleChannel> {
    CradleClient::with_interceptor(channel, with_client_instance as Intercept)
}

/// Connect a cradle gRPC client. `unix:/path` (filesystem UDS) and
/// `http://…` dial through tonic's built-in support; `unix:NAME` (no leading
/// `/`) is a Linux abstract socket — the default `unix:cradle/grpc` — which
/// tonic can't dial natively, so it gets a custom connector.
async fn connect_cradle(endpoint: &str) -> anyhow::Result<CradleClient<CradleChannel>> {
    if let Some(name) = endpoint
        .strip_prefix("unix:")
        .filter(|name| !name.starts_with('/'))
    {
        return connect_abstract_cradle(name.trim_start_matches('@')).await;
    }
    let channel = tonic::transport::Endpoint::new(endpoint.to_string())?
        .connect()
        .await?;
    Ok(cradle_client(channel))
}

/// Dial a cradle server on a Linux abstract Unix socket by name. tonic's UDS
/// connector calls `UnixStream::connect(path)` (filesystem only), so we hand
/// it a connector that dials the abstract address. Mirrors `vtyhelper`.
async fn connect_abstract_cradle(name: &str) -> anyhow::Result<CradleClient<CradleChannel>> {
    use hyper_util::rt::TokioIo;
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr as StdSockAddr, UnixStream as StdUnixStream};
    use tokio::net::UnixStream;
    use tonic::transport::Endpoint;
    use tower::service_fn;

    let name = name.to_string();
    // The URI is a placeholder; the connector ignores it and dials the
    // abstract Unix socket each time tonic calls it.
    let channel = Endpoint::try_from("http://[::]:50051")?
        .connect_with_connector(service_fn(move |_: tonic::transport::Uri| {
            let name = name.clone();
            async move {
                let addr = StdSockAddr::from_abstract_name(name.as_bytes())
                    .map_err(std::io::Error::other)?;
                let std = StdUnixStream::connect_addr(&addr)?;
                std.set_nonblocking(true)?;
                let stream = UnixStream::from_std(std)?;
                Ok::<_, std::io::Error>(TokioIo::new(stream))
            }
        }))
        .await?;
    Ok(cradle_client(channel))
}

/// Stream one forwarding-table dump (`Dump`, resolve on) from `endpoint`,
/// collected with a 5 s budget. Used by `show ebpf <table>`.
pub(crate) async fn dump_table(
    endpoint: &str,
    table: pb::DumpTable,
    vrf: u32,
) -> anyhow::Result<Vec<pb::DumpEntry>> {
    let attempt = async {
        let mut client = connect_cradle(endpoint).await?;
        let mut stream = client
            .dump(pb::DumpRequest {
                table: table as i32,
                vrf,
                resolve: true,
            })
            .await?
            .into_inner();
        let mut entries = Vec::new();
        while let Some(entry) = stream.message().await? {
            entries.push(entry);
        }
        anyhow::Ok(entries)
    };
    tokio::time::timeout(std::time::Duration::from_secs(5), attempt).await?
}

/// Fetch the engine's datapath packet counters (`GetStats`) from `endpoint`
/// with a 2 s budget. Used by `show ebpf stats`.
pub(crate) async fn engine_stats(endpoint: &str) -> anyhow::Result<Vec<pb::StatEntry>> {
    let attempt = async {
        let mut client = connect_cradle(endpoint).await?;
        anyhow::Ok(
            client
                .get_stats(pb::StatsRequest {})
                .await?
                .into_inner()
                .entries,
        )
    };
    tokio::time::timeout(std::time::Duration::from_secs(2), attempt).await?
}

/// Fetch the engine's IPv4 FIB summary (`GetFibSummary`) from `endpoint`
/// with a 2 s budget — `None` when nothing answers. Used by `show ebpf`.
pub(crate) async fn fib_summary(endpoint: &str) -> Option<pb::FibSummary> {
    let attempt = async {
        let mut client = connect_cradle(endpoint).await?;
        let resp = client.get_fib_summary(pb::FibSummaryRequest {}).await?;
        anyhow::Ok(resp.into_inner())
    };
    tokio::time::timeout(std::time::Duration::from_secs(2), attempt)
        .await
        .ok()
        .and_then(|r| r.ok())
}

/// Probe whether a cradle gRPC server answers at `endpoint` (fresh connect +
/// `GetStats`, 2 s budget). Used by the engine supervisor (`crate::cradle`)
/// for the adopt-if-running check and adopted-instance liveness.
pub(crate) async fn probe_endpoint(endpoint: &str) -> bool {
    probe_engine(endpoint).await.is_some()
}

/// The `GetStats` entry an engine reports its instance id in: its start
/// time in nanoseconds since the Unix epoch, carried in `packets`. The VPP
/// plugin reports it; the eBPF cradle daemon does not.
const ENGINE_START_TIME: &str = "engine_start_time";

/// An engine that answered a probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EngineProbe {
    /// Its instance id, when it reports one. Opaque — only compared: a
    /// different value on the next probe is another instance, so the engine
    /// restarted in between.
    pub(crate) instance: Option<u64>,
}

impl EngineProbe {
    fn from_stats(entries: &[pb::StatEntry]) -> Self {
        Self {
            instance: entries
                .iter()
                .find(|e| e.name == ENGINE_START_TIME)
                .map(|e| e.packets),
        }
    }
}

/// [`probe_endpoint`], also reading the engine's instance id — `None` when
/// nothing answers. Used by the external-engine probe loop
/// (`crate::cradle::supervisor`) to notice a restart between two probes.
pub(crate) async fn probe_engine(endpoint: &str) -> Option<EngineProbe> {
    let attempt = async {
        let mut client = connect_cradle(endpoint).await?;
        let stats = client.get_stats(pb::StatsRequest::default()).await?;
        anyhow::Ok(EngineProbe::from_stats(&stats.into_inner().entries))
    };
    tokio::time::timeout(std::time::Duration::from_secs(2), attempt)
        .await
        .ok()
        .and_then(|r| r.ok())
}

/// The feature name ([`pb::Capabilities::features`]) of an engine which
/// keeps what it holds across a restart of zebra-rs: `ResyncBegin` and
/// `ResyncEnd`.
pub(crate) const FEATURE_RESYNC: &str = "resync";

/// What an engine says it is and can do (`GetCapabilities`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct EngineCapabilities {
    /// The kind of engine, `vpp` for one. Empty for an engine which does
    /// not have the call: that is one from before there were capabilities,
    /// and it has none of the features.
    pub(crate) engine: String,
    pub(crate) version: String,
    pub(crate) features: Vec<String>,
}

impl EngineCapabilities {
    pub(crate) fn has(&self, feature: &str) -> bool {
        self.features.iter().any(|f| f == feature)
    }

    /// The answer of an engine, an error included: `UNIMPLEMENTED` is the
    /// answer of an engine without the call, and no other error says
    /// anything about the engine.
    fn from_reply(reply: Result<pb::Capabilities, tonic::Status>) -> anyhow::Result<Self> {
        match reply {
            Ok(caps) => Ok(Self {
                engine: caps.engine,
                version: caps.version,
                features: caps.features,
            }),
            Err(status) if status.code() == tonic::Code::Unimplemented => Ok(Self::default()),
            Err(status) => Err(status.into()),
        }
    }
}

/// Ask the engine at `endpoint` what it is (`GetCapabilities`, 2 s budget):
/// `None` when it does not answer. Used by the supervisor when the engine
/// comes up.
pub(crate) async fn engine_capabilities(endpoint: &str) -> Option<EngineCapabilities> {
    let attempt = async {
        let mut client = connect_cradle(endpoint).await?;
        let reply = client.get_capabilities(pb::CapabilitiesRequest {}).await;
        EngineCapabilities::from_reply(reply.map(tonic::Response::into_inner))
    };
    tokio::time::timeout(std::time::Duration::from_secs(2), attempt)
        .await
        .ok()
        .and_then(|r| r.ok())
}

/// Tell the engine at `endpoint` that everything it holds is from before
/// (`ResyncBegin`, 5 s budget): it keeps forwarding by it, and removes what
/// is not sent again when the resync ends ([`CradleFib::resync_end`]).
///
/// It has to be the first call of this process which changes the engine.
/// An engine which holds the state of an earlier zebra-rs takes any other
/// change from a new one as the word of a client which does not know of
/// resyncs, and removes everything first.
pub(crate) async fn resync_begin(endpoint: &str) -> anyhow::Result<()> {
    let attempt = async {
        let mut client = connect_cradle(endpoint).await?;
        client.resync_begin(pb::ResyncBeginRequest {}).await?;
        anyhow::Ok(())
    };
    tokio::time::timeout(std::time::Duration::from_secs(5), attempt).await?
}

/// The counters of the tee the RIB programs the engine through, for `show
/// ebpf`: the tee is the RIB task's, the command is the supervisor's.
static TEE_STATS: std::sync::Mutex<Option<Arc<TeeStats>>> = std::sync::Mutex::new(None);

pub(crate) fn set_tee_stats(stats: Option<Arc<TeeStats>>) {
    *TEE_STATS.lock().unwrap() = stats;
}

pub(crate) fn tee_stats() -> Option<Arc<TeeStats>> {
    TEE_STATS.lock().unwrap().clone()
}

/// `ep` as a tee holds it: `unix:/path` (filesystem UDS), `unix:NAME`
/// (Linux abstract socket) and `http://...` as they are, a bare `host:port`
/// as TCP.
pub(crate) fn normalize_endpoint(ep: &str) -> String {
    if ep.starts_with("unix:") || ep.starts_with("http") {
        ep.to_string()
    } else {
        format!("http://{ep}")
    }
}

impl CradleFib {
    /// Build a tee to the cradle gRPC endpoint `ep`. `unix:/path` (filesystem
    /// UDS), `unix:NAME` (Linux abstract socket, e.g. the default
    /// `unix:cradle/grpc`), and `http://...` pass through; a bare `host:port`
    /// is treated as TCP.
    pub fn new(ep: &str) -> Self {
        let endpoint = normalize_endpoint(ep);
        Self {
            queue: queue::Queue::new(&endpoint),
            endpoint,
            client: Arc::new(Mutex::new(None)),
            nh_ids: Arc::new(Mutex::new(HashMap::new())),
            nh_ids6: Arc::new(Mutex::new(HashMap::new())),
            nh_ids_srv6: Arc::new(Mutex::new(HashMap::new())),
            nh_ids_gtp: Arc::new(Mutex::new(HashMap::new())),
            nh_ids_vxlan: Arc::new(Mutex::new(HashMap::new())),
            next_id: Arc::new(AtomicU32::new(1)),
            encap_src_set: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            // Default pipe (RFC 3443): preserves the payload TTL across the LSP,
            // matching zebra-rs's prior behavior. `set mpls ttl propagate
            // uniform` flips it via `set_mpls_pipe`.
            mpls_pipe: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            mpls_pipe_vrf: Arc::new(std::sync::Mutex::new(HashMap::new())),
            mirror: Arc::new(Mutex::new(CradleMirror::default())),
        }
    }

    /// Set the global RFC 3443 MPLS TTL model for subsequently-programmed
    /// labeled nexthops and pop-to-IP ILMs. `true` = pipe, `false` = uniform.
    /// Cheap interior mutation (no reconnect); existing entries re-derive on
    /// the next resync/replay.
    pub fn set_mpls_pipe(&self, pipe: bool) {
        self.mpls_pipe.store(pipe, Ordering::Relaxed);
    }

    /// Set (or clear, with `None`) a per-VRF MPLS TTL-model override
    /// (`vrf <name> mpls ttl propagate`). `table_id` is the kernel table id;
    /// it is normalized to the cradle VRF convention.
    pub fn set_vrf_mpls_pipe(&self, table_id: u32, pipe: Option<bool>) {
        let t = cradle_vrf(table_id);
        let mut map = self.mpls_pipe_vrf.lock().unwrap();
        match pipe {
            Some(p) => {
                map.insert(t, p);
            }
            None => {
                map.remove(&t);
            }
        }
    }

    /// The RFC 3443 model in effect for `table_id`: the per-VRF override if
    /// set, else the global model. `true` = pipe (seed 255 / preserve inner),
    /// `false` = uniform (seed from inner / write back on pop). The global
    /// table (`0`/`254`) always takes the global model.
    fn effective_pipe(&self, table_id: u32) -> bool {
        let t = cradle_vrf(table_id);
        if t != 0
            && let Some(p) = self.mpls_pipe_vrf.lock().unwrap().get(&t)
        {
            return *p;
        }
        self.mpls_pipe.load(Ordering::Relaxed)
    }

    /// The normalized gRPC endpoint this tee dials (as stored by `new`).
    pub(crate) fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Construct from `CRADLE_GRPC` if set (env fallback; the primary control is
    /// the `system cradle grpc-endpoint` config leaf). Returns `None` when unset.
    pub fn from_env() -> Option<Self> {
        std::env::var("CRADLE_GRPC").ok().map(|ep| {
            let fib = Self::new(&ep);
            tracing::info!("fib: cradle eBPF tee enabled -> {}", fib.endpoint());
            fib
        })
    }

    /// Attach `name` as a data-plane port (`SetPort`): cradle resolves the
    /// ifindex and attaches the TC/XDP programs. A routed port (`l3`)
    /// derives its local + connected routes into VRF table `vrf_id`
    /// (0 = global); an L2 port (`!l3`) switches in bridge domain `vlan`
    /// (flood membership is programmed separately — [`Self::set_l2_domain`]).
    /// A repeat `SetPort` on a live port is an in-place update on cradle's
    /// side (the attach is idempotent; the port entry and derived routes
    /// are re-reconciled under the new role/VRF).
    pub async fn set_port(
        &self,
        name: &str,
        l3: bool,
        vlan: u16,
        vrf_id: u32,
    ) -> anyhow::Result<()> {
        self.direct()
            .await?
            .set_port(pb::Port {
                name: name.to_string(),
                mac: String::new(),
                l3,
                vlan: vlan as u32,
                vrf_id,
            })
            .await?;
        Ok(())
    }

    /// Replace bridge domain `vlan`'s flood-member list (the ports BUM /
    /// unknown-unicast frames replicate to, minus the ingress).
    pub async fn set_l2_domain(&self, vlan: u16, members: Vec<String>) -> anyhow::Result<()> {
        self.direct()
            .await?
            .set_l2_domain(pb::L2Domain {
                vlan: vlan as u32,
                members,
            })
            .await?;
        Ok(())
    }

    /// Flush the locally-learned FDB entries on `port` (control-plane
    /// remote entries are untouched; `WatchFdb` reports the removals as
    /// age events). Used when a port leaves a bridge domain but stays
    /// attached — a detach (`DelPort`) flushes on the engine side already.
    pub async fn flush_fdb_port(&self, port: &str) -> anyhow::Result<()> {
        self.direct()
            .await?
            .flush_fdb(pb::FdbFlush {
                port: port.to_string(),
                vlan: 0,
            })
            .await?;
        Ok(())
    }

    /// Inverse of [`Self::set_port`]: detach the programs and drop the
    /// port's map entries, derived routes, and learned FDB entries.
    /// cradle resolves by current ifindex with a fallback to the
    /// attach-time name, so this also cleans up after the device itself
    /// is gone. Idempotent (an unknown port is a no-op).
    pub async fn del_port(&self, name: &str) -> anyhow::Result<()> {
        self.direct()
            .await?
            .del_port(pb::PortDel {
                name: name.to_string(),
            })
            .await?;
        Ok(())
    }

    /// EVPN E-Tree (RFC 8317): port `name` is a leaf AC (`leaf`) or a root.
    /// cradle keeps the role by name, so it may precede the port's
    /// `SetPort` — which is how the supervisor sends it, and why it is not
    /// mirrored here: the supervisor re-sends every role before re-attaching
    /// the ports of a fresh engine.
    pub async fn set_etree_role(&self, name: &str, leaf: bool) -> anyhow::Result<()> {
        self.direct()
            .await?
            .set_etree_role(pb::EtreeRole {
                port: name.to_string(),
                leaf,
            })
            .await?;
        Ok(())
    }

    /// Replay the entire mirrored tee state into a fresh engine. Called
    /// (via `FibHandle::cradle_replay` ← `Message::CradleEngineUp`) when
    /// the `system ebpf` supervisor reports the engine ready after a
    /// respawn or adopted-instance takeover: the new instance's maps are
    /// empty, and — just as important — every cached nexthop id below
    /// refers to a `NEXTHOPS` entry only the dead instance knew, so the
    /// dedup caches must reset or even *new* routes would reference
    /// missing nexthops.
    /// Execute one [`SlotOp`] of a replay.
    async fn replay_slot_op(&self, op: SlotOp) {
        match op {
            SlotOp::EtreeRemote(bd, remote) => self.set_etree_remote(bd, remote, true).await,
            SlotOp::VxlanSlot(vni, vtep) => self.repl_slot_add_vxlan(vni, vtep).await,
            SlotOp::EtreeLeafLabel(label) => self.set_etree_leaf_label(label).await,
            SlotOp::MplsLeafSlot(bd, pe, label, leaf_label) => {
                self.repl_slot_add_mpls_leaf(bd, pe, label, leaf_label)
                    .await
            }
            SlotOp::MplsEsSlot(bd, pe, label, esi, esi_label) => {
                self.repl_slot_add_mpls_es(bd, pe, label, &esi, esi_label)
                    .await
            }
            SlotOp::MplsSlot(bd, pe, label) => self.repl_slot_add_mpls(bd, pe, label).await,
            SlotOp::EtreeLeafArg(arg) => self.set_etree_leaf_arg(arg).await,
            SlotOp::Srv6LeafSlot(bd, sid, leaf) => {
                self.repl_slot_add_srv6_leaf(bd, sid, leaf).await
            }
            SlotOp::EtreeRootOnly(sid) => self.set_etree_root_only(sid, true).await,
            SlotOp::Srv6Slot(vni, sid) => self.repl_slot_add(vni, sid).await,
        }
    }

    pub async fn replay(&self) {
        self.nh_ids.lock().await.clear();
        self.nh_ids6.lock().await.clear();
        self.nh_ids_srv6.lock().await.clear();
        self.nh_ids_gtp.lock().await.clear();
        self.nh_ids_vxlan.lock().await.clear();
        self.encap_src_set.store(false, Ordering::Relaxed);
        // Snapshot, then replay without holding the lock — the methods
        // below re-record into the mirror as they run (same values).
        let m = self.mirror.lock().await.clone();
        // Neighbors and local SIDs first (SIDs also re-push the H.Encaps
        // source), then the label/route classes (each re-creates its
        // nexthops on demand), then the overlays that resolve through them.
        for ((ip, oif), mac) in &m.neighbors {
            self.neighbor_add(*ip, *oif, *mac).await;
        }
        for ((_, plen), (sid, ifindex)) in &m.local_sids {
            self.local_sid_install(sid, *plen, *ifindex).await;
        }
        for (prefix, (behavior, adj, oif)) in &m.static_sids {
            self.static_sid_install(*prefix, *behavior, *adj, *oif)
                .await;
        }
        for (label, (action, vrf, gw, oif, labels)) in &m.ilm {
            self.ilm_install(*label, *action, *vrf, *gw, *oif, labels)
                .await;
        }
        for ((prefix, table), members) in &m.routes4 {
            self.route_install(*prefix, *table, members.clone()).await;
        }
        for ((prefix, table), members) in &m.routes6 {
            self.route_install6(*prefix, *table, members.clone()).await;
        }
        for ((vni, mac), sid) in &m.fdb {
            let leaf = m.fdb_etree_leaf.contains(&(*vni, *mac));
            self.fdb_add(*vni, *mac, *sid, leaf).await;
        }
        // The SRv6 flood slots, after their restrictions (`slot_replay`).
        for op in slot_replay(&m, SlotFamily::Srv6) {
            self.replay_slot_op(op).await;
        }
        // RFC 9524 Replication segments (the local End.Replicate SID is
        // replayed above with the other local SIDs, so SRV6_LOCALSID is
        // populated before its REPL_SEG fan-out state).
        for (sid, (hlt, branches)) in &m.repl_segs {
            self.repl_seg_set(*sid, *hlt, branches.clone()).await;
        }
        // VXLAN L2: the VTEP source and VNI bindings first (a VXLAN repl slot
        // resolves its VNI from the SetVni binding), then the overlay FDB and
        // flood slots.
        if let Some(src) = m.vtep_source {
            self.set_vtep_source(IpAddr::V4(src)).await;
        }
        if let Some(src) = m.vtep_source6 {
            self.set_vtep_source(IpAddr::V6(src)).await;
        }
        for (vni, vlan) in &m.vnis {
            self.set_vni(*vni, *vlan).await;
        }
        for (vni, (vrf, rmac)) in &m.vnis_l3 {
            self.set_vni_l3(*vni, *vrf, *rmac).await;
        }
        // EVPN multihoming: segment ports, then the non-DF roles that render
        // onto them. The ports themselves are the supervisor's to re-apply on
        // this same engine-up edge; a segment naming a port cradle has not
        // re-attached yet fails here and lands on the next `EsSet` the BGP
        // side emits when the link (re)appears.
        for (esi, (ports, esi_label)) in &m.es_ports {
            self.set_ethernet_segment(esi, ports, *esi_label).await;
        }
        for ((esi, bd), single_active) in &m.es_nondf {
            self.set_es_role(esi, *bd, false, *single_active).await;
        }
        for (esi, vteps) in &m.es_peers {
            self.set_es_peers(esi, vteps).await;
        }
        // Aliasing groups (after the VNI bindings above), then the FDB
        // entries that resolve through them and the static local ones.
        for ((esi, bd), (single_active, members)) in &m.es_nhg {
            self.set_es_nhg(esi, *bd, members, *single_active).await;
        }
        for ((bd, mac), esi) in &m.fdb_es {
            let leaf = m.fdb_etree_leaf.contains(&(*bd, *mac));
            self.fdb_add_es(*bd, *mac, esi, leaf).await;
        }
        for ((bd, mac), port) in &m.fdb_local {
            self.fdb_add_local(*bd, *mac, port).await;
        }
        for ((vni, mac), vtep) in &m.fdb_vxlan {
            let leaf = m.fdb_etree_leaf.contains(&(*vni, *mac));
            self.fdb_add_vxlan(*vni, *mac, *vtep, leaf).await;
        }
        // The VXLAN flood slots, after their restrictions (`slot_replay`).
        for op in slot_replay(&m, SlotFamily::Vxlan) {
            self.replay_slot_op(op).await;
        }
        for ((vni, mac), (pe, label)) in &m.fdb_mpls {
            let leaf = m.fdb_etree_leaf.contains(&(*vni, *mac));
            self.fdb_add_mpls(*vni, *mac, *pe, *label, leaf).await;
        }
        // The MPLS flood slots, after their restrictions (`slot_replay`).
        for op in slot_replay(&m, SlotFamily::Mpls) {
            self.replay_slot_op(op).await;
        }
        for ((port, vid, table), (remote, local_sid, local_vni, local_label)) in &m.xconnects {
            self.xconnect_add(
                port,
                *remote,
                *local_sid,
                *local_vni,
                *local_label,
                *vid,
                *table,
            )
            .await;
        }
        for ((dst, teid, match_vrf), table) in &m.gtp_pdrs {
            self.gtp_pdr_add(*dst, *teid, *table, *match_vrf).await;
        }
        for ((prefix, table), (src, dst, teid, gw, oif)) in &m.gtp_encaps {
            self.gtp_encap_install(*prefix, *table, *src, *dst, *teid, *gw, *oif)
                .await;
        }
        for ((ctx, prefix), vrf) in &m.mirror_routes {
            self.mirror_route_add(*ctx, *prefix, *vrf).await;
        }
        tracing::info!(
            "fib: cradle replay: {} v4 + {} v6 routes, {} ILM, {} SIDs (+{} static), \
             {} FDB (+{} vxlan), {} repl slots (+{} vxlan), {} repl segs, {} vnis, \
             {} ES (+{} non-DF roles, {} peer sets, {} groups, {} ES FDB, {} local FDB), \
             {} xconnects, {} GTP PDRs + {} encaps, {} mirror routes, {} neighbors re-applied",
            m.routes4.len(),
            m.routes6.len(),
            m.ilm.len(),
            m.local_sids.len(),
            m.static_sids.len(),
            m.fdb.len(),
            m.fdb_vxlan.len(),
            m.repl_slots.len(),
            m.repl_slots_vxlan.len(),
            m.repl_segs.len(),
            m.vnis.len(),
            m.es_ports.len(),
            m.es_nondf.len(),
            m.es_peers.len(),
            m.es_nhg.len(),
            m.fdb_es.len(),
            m.fdb_local.len(),
            m.xconnects.len(),
            m.gtp_pdrs.len(),
            m.gtp_encaps.len(),
            m.mirror_routes.len(),
            m.neighbors.len(),
        );
    }

    /// Lazily connect (and cache) the gRPC client, for a call whose caller
    /// acts on the answer: the ports, the watches, BFD. Such a call is made
    /// here and now, and is not ordered against the queued ones.
    async fn direct(&self) -> anyhow::Result<CradleClient<CradleChannel>> {
        let mut guard = self.client.lock().await;
        if guard.is_none() {
            *guard = Some(connect_cradle(&self.endpoint).await?);
        }
        Ok(guard.as_ref().unwrap().clone())
    }

    /// Where the tee makes its calls: the queue to the engine (`queue`).
    /// It has the methods of the gRPC client, which answer `Ok` at once: the
    /// call is made later, in its turn, by the task which owns the
    /// connection, and that logs it if it fails. Nothing here waits for the
    /// engine, so neither does the RIB loop which calls the tee.
    ///
    /// This never fails; it is a `Result` because the call sites were
    /// written for a connection which could.
    async fn client(&self) -> anyhow::Result<queue::Queue> {
        Ok(self.queue.clone())
    }

    /// Whether the queued calls are sent (`queue::Queue::set_open`). The
    /// tee of a supervised engine is closed until the supervisor reports
    /// that engine up.
    pub fn set_open(&self, open: bool) {
        self.queue.set_open(open);
    }

    pub fn is_open(&self) -> bool {
        self.queue.is_open()
    }

    /// The counters of the queued calls.
    pub(crate) fn tee_stats(&self) -> Arc<TeeStats> {
        self.queue.stats()
    }

    /// End the resync the supervisor began for this engine
    /// ([`resync_begin`]): the engine removes what it held before and was
    /// not sent again. Queued, so it comes after everything the tee was
    /// asked to send before.
    pub async fn resync_end(&self) {
        let _ = self.queue.clone().resync_end(pb::ResyncEndRequest {}).await;
    }

    /// The engine refused a nexthop: forget its id, so that the next route
    /// by that nexthop sets it again instead of failing on it too.
    async fn forget_refused_nexthops(&self) {
        let refused = self.queue.take_refused_nexthops();
        if refused.is_empty() {
            return;
        }
        self.nh_ids
            .lock()
            .await
            .retain(|_, id| !refused.contains(id));
        self.nh_ids6
            .lock()
            .await
            .retain(|_, id| !refused.contains(id));
        self.nh_ids_srv6
            .lock()
            .await
            .retain(|_, id| !refused.contains(id));
        self.nh_ids_gtp
            .lock()
            .await
            .retain(|_, id| !refused.contains(id));
        self.nh_ids_vxlan
            .lock()
            .await
            .retain(|_, id| !refused.contains(id));
    }

    /// Resolve (creating if needed) the cradle nexthop id for
    /// `(gw, oif, out-label stack)`. A non-empty `labels` makes this an MPLS
    /// nexthop: the stack is the imposition (route) or swap (ILM) labels.
    /// A non-zero `backup_id` marks a protected primary — the data plane
    /// fails over to that nexthop on link-down (SR-MPLS TI-LFA).
    async fn nexthop_id(
        &self,
        gw: Option<Ipv4Addr>,
        oif: u32,
        labels: &[u32],
        backup_id: u32,
        pipe: bool,
    ) -> anyhow::Result<u32> {
        self.forget_refused_nexthops().await;
        let key = (
            gw.map(u32::from).unwrap_or(0),
            oif,
            labels.to_vec(),
            backup_id,
            pipe,
        );
        {
            let ids = self.nh_ids.lock().await;
            if let Some(id) = ids.get(&key) {
                return Ok(*id);
            }
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut client = self.client().await?;
        client
            .set_nexthop(pb::Nexthop {
                id,
                gateway: gw.map(|a| a.to_string()).unwrap_or_default(),
                oif: String::new(),
                oif_index: oif,
                v6: false,
                labels: labels.to_vec(),
                segs: Vec::new(),
                encap_mode: 0,
                backup_id,
                gtp_src: String::new(),
                gtp_dst: String::new(),
                gtp_teid: 0,
                vxlan_vtep: String::new(),
                vxlan_l3vni: 0,
                vxlan_rmac: String::new(),
                mpls_pipe_ttl: pipe && !labels.is_empty(),
            })
            .await?;
        self.nh_ids.lock().await.insert(key, id);
        Ok(id)
    }

    /// Resolve (creating if needed) an SRv6-encap nexthop id: a v6 underlay
    /// nexthop (`gw6`/`oif`) that imposes the segment list `segs` (H.Encaps).
    async fn srv6_nexthop_id(
        &self,
        gw6: Option<Ipv6Addr>,
        oif: u32,
        segs: &[Ipv6Addr],
        encap_mode: u32,
    ) -> anyhow::Result<u32> {
        self.forget_refused_nexthops().await;
        let key = (
            gw6.map(|a| a.octets()).unwrap_or([0; 16]),
            oif,
            segs.iter().map(|a| a.octets()).collect::<Vec<_>>(),
        );
        {
            let ids = self.nh_ids_srv6.lock().await;
            if let Some(id) = ids.get(&key) {
                return Ok(*id);
            }
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.client()
            .await?
            .set_nexthop(pb::Nexthop {
                id,
                gateway: gw6.map(|a| a.to_string()).unwrap_or_default(),
                oif: String::new(),
                oif_index: oif,
                v6: true,
                labels: Vec::new(),
                segs: segs.iter().map(|a| a.to_string()).collect(),
                encap_mode,
                backup_id: 0,
                gtp_src: String::new(),
                gtp_dst: String::new(),
                gtp_teid: 0,
                vxlan_vtep: String::new(),
                vxlan_l3vni: 0,
                vxlan_rmac: String::new(),
                mpls_pipe_ttl: false,
            })
            .await?;
        self.nh_ids_srv6.lock().await.insert(key, id);
        Ok(id)
    }

    /// Resolve (creating if needed) an EVPN symmetric-IRB VXLAN L3 nexthop id:
    /// a v4 underlay adjacency (`gw`/`oif`) that VXLAN-encapsulates the routed
    /// packet with `l3vni` toward `vtep`, inner dst MAC = `rmac`.
    async fn vxlan_nexthop_id(
        &self,
        gw: Option<Ipv4Addr>,
        oif: u32,
        vtep: Ipv4Addr,
        l3vni: u32,
        rmac: [u8; 6],
    ) -> anyhow::Result<u32> {
        self.forget_refused_nexthops().await;
        let key = (
            gw.map(|a| a.octets()).unwrap_or([0; 4]),
            oif,
            vtep.octets(),
            l3vni,
            rmac,
        );
        {
            let ids = self.nh_ids_vxlan.lock().await;
            if let Some(id) = ids.get(&key) {
                return Ok(*id);
            }
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let rmac_str = format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            rmac[0], rmac[1], rmac[2], rmac[3], rmac[4], rmac[5]
        );
        self.client()
            .await?
            .set_nexthop(pb::Nexthop {
                id,
                gateway: gw.map(|a| a.to_string()).unwrap_or_default(),
                oif: String::new(),
                oif_index: oif,
                v6: false,
                labels: Vec::new(),
                segs: Vec::new(),
                encap_mode: 0,
                backup_id: 0,
                gtp_src: String::new(),
                gtp_dst: String::new(),
                gtp_teid: 0,
                vxlan_vtep: vtep.to_string(),
                vxlan_l3vni: l3vni,
                vxlan_rmac: rmac_str,
                mpls_pipe_ttl: false,
            })
            .await?;
        self.nh_ids_vxlan.lock().await.insert(key, id);
        Ok(id)
    }

    /// Resolve a teed member to a cradle nexthop id. SRv6 members (non-empty
    /// `segs`) are always v6-underlay; otherwise the family follows the
    /// gateway, or `route_v6` for an on-link (gateway-less) member.
    async fn member_nexthop_id(
        &self,
        m: &Member,
        route_v6: bool,
        pipe: bool,
    ) -> anyhow::Result<u32> {
        let (gw, oif, labels, segs, encap_mode, vxlan, backup) = m;
        // Fast-reroute: resolve the backup leaf first (the TI-LFA repair —
        // packed carriers + H.Insert for SRv6, the repair label stack for
        // SR-MPLS), then hang its id off the primary so the datapath fails
        // over on link-down.
        let backup_id = match backup {
            Some((bgw, boif, blabels, bsegs, bmode, _bvxlan)) => {
                self.leaf_nexthop_id(bgw, *boif, blabels, bsegs, *bmode, route_v6, pipe)
                    .await?
            }
            None => 0,
        };
        // EVPN symmetric-IRB VXLAN L3 nexthop: the underlay adjacency
        // (`gw`/`oif`) carries the VXLAN-wrapped inner packet toward the
        // remote VTEP with the L3VNI + remote router MAC.
        if let Some((vtep, l3vni, rmac)) = vxlan {
            let gw4 = match gw {
                Some(IpAddr::V4(a)) => Some(*a),
                _ => None,
            };
            let IpAddr::V4(vtep) = *vtep else {
                anyhow::bail!(
                    "IPv6 VXLAN VTEPs need the Linux kernel EVPN path; cradle does not support them"
                );
            };
            return self.vxlan_nexthop_id(gw4, *oif, vtep, *l3vni, *rmac).await;
        }
        if !segs.is_empty() {
            let gw6 = match gw {
                Some(IpAddr::V6(a)) => Some(*a),
                _ => None,
            };
            return self.srv6_nexthop_id(gw6, *oif, segs, *encap_mode).await;
        }
        match gw {
            Some(IpAddr::V4(a)) => {
                self.nexthop_id(Some(*a), *oif, labels, backup_id, pipe)
                    .await
            }
            Some(IpAddr::V6(a)) => {
                self.nexthop_id6(Some(*a), *oif, labels, backup_id, pipe)
                    .await
            }
            None if route_v6 => self.nexthop_id6(None, *oif, labels, backup_id, pipe).await,
            None => self.nexthop_id(None, *oif, labels, backup_id, pipe).await,
        }
    }

    /// Resolve a bare leaf (no backup) — the backup half of a protected pair.
    async fn leaf_nexthop_id(
        &self,
        gw: &Option<IpAddr>,
        oif: u32,
        labels: &[u32],
        segs: &[Ipv6Addr],
        encap_mode: u32,
        route_v6: bool,
        pipe: bool,
    ) -> anyhow::Result<u32> {
        if !segs.is_empty() {
            let gw6 = match gw {
                Some(IpAddr::V6(a)) => Some(*a),
                _ => None,
            };
            return self.srv6_nexthop_id(gw6, oif, segs, encap_mode).await;
        }
        match gw {
            Some(IpAddr::V4(a)) => self.nexthop_id(Some(*a), oif, labels, 0, pipe).await,
            Some(IpAddr::V6(a)) => self.nexthop_id6(Some(*a), oif, labels, 0, pipe).await,
            None if route_v6 => self.nexthop_id6(None, oif, labels, 0, pipe).await,
            None => self.nexthop_id(None, oif, labels, 0, pipe).await,
        }
    }

    /// Install an IPv4 route with one or more nexthops. A single member becomes
    /// a plain route; multiple members become an ECMP nexthop group. `table_id`
    /// is the kernel routing table; VRF tables map to cradle's per-VRF FIB.
    pub async fn route_install(&self, prefix: Ipv4Net, table_id: u32, members: Vec<Member>) {
        self.mirror
            .lock()
            .await
            .routes4
            .insert((prefix, table_id), members.clone());
        if let Err(e) = self.try_route_install(prefix, table_id, members).await {
            tracing::warn!("fib: cradle route_install {prefix} failed: {e}");
        }
    }

    async fn try_route_install(
        &self,
        prefix: Ipv4Net,
        table_id: u32,
        members: Vec<Member>,
    ) -> anyhow::Result<()> {
        if members.is_empty() {
            return Ok(());
        }
        let vrf_table_id = cradle_vrf(table_id);
        // RFC 3443 model for this route's VRF (per-VRF override or the global).
        let pipe = self.effective_pipe(table_id);
        if members.len() == 1 {
            let id = self.member_nexthop_id(&members[0], false, pipe).await?;
            self.client()
                .await?
                .add_route4(pb::Route4 {
                    prefix: prefix.to_string(),
                    nexthop_id: id,
                    flags: 0,
                    vrf_table_id,
                })
                .await?;
            return Ok(());
        }
        // ECMP: one nexthop per member, then a group the route points at.
        let mut ids = Vec::with_capacity(members.len());
        for m in &members {
            ids.push(self.member_nexthop_id(m, false, pipe).await?);
        }
        let gid = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut client = self.client().await?;
        client
            .set_nexthop_group(pb::NexthopGroup {
                id: gid,
                members: ids,
            })
            .await?;
        client
            .add_route4(pb::Route4 {
                prefix: prefix.to_string(),
                nexthop_id: gid,
                flags: FIB_F_ECMP,
                vrf_table_id,
            })
            .await?;
        tracing::debug!(
            "fib: cradle route_install {prefix} ECMP group {gid} ({} members)",
            members.len()
        );
        Ok(())
    }

    pub async fn route_del(&self, prefix: Ipv4Net, table_id: u32) {
        self.mirror.lock().await.routes4.remove(&(prefix, table_id));
        let result = async {
            self.client()
                .await?
                .del_route4(pb::Route4Del {
                    prefix: prefix.to_string(),
                    vrf_table_id: cradle_vrf(table_id),
                })
                .await?;
            anyhow::Ok(())
        }
        .await;
        if let Err(e) = result {
            tracing::warn!("fib: cradle route_del {prefix} failed: {e}");
        }
    }

    async fn nexthop_id6(
        &self,
        gw: Option<Ipv6Addr>,
        oif: u32,
        labels: &[u32],
        backup_id: u32,
        pipe: bool,
    ) -> anyhow::Result<u32> {
        self.forget_refused_nexthops().await;
        let key = (
            gw.map(|a| a.octets()).unwrap_or([0; 16]),
            oif,
            labels.to_vec(),
            backup_id,
            pipe,
        );
        {
            let ids = self.nh_ids6.lock().await;
            if let Some(id) = ids.get(&key) {
                return Ok(*id);
            }
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut client = self.client().await?;
        client
            .set_nexthop(pb::Nexthop {
                id,
                gateway: gw.map(|a| a.to_string()).unwrap_or_default(),
                oif: String::new(),
                oif_index: oif,
                v6: true,
                labels: labels.to_vec(),
                segs: Vec::new(),
                encap_mode: 0,
                backup_id,
                gtp_src: String::new(),
                gtp_dst: String::new(),
                gtp_teid: 0,
                vxlan_vtep: String::new(),
                vxlan_l3vni: 0,
                vxlan_rmac: String::new(),
                mpls_pipe_ttl: pipe && !labels.is_empty(),
            })
            .await?;
        self.nh_ids6.lock().await.insert(key, id);
        Ok(id)
    }

    /// Install an IPv6 route with one or more nexthops (single = plain route,
    /// multiple = ECMP nexthop group). VRF tables map to cradle's per-VRF v6
    /// FIB (`FIB6_VRF`).
    pub async fn route_install6(&self, prefix: Ipv6Net, table_id: u32, members: Vec<Member>) {
        self.mirror
            .lock()
            .await
            .routes6
            .insert((prefix, table_id), members.clone());
        if let Err(e) = self.try_route_install6(prefix, table_id, members).await {
            tracing::warn!("fib: cradle route_install6 {prefix} failed: {e}");
        }
    }

    async fn try_route_install6(
        &self,
        prefix: Ipv6Net,
        table_id: u32,
        members: Vec<Member>,
    ) -> anyhow::Result<()> {
        if members.is_empty() {
            return Ok(());
        }
        let vrf_table_id = cradle_vrf(table_id);
        // RFC 3443 model for this route's VRF (per-VRF override or the global).
        let pipe = self.effective_pipe(table_id);
        if members.len() == 1 {
            let id = self.member_nexthop_id(&members[0], true, pipe).await?;
            self.client()
                .await?
                .add_route6(pb::Route6 {
                    prefix: prefix.to_string(),
                    nexthop_id: id,
                    flags: 0,
                    vrf_table_id,
                })
                .await?;
            return Ok(());
        }
        let mut ids = Vec::with_capacity(members.len());
        for m in &members {
            ids.push(self.member_nexthop_id(m, true, pipe).await?);
        }
        let gid = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut client = self.client().await?;
        client
            .set_nexthop_group(pb::NexthopGroup {
                id: gid,
                members: ids,
            })
            .await?;
        client
            .add_route6(pb::Route6 {
                prefix: prefix.to_string(),
                nexthop_id: gid,
                flags: FIB_F_ECMP,
                vrf_table_id,
            })
            .await?;
        Ok(())
    }

    pub async fn route_del6(&self, prefix: Ipv6Net, table_id: u32) {
        self.mirror.lock().await.routes6.remove(&(prefix, table_id));
        let result = async {
            self.client()
                .await?
                .del_route6(pb::Route6Del {
                    prefix: prefix.to_string(),
                    vrf_table_id: cradle_vrf(table_id),
                })
                .await?;
            anyhow::Ok(())
        }
        .await;
        if let Err(e) = result {
            tracing::warn!("fib: cradle route_del6 {prefix} failed: {e}");
        }
    }

    /// Install an ILM (incoming-label map) entry: `in_label` gets `action`
    /// (`MPLS_OP_SWAP` with the nexthop's `out_labels` as the imposed stack —
    /// empty = PHP, popped by the data plane on the S bit — or
    /// `MPLS_OP_POP_L3` with `vrf_table_id` for VPN decap) via `(gw, oif)`.
    pub async fn ilm_install(
        &self,
        in_label: u32,
        action: u32,
        vrf_table_id: u32,
        gw: Option<IpAddr>,
        oif: u32,
        out_labels: &[u32],
    ) {
        self.mirror.lock().await.ilm.insert(
            in_label,
            (action, vrf_table_id, gw, oif, out_labels.to_vec()),
        );
        // RFC 3443 model for this ILM's VRF (per-VRF override or the global).
        // For POP_L3 the out stack is empty, so the imposition seed is moot;
        // for a swap it governs the swapped stack's label TTL.
        let pipe = self.effective_pipe(vrf_table_id);
        let result = async {
            let nexthop_id = match gw {
                Some(IpAddr::V6(v6)) => {
                    self.nexthop_id6(Some(v6), oif, out_labels, 0, pipe).await?
                }
                Some(IpAddr::V4(v4)) => self.nexthop_id(Some(v4), oif, out_labels, 0, pipe).await?,
                None => self.nexthop_id(None, oif, out_labels, 0, pipe).await?,
            };
            self.client()
                .await?
                .add_ilm(pb::Ilm {
                    in_label,
                    nexthop_id,
                    action,
                    vrf_table_id,
                    // Uniform disposition only bites at a pop-to-IP (POP_L3):
                    // copy the popped label TTL into the exposed IP header.
                    // The per-VRF model must match this ILM's imposition end.
                    ttl_uniform: action == MPLS_OP_POP_L3 && !pipe,
                })
                .await?;
            anyhow::Ok(())
        }
        .await;
        if let Err(e) = result {
            tracing::warn!("fib: cradle ilm_install {in_label} failed: {e}");
        }
    }

    pub async fn ilm_uninstall(&self, in_label: u32) {
        self.mirror.lock().await.ilm.remove(&in_label);
        let result = async {
            self.client()
                .await?
                .del_ilm(pb::IlmDel { in_label })
                .await?;
            anyhow::Ok(())
        }
        .await;
        if let Err(e) = result {
            tracing::warn!("fib: cradle ilm_uninstall {in_label} failed: {e}");
        }
    }

    /// Install an SRv6 local SID (seg6local) into the cradle data plane —
    /// the SRv6 analogue of the ILM tee. Maps the behavior to `SRV6_BH_*`;
    /// `End.DT*` carry the VRF table id; `End.X`/`uA` resolve their
    /// cross-connect adjacency (`nh6`) to a cradle nexthop.
    /// Tee a STATIC seg6local action route (config-static `action` leaf)
    /// as a cradle local SID. These install as route-embedded encaps on
    /// the kernel side and never pass through the SID registry, so
    /// `local_sid_install` never sees them — without this tee a static
    /// End/uN/DT*/DX* SID exists in the kernel but not in eBPF. `adj` is
    /// the DX cross-connect adjacency (v6 or v4), unspecified/absent for
    /// the decap-only actions.
    pub async fn static_sid_install(
        &self,
        prefix: Ipv6Net,
        behavior: crate::rib::SidBehavior,
        adj: Option<IpAddr>,
        oif: u32,
    ) {
        self.mirror
            .lock()
            .await
            .static_sids
            .insert(prefix, (behavior, adj, oif));
        let result = async {
            let nexthop_id = match adj {
                // Adjacency SID (no imposed labels) — the TTL model is moot.
                Some(IpAddr::V6(a)) if !a.is_unspecified() => {
                    self.nexthop_id6(Some(a), oif, &[], 0, false).await?
                }
                Some(IpAddr::V4(a)) if !a.is_unspecified() => {
                    self.nexthop_id(Some(a), oif, &[], 0, false).await?
                }
                _ => 0,
            };
            self.client()
                .await?
                .add_local_sid(pb::LocalSid {
                    sid: prefix.addr().to_string(),
                    prefix_len: prefix.prefix_len() as u32,
                    behavior: srv6_behavior(behavior),
                    vrf_table_id: 0,
                    oif,
                    nh6: String::new(),
                    lb_bits: 0,
                    ln_bits: 0,
                    fun_bits: 0,
                    arg_bits: 0,
                    nexthop_id,
                    flavors: 0,
                })
                .await?;
            anyhow::Ok(())
        }
        .await;
        if let Err(e) = result {
            tracing::warn!("fib: cradle static_sid_install {} failed: {e}", prefix);
        }
    }

    /// Withdraw a static seg6local action SID teed by `static_sid_install`.
    pub async fn static_sid_uninstall(&self, prefix: Ipv6Net) {
        self.mirror.lock().await.static_sids.remove(&prefix);
        let result = async {
            self.client()
                .await?
                .del_local_sid(pb::LocalSidDel {
                    sid: prefix.addr().to_string(),
                    prefix_len: prefix.prefix_len() as u32,
                })
                .await?;
            anyhow::Ok(())
        }
        .await;
        if let Err(e) = result {
            tracing::warn!("fib: cradle static_sid_uninstall {} failed: {e}", prefix);
        }
    }

    pub async fn local_sid_install(&self, sid: &crate::rib::Sid, prefix_len: u8, ifindex: u32) {
        self.mirror
            .lock()
            .await
            .local_sids
            .insert((sid.addr, prefix_len), (sid.clone(), ifindex));
        let result = async {
            let nexthop_id =
                if sid.behavior == crate::rib::SidBehavior::EndB6Encap && !sid.segs.is_empty() {
                    // The Binding SID's bound policy rides as a cradle SRv6
                    // nexthop (its id keys the `SRV6_ENCAP` segment list, which
                    // the eBPF End.B6 handler reads through
                    // `LocalSid.nexthop_id`). The gw/oif of this nexthop are
                    // not used by the push — the packet re-enters the FIB by
                    // the new outer DA, per S19.
                    self.srv6_nexthop_id(None, ifindex, &sid.segs, 0).await?
                } else {
                    match sid.nh6 {
                        Some(nh6) => self.nexthop_id6(Some(nh6), ifindex, &[], 0, false).await?,
                        None => 0,
                    }
                };
            let (lb, ln, fun, arg) = sid
                .structure
                .map(|s| (s.lb_bits, s.ln_bits, s.fun_bits, s.arg_bits))
                .unwrap_or((0, 0, 0, 0));
            self.client()
                .await?
                .add_local_sid(pb::LocalSid {
                    sid: sid.addr.to_string(),
                    prefix_len: prefix_len as u32,
                    behavior: srv6_behavior(sid.behavior),
                    vrf_table_id: cradle_vrf(sid.table_id),
                    oif: ifindex,
                    nh6: sid.nh6.map(|a| a.to_string()).unwrap_or_default(),
                    lb_bits: lb as u32,
                    ln_bits: ln as u32,
                    fun_bits: fun as u32,
                    arg_bits: arg as u32,
                    nexthop_id,
                    flavors: sid.flavors as u32,
                })
                .await?;
            anyhow::Ok(())
        }
        .await;
        if let Err(e) = result {
            tracing::warn!("fib: cradle local_sid_install {} failed: {e}", sid.addr);
        }
        // Best-effort fallback for the SRv6 H.Encaps outer source: a local
        // SID is in the node's locator, so its address is a routable node
        // source; forwarding does not depend on it. Only until an IPv6 EVPN
        // source arrives (`set_vtep_source`), which then takes over.
        if !is_encap_source_candidate(sid) || self.encap_src_set.swap(true, Ordering::Relaxed) {
            return;
        }
        self.set_srv6_encap_source(IpAddr::V6(sid.addr)).await;
    }

    /// Set the outer IPv6 source cradle stamps on its SRv6 encapsulation
    /// (H.Encaps and MAC-in-SRv6 alike). Best-effort; forwarding does not
    /// depend on it, but EVPN multihoming's split horizon does: a peer PE
    /// recognises our overlay BUM by this address, so it must be the one we
    /// advertise as our EVPN source (Type-4 Originating IP, `vtep-source`).
    async fn set_srv6_encap_source(&self, addr: IpAddr) {
        if let Err(e) = async {
            self.client()
                .await?
                .set_srv6_encap_source(pb::Srv6EncapSource {
                    addr: addr.to_string(),
                })
                .await?;
            anyhow::Ok(())
        }
        .await
        {
            tracing::debug!("fib: cradle set_srv6_encap_source {addr} failed: {e}");
        }
    }

    pub async fn local_sid_uninstall(&self, sid: &crate::rib::Sid, prefix_len: u8) {
        self.mirror
            .lock()
            .await
            .local_sids
            .remove(&(sid.addr, prefix_len));
        let result = async {
            self.client()
                .await?
                .del_local_sid(pb::LocalSidDel {
                    sid: sid.addr.to_string(),
                    prefix_len: prefix_len as u32,
                })
                .await?;
            anyhow::Ok(())
        }
        .await;
        if let Err(e) = result {
            tracing::warn!("fib: cradle local_sid_uninstall {} failed: {e}", sid.addr);
        }
    }

    /// Install a GTP-U decap PDR (`H.M.GTP4.D`): a G-PDU arriving on
    /// (`dst`, `teid`) on a port bound to VRF table `match_vrf` (0 = global)
    /// is stripped and its inner packet forwarded in the VRF table `table_id`
    /// (0 = global). Cradle-only — the mainline kernel has no GTP action, so
    /// this is never a kernel route.
    pub async fn gtp_pdr_add(&self, dst: IpAddr, teid: u32, table_id: u32, match_vrf: u32) {
        self.mirror
            .lock()
            .await
            .gtp_pdrs
            .insert((dst, teid, match_vrf), table_id);
        if let Err(e) = async {
            self.client()
                .await?
                .add_gtp_pdr(pb::GtpPdr {
                    dst: dst.to_string(),
                    teid,
                    vrf: cradle_vrf(table_id),
                    match_vrf: cradle_vrf(match_vrf),
                })
                .await?;
            anyhow::Ok(())
        }
        .await
        {
            tracing::warn!("fib: cradle gtp_pdr_add {dst} teid {teid} failed: {e}");
        }
    }

    /// Remove a GTP-U decap PDR.
    pub async fn gtp_pdr_del(&self, dst: IpAddr, teid: u32, match_vrf: u32) {
        self.mirror
            .lock()
            .await
            .gtp_pdrs
            .remove(&(dst, teid, match_vrf));
        if let Err(e) = async {
            self.client()
                .await?
                .del_gtp_pdr(pb::GtpPdrDel {
                    dst: dst.to_string(),
                    teid,
                    match_vrf: cradle_vrf(match_vrf),
                })
                .await?;
            anyhow::Ok(())
        }
        .await
        {
            tracing::debug!("fib: cradle gtp_pdr_del {dst} teid {teid} failed: {e}");
        }
    }

    /// Resolve (creating if needed) a GTP-U encap nexthop id: a v4 underlay
    /// nexthop (`gw`/`oif`) that wraps the packet in outer IPv4 + UDP(2152) +
    /// GTP-U toward `gtp_dst` (sourced from `gtp_src`, TEID `teid`).
    async fn gtp_nexthop_id(
        &self,
        gtp_src: IpAddr,
        gtp_dst: IpAddr,
        teid: u32,
        gw: Option<IpAddr>,
        oif: u32,
    ) -> anyhow::Result<u32> {
        self.forget_refused_nexthops().await;
        let key = (gtp_src, gtp_dst, teid, gw, oif);
        {
            let ids = self.nh_ids_gtp.lock().await;
            if let Some(id) = ids.get(&key) {
                return Ok(*id);
            }
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.client()
            .await?
            .set_nexthop(pb::Nexthop {
                id,
                gateway: gw.map(|a| a.to_string()).unwrap_or_default(),
                oif: String::new(),
                oif_index: oif,
                v6: false,
                labels: Vec::new(),
                segs: Vec::new(),
                encap_mode: 0,
                backup_id: 0,
                gtp_src: gtp_src.to_string(),
                gtp_dst: gtp_dst.to_string(),
                gtp_teid: teid,
                vxlan_vtep: String::new(),
                vxlan_l3vni: 0,
                vxlan_rmac: String::new(),
                mpls_pipe_ttl: false,
            })
            .await?;
        self.nh_ids_gtp.lock().await.insert(key, id);
        Ok(id)
    }

    /// Install a GTP-U encap route (`GTP4.E` / `GTP6.E`, by `gtp_dst`'s
    /// family): traffic to `prefix` (v4 or v6) in `table_id` is wrapped in an
    /// outer IPv4/IPv6 + UDP(2152) + GTP-U(`teid`) header toward `gtp_dst`
    /// (sourced from `gtp_src`) over the resolved underlay `gw`/`oif`.
    #[allow(clippy::too_many_arguments)]
    pub async fn gtp_encap_install(
        &self,
        prefix: IpNet,
        table_id: u32,
        gtp_src: IpAddr,
        gtp_dst: IpAddr,
        teid: u32,
        gw: Option<IpAddr>,
        oif: u32,
    ) {
        self.mirror
            .lock()
            .await
            .gtp_encaps
            .insert((prefix, table_id), (gtp_src, gtp_dst, teid, gw, oif));
        if let Err(e) = async {
            let id = self.gtp_nexthop_id(gtp_src, gtp_dst, teid, gw, oif).await?;
            let mut client = self.client().await?;
            match prefix {
                IpNet::V4(p) => {
                    client
                        .add_route4(pb::Route4 {
                            prefix: p.to_string(),
                            nexthop_id: id,
                            flags: 0,
                            vrf_table_id: cradle_vrf(table_id),
                        })
                        .await?;
                }
                IpNet::V6(p) => {
                    client
                        .add_route6(pb::Route6 {
                            prefix: p.to_string(),
                            nexthop_id: id,
                            flags: 0,
                            vrf_table_id: cradle_vrf(table_id),
                        })
                        .await?;
                }
            }
            anyhow::Ok(())
        }
        .await
        {
            tracing::warn!(
                "fib: cradle gtp_encap_install {prefix} -> {gtp_dst} teid {teid} failed: {e}"
            );
        }
    }

    /// Remove a GTP-U encap route (the nexthop is kept for dedup reuse).
    pub async fn gtp_encap_del(&self, prefix: IpNet, table_id: u32) {
        self.mirror
            .lock()
            .await
            .gtp_encaps
            .remove(&(prefix, table_id));
        if let Err(e) = async {
            let mut client = self.client().await?;
            match prefix {
                IpNet::V4(p) => {
                    client
                        .del_route4(pb::Route4Del {
                            prefix: p.to_string(),
                            vrf_table_id: cradle_vrf(table_id),
                        })
                        .await?;
                }
                IpNet::V6(p) => {
                    client
                        .del_route6(pb::Route6Del {
                            prefix: p.to_string(),
                            vrf_table_id: cradle_vrf(table_id),
                        })
                        .await?;
                }
            }
            anyhow::Ok(())
        }
        .await
        {
            tracing::debug!("fib: cradle gtp_encap_del {prefix} failed: {e}");
        }
    }

    /// EVPN-over-SRv6 overlay FDB entry (RFC 9252): `mac` in bridge domain
    /// `vni` sits behind the remote PE's L2 service SID (End.DT2U for
    /// unicast; the all-ones BUM sentinel carries End.DT2M). `nexthop_id: 0`
    /// — cradle resolves the underlay adjacency with a FIB6 lookup on the
    /// SID (the IGP's locator route, already teed).
    pub async fn fdb_add(&self, vni: u32, mac: [u8; 6], sid: std::net::Ipv6Addr, etree_leaf: bool) {
        {
            let mut m = self.mirror.lock().await;
            m.fdb.insert((vni, mac), sid);
            m.set_etree_leaf((vni, mac), etree_leaf);
        }
        let mac_str = format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
        );
        let result = async {
            self.client()
                .await?
                .add_fdb_remote(pb::FdbRemote {
                    mac: mac_str.clone(),
                    bd: vni,
                    remote_sid: sid.to_string(),
                    nexthop_id: 0,
                    remote_vtep: String::new(),
                    remote_pe: String::new(),
                    remote_label: 0,
                    esi: String::new(),
                    etree_leaf,
                })
                .await?;
            anyhow::Ok(())
        }
        .await;
        if let Err(e) = result {
            tracing::warn!("fib: cradle fdb_add {mac_str} vni {vni} failed: {e}");
        }
    }

    /// EVPN/VXLAN overlay FDB entry (Type-2): `mac` in bridge domain `vni`
    /// sits behind the remote VTEP `vtep`. The VNI stamped on encap comes
    /// from the bridge domain's `SetVni` binding; `nexthop_id: 0` — cradle
    /// resolves the underlay adjacency with a FIB4 lookup on the VTEP.
    pub async fn fdb_add_vxlan(&self, vni: u32, mac: [u8; 6], vtep: IpAddr, etree_leaf: bool) {
        {
            let mut m = self.mirror.lock().await;
            m.fdb_vxlan.insert((vni, mac), vtep);
            m.set_etree_leaf((vni, mac), etree_leaf);
        }
        let mac_str = format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
        );
        let result = async {
            self.client()
                .await?
                .add_fdb_remote(pb::FdbRemote {
                    mac: mac_str.clone(),
                    bd: vni,
                    remote_sid: String::new(),
                    nexthop_id: 0,
                    remote_vtep: vtep.to_string(),
                    remote_pe: String::new(),
                    remote_label: 0,
                    esi: String::new(),
                    etree_leaf,
                })
                .await?;
            anyhow::Ok(())
        }
        .await;
        if let Err(e) = result {
            tracing::warn!("fib: cradle fdb_add_vxlan {mac_str} vni {vni} failed: {e}");
        }
    }

    /// EVPN/MPLS overlay FDB entry (Type-2, RFC 7432): `mac` in bridge domain
    /// `bd` sits behind PE `pe`, reached by imposing that PE's EVI service
    /// `label`. `nexthop_id: 0` — cradle resolves the underlay adjacency with
    /// a FIB lookup on the PE, which is also what supplies the transport LSP
    /// label stack the service label rides under.
    pub async fn fdb_add_mpls(
        &self,
        bd: u32,
        mac: [u8; 6],
        pe: IpAddr,
        label: u32,
        etree_leaf: bool,
    ) {
        {
            let mut m = self.mirror.lock().await;
            m.fdb_mpls.insert((bd, mac), (pe, label));
            m.set_etree_leaf((bd, mac), etree_leaf);
        }
        let mac_str = format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
        );
        let result = async {
            self.client()
                .await?
                .add_fdb_remote(pb::FdbRemote {
                    mac: mac_str.clone(),
                    bd,
                    remote_sid: String::new(),
                    nexthop_id: 0,
                    remote_vtep: String::new(),
                    remote_pe: pe.to_string(),
                    remote_label: label,
                    esi: String::new(),
                    etree_leaf,
                })
                .await?;
            anyhow::Ok(())
        }
        .await;
        if let Err(e) = result {
            tracing::warn!("fib: cradle fdb_add_mpls {mac_str} bd {bd} failed: {e}");
        }
    }

    /// Remove an overlay FDB entry (works for either encap — the datapath
    /// keys the delete by `(mac, bd)` regardless of flavor).
    pub async fn fdb_del(&self, vni: u32, mac: [u8; 6]) {
        {
            let mut m = self.mirror.lock().await;
            m.fdb.remove(&(vni, mac));
            m.fdb_vxlan.remove(&(vni, mac));
            m.fdb_mpls.remove(&(vni, mac));
            m.fdb_es.remove(&(vni, mac));
            m.fdb_local.remove(&(vni, mac));
            m.fdb_etree_leaf.remove(&(vni, mac));
        }
        let mac_str = format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
        );
        let result = async {
            self.client()
                .await?
                .del_fdb_remote(pb::FdbRemoteDel {
                    mac: mac_str.clone(),
                    bd: vni,
                })
                .await?;
            anyhow::Ok(())
        }
        .await;
        if let Err(e) = result {
            tracing::warn!("fib: cradle fdb_del {mac_str} vni {vni} failed: {e}");
        }
    }

    /// Subscribe to cradle's datapath MAC learning (EVPN over SRv6): the
    /// stream yields every locally-learned `(mac, bridge domain)` so the
    /// caller can originate EVPN Type-2 routes. A fresh subscription
    /// replays the full current set first; learns only (no aging yet).
    pub async fn watch_fdb(&self) -> anyhow::Result<tonic::Streaming<pb::FdbEvent>> {
        let resp = self
            .direct()
            .await?
            .watch_fdb(pb::WatchFdbRequest {})
            .await?;
        Ok(resp.into_inner())
    }

    /// Arm cradle's Echo originator + return detector for `discr`.
    /// cradle transmits self-addressed Echo out `oif` toward
    /// `peer` at `tx_us` and times the returns in-kernel; `WatchBfd` streams
    /// echo-down when they stop. BFD state is soft — a lost session re-arms on
    /// the next reconcile — so this is not mirrored/replayed.
    pub async fn bfd_echo_arm(
        &self,
        discr: u32,
        oif: &str,
        local: std::net::IpAddr,
        peer: std::net::IpAddr,
        tx_us: u32,
        mult: u32,
    ) {
        let result = async {
            self.direct()
                .await?
                .arm_bfd_echo(pb::BfdEcho {
                    discr,
                    local: local.to_string(),
                    peer: peer.to_string(),
                    tx_us,
                    detect_mult: mult,
                    oif: oif.to_string(),
                })
                .await?;
            anyhow::Ok(())
        }
        .await;
        if let Err(e) = result {
            tracing::warn!("fib: cradle bfd_echo_arm discr {discr} failed: {e}");
        }
    }

    /// Stop originating/detecting Echo for `discr`.
    pub async fn bfd_echo_disarm(&self, discr: u32) {
        let result = async {
            self.direct()
                .await?
                .disarm_bfd_echo(pb::BfdKey { discr })
                .await?;
            anyhow::Ok(())
        }
        .await;
        if let Err(e) = result {
            tracing::warn!("fib: cradle bfd_echo_disarm discr {discr} failed: {e}");
        }
    }

    /// Arm cradle's control-packet expiration watchdog for `discr` (RFC 5880
    /// §6.8.4): observe udp/3784 at GTSM TTL 255 and re-arm a bpf_timer; stream
    /// detect-down if control stops for `detect_us`.
    pub async fn bfd_detect_arm(&self, discr: u32, detect_us: u32) {
        let result = async {
            self.direct()
                .await?
                .arm_bfd_detect(pb::BfdDetect { discr, detect_us })
                .await?;
            anyhow::Ok(())
        }
        .await;
        if let Err(e) = result {
            tracing::warn!("fib: cradle bfd_detect_arm discr {discr} failed: {e}");
        }
    }

    /// Disarm the control-packet watchdog for `discr`.
    pub async fn bfd_detect_disarm(&self, discr: u32) {
        let result = async {
            self.direct()
                .await?
                .disarm_bfd_detect(pb::BfdKey { discr })
                .await?;
            anyhow::Ok(())
        }
        .await;
        if let Err(e) = result {
            tracing::warn!("fib: cradle bfd_detect_disarm discr {discr} failed: {e}");
        }
    }

    /// Subscribe to cradle's BFD down events (echo-down / detect-down). The
    /// stream template mirrors [`Self::watch_fdb`].
    pub async fn watch_bfd(&self) -> anyhow::Result<tonic::Streaming<pb::BfdEvent>> {
        let resp = self
            .direct()
            .await?
            .watch_bfd(pb::WatchBfdRequest {})
            .await?;
        Ok(resp.into_inner())
    }

    /// Add a BUM replication slot (EVPN Type-3 tee): the remote PE behind
    /// `sid` (its `End.DT2M`) joins VNI `vni`'s flood set. cradle owns the
    /// slot plumbing (veth pair + flood membership + per-copy encap);
    /// idempotent per `(vni, sid)`.
    pub async fn repl_slot_add(&self, vni: u32, sid: std::net::Ipv6Addr) {
        self.mirror.lock().await.repl_slots.insert((vni, sid));
        let result = async {
            self.client()
                .await?
                .add_repl_slot(pb::ReplSlot {
                    bd: vni,
                    remote_sid: sid.to_string(),
                    remote_vtep: String::new(),
                    remote_pe: String::new(),
                    remote_label: 0,
                    esi: String::new(),
                    esi_label: 0,
                    etree_leaf_label: 0,
                    etree_leaf_sid: String::new(),
                })
                .await?;
            anyhow::Ok(())
        }
        .await;
        if let Err(e) = result {
            tracing::warn!("fib: cradle repl_slot_add vni {vni} {sid} failed: {e}");
        }
    }

    /// Install / replace an RFC 9524 Replication segment (`SetReplSeg`): the
    /// local End.Replicate SID `sid` fans a received copy out to `branches`
    /// (each `(downstream Replication-SID, nexthop_id, local)`). Replaces any
    /// prior segment for the SID; recorded for replay on engine restart.
    pub async fn repl_seg_set(
        &self,
        sid: std::net::Ipv6Addr,
        hop_limit_threshold: u8,
        branches: Vec<(std::net::Ipv6Addr, u32, bool)>,
    ) {
        self.mirror
            .lock()
            .await
            .repl_segs
            .insert(sid, (hop_limit_threshold, branches.clone()));
        let result = async {
            self.client()
                .await?
                .set_repl_seg(pb::ReplSeg {
                    sid: sid.to_string(),
                    hop_limit_threshold: hop_limit_threshold as u32,
                    branches: branches
                        .iter()
                        .map(|(bsid, nh, local)| pb::ReplSegBranch {
                            sid: bsid.to_string(),
                            nexthop_id: *nh,
                            local: *local,
                        })
                        .collect(),
                })
                .await?;
            anyhow::Ok(())
        }
        .await;
        if let Err(e) = result {
            tracing::warn!("fib: cradle repl_seg_set {sid} failed: {e}");
        }
    }

    /// Remove a Replication segment (`DelReplSeg`).
    pub async fn repl_seg_del(&self, sid: std::net::Ipv6Addr) {
        self.mirror.lock().await.repl_segs.remove(&sid);
        let result = async {
            self.client()
                .await?
                .del_repl_seg(pb::ReplSegDel {
                    sid: sid.to_string(),
                })
                .await?;
            anyhow::Ok(())
        }
        .await;
        if let Err(e) = result {
            tracing::warn!("fib: cradle repl_seg_del {sid} failed: {e}");
        }
    }

    /// EVPN VPWS cross-connect (RFC 8214): bind AC `port` to the remote
    /// PE's service endpoint — an End.DX2/DX2V SID (RFC 9252 §6.3) or a
    /// VXLAN VTEP with the VNI the remote advertised (RFC 8365 §6). The
    /// local decap identity (`local_sid` LocalSid, or `local_vni` E-Line
    /// VNI — at most one) rides in the same RPC so cradle programs the
    /// E-Line both ways in one message. A non-zero `vid` makes the binding
    /// VLAN-scoped (demuxed over VLAN table `table`).
    pub async fn xconnect_add(
        &self,
        port: &str,
        remote: crate::rib::XconnectRemote,
        local_sid: Option<std::net::Ipv6Addr>,
        local_vni: Option<u32>,
        local_label: Option<u32>,
        vid: u16,
        table: u32,
    ) {
        let (remote_sid, remote_vtep, remote_vni, remote_pe, remote_label) = match remote {
            crate::rib::XconnectRemote::Srv6(sid) => {
                (sid.to_string(), String::new(), 0, String::new(), 0)
            }
            crate::rib::XconnectRemote::Vxlan { vtep, vni } => {
                (String::new(), vtep.to_string(), vni, String::new(), 0)
            }
            crate::rib::XconnectRemote::Mpls { pe, label } => {
                (String::new(), String::new(), 0, pe.to_string(), label)
            }
        };
        self.mirror.lock().await.xconnects.insert(
            (port.to_string(), vid, table),
            (remote, local_sid, local_vni, local_label),
        );
        let result = async {
            self.client()
                .await?
                .add_xconnect(pb::Xconnect {
                    port: port.to_string(),
                    port_index: 0,
                    remote_sid,
                    remote_vtep,
                    remote_vni,
                    remote_pe,
                    remote_label,
                    local_sid: local_sid.map(|s| s.to_string()).unwrap_or_default(),
                    local_vni: local_vni.unwrap_or(0),
                    local_label: local_label.unwrap_or(0),
                    vid: vid as u32,
                    dx2v_table: table,
                })
                .await?;
            anyhow::Ok(())
        }
        .await;
        if let Err(e) = result {
            tracing::warn!("fib: cradle xconnect_add {port} -> {remote:?} failed: {e}");
        }
    }

    /// Remove a VPWS cross-connect (and its local decap — the
    /// End.DX2/DX2V LocalSid or the E-Line VNI binding — when present).
    pub async fn xconnect_del(
        &self,
        port: &str,
        local_sid: Option<std::net::Ipv6Addr>,
        local_vni: Option<u32>,
        local_label: Option<u32>,
        vid: u16,
        table: u32,
    ) {
        self.mirror
            .lock()
            .await
            .xconnects
            .remove(&(port.to_string(), vid, table));
        let result = async {
            self.client()
                .await?
                .del_xconnect(pb::XconnectDel {
                    port: port.to_string(),
                    port_index: 0,
                    local_sid: local_sid.map(|s| s.to_string()).unwrap_or_default(),
                    local_vni: local_vni.unwrap_or(0),
                    local_label: local_label.unwrap_or(0),
                    vid: vid as u32,
                    dx2v_table: table,
                })
                .await?;
            anyhow::Ok(())
        }
        .await;
        if let Err(e) = result {
            tracing::warn!("fib: cradle xconnect_del {port} failed: {e}");
        }
    }

    /// Remove a `(vni, sid)` replication slot.
    pub async fn repl_slot_del(&self, vni: u32, sid: std::net::Ipv6Addr) {
        self.mirror.lock().await.repl_slots.remove(&(vni, sid));
        let result = async {
            self.client()
                .await?
                .del_repl_slot(pb::ReplSlot {
                    bd: vni,
                    remote_sid: sid.to_string(),
                    remote_vtep: String::new(),
                    remote_pe: String::new(),
                    remote_label: 0,
                    esi: String::new(),
                    esi_label: 0,
                    etree_leaf_label: 0,
                    etree_leaf_sid: String::new(),
                })
                .await?;
            anyhow::Ok(())
        }
        .await;
        if let Err(e) = result {
            tracing::warn!("fib: cradle repl_slot_del vni {vni} {sid} failed: {e}");
        }
    }

    /// EVPN/VXLAN BUM replication slot (Type-3 tee): the remote VTEP `vtep`
    /// joins VNI `vni`'s flood set. The VNI resolves from the bridge
    /// domain's `SetVni` binding, so a `cradle_vni_register` must have run
    /// first (it does — the VXLAN device is declared before any Type-3).
    pub async fn repl_slot_add_vxlan(&self, vni: u32, vtep: IpAddr) {
        self.mirror
            .lock()
            .await
            .repl_slots_vxlan
            .insert((vni, vtep));
        let result = async {
            self.client()
                .await?
                .add_repl_slot(pb::ReplSlot {
                    bd: vni,
                    remote_sid: String::new(),
                    remote_vtep: vtep.to_string(),
                    remote_pe: String::new(),
                    remote_label: 0,
                    esi: String::new(),
                    esi_label: 0,
                    etree_leaf_label: 0,
                    etree_leaf_sid: String::new(),
                })
                .await?;
            anyhow::Ok(())
        }
        .await;
        if let Err(e) = result {
            tracing::warn!("fib: cradle repl_slot_add_vxlan vni {vni} {vtep} failed: {e}");
        }
    }

    /// EVPN/MPLS BUM replication slot (RFC 7432 ingress replication): each
    /// copy flooded in bridge domain `bd` is MPLS-encapsulated toward PE `pe`
    /// with that PE's BUM service `label`.
    pub async fn repl_slot_add_mpls(&self, bd: u32, pe: IpAddr, label: u32) {
        self.mirror
            .lock()
            .await
            .repl_slots_mpls
            .insert((bd, pe, label));
        let result = async {
            self.client()
                .await?
                .add_repl_slot(pb::ReplSlot {
                    bd,
                    remote_sid: String::new(),
                    remote_vtep: String::new(),
                    remote_pe: pe.to_string(),
                    remote_label: label,
                    esi: String::new(),
                    esi_label: 0,
                    etree_leaf_label: 0,
                    etree_leaf_sid: String::new(),
                })
                .await?;
            anyhow::Ok(())
        }
        .await;
        if let Err(e) = result {
            tracing::warn!("fib: cradle repl_slot_add_mpls bd {bd} {pe} failed: {e}");
        }
    }

    /// RFC 7432 §8.3 (MPLS): a replication slot toward `pe` serving
    /// Ethernet Segment `esi` alone — its copies carry `pe`'s ESI label for
    /// the segment (`esi_label`) under its BUM `label`. cradle keys it apart
    /// from the plain `(bd, pe)` slot by the ESI.
    pub async fn repl_slot_add_mpls_es(
        &self,
        bd: u32,
        pe: IpAddr,
        label: u32,
        esi: &str,
        esi_label: u32,
    ) {
        {
            let mut m = self.mirror.lock().await;
            m.repl_slots_mpls_es
                .retain(|(b, p, _, e, _)| !(*b == bd && *p == pe && e == esi));
            m.repl_slots_mpls_es
                .insert((bd, pe, label, esi.to_string(), esi_label));
        }
        let result = async {
            self.client()
                .await?
                .add_repl_slot(pb::ReplSlot {
                    bd,
                    remote_sid: String::new(),
                    remote_vtep: String::new(),
                    remote_pe: pe.to_string(),
                    remote_label: label,
                    esi: esi.to_string(),
                    esi_label,
                    etree_leaf_label: 0,
                    etree_leaf_sid: String::new(),
                })
                .await?;
            anyhow::Ok(())
        }
        .await;
        if let Err(e) = result {
            tracing::warn!("fib: cradle repl_slot_add_mpls_es bd {bd} {pe} es {esi} failed: {e}");
        }
    }

    /// EVPN E-Tree over MPLS (RFC 8317 §4.2): the leaf-label slot toward PE
    /// `pe` in bridge domain `bd`. Its copies carry BUM from local leaf
    /// ports only, each with the PE's `leaf_label` under its BUM `label`;
    /// cradle then sends no leaf's BUM through the PE's other slots.
    /// Mirrored; replayed after the plain and ESI-label slots.
    pub async fn repl_slot_add_mpls_leaf(&self, bd: u32, pe: IpAddr, label: u32, leaf_label: u32) {
        self.mirror
            .lock()
            .await
            .repl_slots_mpls_leaf
            .insert((bd, pe), (label, leaf_label));
        let result = async {
            self.client()
                .await?
                .add_repl_slot(pb::ReplSlot {
                    bd,
                    remote_sid: String::new(),
                    remote_vtep: String::new(),
                    remote_pe: pe.to_string(),
                    remote_label: label,
                    esi: String::new(),
                    esi_label: 0,
                    etree_leaf_label: leaf_label,
                    etree_leaf_sid: String::new(),
                })
                .await?;
            anyhow::Ok(())
        }
        .await;
        if let Err(e) = result {
            tracing::warn!("fib: cradle repl_slot_add_mpls_leaf bd {bd} {pe} failed: {e}");
        }
    }

    /// Inverse of [`Self::repl_slot_add_mpls_leaf`]. cradle keys the leaf
    /// slot on `(bd, PE)` apart from the plain one; any non-zero
    /// `etree_leaf_label` names it.
    pub async fn repl_slot_del_mpls_leaf(&self, bd: u32, pe: IpAddr) {
        let leaf_label = self
            .mirror
            .lock()
            .await
            .repl_slots_mpls_leaf
            .remove(&(bd, pe))
            .map(|(_, leaf)| leaf)
            .unwrap_or(1);
        let result = async {
            self.client()
                .await?
                .del_repl_slot(pb::ReplSlot {
                    bd,
                    remote_sid: String::new(),
                    remote_vtep: String::new(),
                    remote_pe: pe.to_string(),
                    remote_label: 0,
                    esi: String::new(),
                    esi_label: 0,
                    etree_leaf_label: leaf_label,
                    etree_leaf_sid: String::new(),
                })
                .await?;
            anyhow::Ok(())
        }
        .await;
        if let Err(e) = result {
            tracing::warn!("fib: cradle repl_slot_del_mpls_leaf bd {bd} {pe} failed: {e}");
        }
    }

    /// EVPN E-Tree over MPLS (RFC 8317 §4.2): this PE's leaf label, for
    /// decap (0 = none). A copy a peer sends with it came from a leaf AC and
    /// is kept off our leaf ports. Mirrored; replayed before the slots.
    pub async fn set_etree_leaf_label(&self, label: u32) {
        self.mirror.lock().await.etree_leaf_label = label;
        let result = async {
            self.client()
                .await?
                .set_etree_leaf_label(pb::EtreeLeafLabel { label })
                .await?;
            anyhow::Ok(())
        }
        .await;
        if let Err(e) = result {
            tracing::warn!("fib: cradle set_etree_leaf_label {label} failed: {e}");
        }
    }

    /// EVPN E-Tree over VXLAN (RFC 8317, the V1+ scheme): the PE at VTEP
    /// `remote` is (`leaf_only`) or is no longer leaf-only in bridge domain
    /// `bd`. Its VXLAN BUM is then kept off our leaf ports, and our leaves'
    /// BUM is not sent to it. Mirrored; replayed after the VXLAN slots.
    pub async fn set_etree_remote(&self, bd: u32, remote: IpAddr, leaf_only: bool) {
        {
            let mut m = self.mirror.lock().await;
            if leaf_only {
                m.etree_remotes.insert((bd, remote));
            } else {
                m.etree_remotes.remove(&(bd, remote));
            }
        }
        let result = async {
            self.client()
                .await?
                .set_etree_remote(pb::EtreeRemote {
                    bd,
                    remote: remote.to_string(),
                    leaf_only,
                })
                .await?;
            anyhow::Ok(())
        }
        .await;
        if let Err(e) = result {
            tracing::warn!("fib: cradle set_etree_remote bd {bd} {remote} {leaf_only} failed: {e}");
        }
    }

    /// EVPN E-Tree over SRv6 (RFC 9819 §3.2): the PE whose End.DT2M SID is
    /// `sid` gets (`root_only`), or again may get, no leaf BUM: its leaf
    /// argument cannot be placed, so its slots serve roots only. Mirrored;
    /// replayed before the SRv6 slots.
    pub async fn set_etree_root_only(&self, sid: Ipv6Addr, root_only: bool) {
        {
            let mut m = self.mirror.lock().await;
            if root_only {
                m.etree_root_only.insert(sid);
            } else {
                m.etree_root_only.remove(&sid);
            }
        }
        let result = async {
            self.client()
                .await?
                .set_etree_root_only(pb::EtreeRootOnly {
                    remote: sid.to_string(),
                    label: 0,
                    root_only,
                })
                .await?;
            anyhow::Ok(())
        }
        .await;
        if let Err(e) = result {
            tracing::warn!("fib: cradle set_etree_root_only {sid} {root_only} failed: {e}");
        }
    }

    /// EVPN E-Tree over SRv6 (RFC 8317, RFC 8986 §4.12): this PE's leaf
    /// argument, for decap (0 = none). A copy a peer sends with it in our
    /// End.DT2M SID came from a leaf AC and is kept off our leaf ports.
    /// Mirrored; replayed before the SRv6 slots.
    pub async fn set_etree_leaf_arg(&self, arg: u32) {
        self.mirror.lock().await.etree_leaf_arg = arg;
        let result = async {
            self.client()
                .await?
                .set_etree_leaf_arg(pb::EtreeLeafArg { arg })
                .await?;
            anyhow::Ok(())
        }
        .await;
        if let Err(e) = result {
            tracing::warn!("fib: cradle set_etree_leaf_arg {arg} failed: {e}");
        }
    }

    /// EVPN E-Tree over SRv6 (RFC 8317): the leaf slot toward the PE whose
    /// End.DT2M SID for bridge domain `bd` is `sid` — BUM from local leaf
    /// ports only, sent to `leaf_sid` (`sid` with that PE's leaf argument
    /// placed, RFC 9819 §3.3). cradle then keeps leaf BUM off the PE's
    /// plain slot. Mirrored.
    pub async fn repl_slot_add_srv6_leaf(&self, bd: u32, sid: Ipv6Addr, leaf_sid: Ipv6Addr) {
        self.mirror
            .lock()
            .await
            .repl_slots_srv6_leaf
            .insert((bd, sid), leaf_sid);
        let result = async {
            self.client()
                .await?
                .add_repl_slot(pb::ReplSlot {
                    bd,
                    remote_sid: sid.to_string(),
                    remote_vtep: String::new(),
                    remote_pe: String::new(),
                    remote_label: 0,
                    esi: String::new(),
                    esi_label: 0,
                    etree_leaf_label: 0,
                    etree_leaf_sid: leaf_sid.to_string(),
                })
                .await?;
            anyhow::Ok(())
        }
        .await;
        if let Err(e) = result {
            tracing::warn!("fib: cradle repl_slot_add_srv6_leaf bd {bd} {sid} failed: {e}");
        }
    }

    /// Inverse of [`Self::repl_slot_add_srv6_leaf`]: cradle keys the leaf
    /// slot on `(bd, sid)` apart from the plain one; any non-empty
    /// `etree_leaf_sid` names it.
    pub async fn repl_slot_del_srv6_leaf(&self, bd: u32, sid: Ipv6Addr) {
        let Some(leaf_sid) = self
            .mirror
            .lock()
            .await
            .repl_slots_srv6_leaf
            .remove(&(bd, sid))
        else {
            return;
        };
        let result = async {
            self.client()
                .await?
                .del_repl_slot(pb::ReplSlot {
                    bd,
                    remote_sid: sid.to_string(),
                    remote_vtep: String::new(),
                    remote_pe: String::new(),
                    remote_label: 0,
                    esi: String::new(),
                    esi_label: 0,
                    etree_leaf_label: 0,
                    etree_leaf_sid: leaf_sid.to_string(),
                })
                .await?;
            anyhow::Ok(())
        }
        .await;
        if let Err(e) = result {
            tracing::warn!("fib: cradle repl_slot_del_srv6_leaf bd {bd} {sid} failed: {e}");
        }
    }

    /// Inverse of [`Self::repl_slot_add_mpls_es`].
    pub async fn repl_slot_del_mpls_es(&self, bd: u32, pe: IpAddr, esi: &str) {
        self.mirror
            .lock()
            .await
            .repl_slots_mpls_es
            .retain(|(b, p, _, e, _)| !(*b == bd && *p == pe && e == esi));
        let result = async {
            self.client()
                .await?
                .del_repl_slot(pb::ReplSlot {
                    bd,
                    remote_sid: String::new(),
                    remote_vtep: String::new(),
                    remote_pe: pe.to_string(),
                    remote_label: 0,
                    esi: esi.to_string(),
                    esi_label: 0,
                    etree_leaf_label: 0,
                    etree_leaf_sid: String::new(),
                })
                .await?;
            anyhow::Ok(())
        }
        .await;
        if let Err(e) = result {
            tracing::warn!("fib: cradle repl_slot_del_mpls_es bd {bd} {pe} es {esi} failed: {e}");
        }
    }

    /// Remove a `(bd, pe)` MPLS replication slot. cradle keys the slot on
    /// `(bd, PE)`, so the label is not needed to find it.
    pub async fn repl_slot_del_mpls(&self, bd: u32, pe: IpAddr) {
        self.mirror
            .lock()
            .await
            .repl_slots_mpls
            .retain(|(b, p, _)| !(*b == bd && *p == pe));
        let result = async {
            self.client()
                .await?
                .del_repl_slot(pb::ReplSlot {
                    bd,
                    remote_sid: String::new(),
                    remote_vtep: String::new(),
                    remote_pe: pe.to_string(),
                    remote_label: 0,
                    esi: String::new(),
                    esi_label: 0,
                    etree_leaf_label: 0,
                    etree_leaf_sid: String::new(),
                })
                .await?;
            anyhow::Ok(())
        }
        .await;
        if let Err(e) = result {
            tracing::warn!("fib: cradle repl_slot_del_mpls bd {bd} {pe} failed: {e}");
        }
    }

    /// Remove a `(vni, vtep)` VXLAN replication slot.
    pub async fn repl_slot_del_vxlan(&self, vni: u32, vtep: IpAddr) {
        self.mirror
            .lock()
            .await
            .repl_slots_vxlan
            .remove(&(vni, vtep));
        let result = async {
            self.client()
                .await?
                .del_repl_slot(pb::ReplSlot {
                    bd: vni,
                    remote_sid: String::new(),
                    remote_vtep: vtep.to_string(),
                    remote_pe: String::new(),
                    remote_label: 0,
                    esi: String::new(),
                    esi_label: 0,
                    etree_leaf_label: 0,
                    etree_leaf_sid: String::new(),
                })
                .await?;
            anyhow::Ok(())
        }
        .await;
        if let Err(e) = result {
            tracing::warn!("fib: cradle repl_slot_del_vxlan vni {vni} {vtep} failed: {e}");
        }
    }

    /// Bind an L2VNI to its bridge domain in the cradle datapath (both
    /// directions). Today `bd == vni`, matching the `bd` field the Type-2/3
    /// tees send.
    pub async fn set_vni(&self, vni: u32, vlan: u32) {
        self.mirror.lock().await.vnis.insert(vni, vlan);
        let result = async {
            self.client()
                .await?
                .set_vni(pb::Vni {
                    vni,
                    vlan,
                    l3: false,
                    vrf: 0,
                    rmac: String::new(),
                })
                .await?;
            anyhow::Ok(())
        }
        .await;
        if let Err(e) = result {
            tracing::warn!("fib: cradle set_vni {vni} vlan {vlan} failed: {e}");
        }
    }

    /// Bind an L3VNI to a VRF with this PE's router MAC (EVPN symmetric IRB):
    /// a received VXLAN frame with `vni` routes its inner IP in `vrf`.
    pub async fn set_vni_l3(&self, vni: u32, vrf: u32, rmac: [u8; 6]) {
        self.mirror.lock().await.vnis_l3.insert(vni, (vrf, rmac));
        let rmac_str = format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            rmac[0], rmac[1], rmac[2], rmac[3], rmac[4], rmac[5]
        );
        let result = async {
            self.client()
                .await?
                .set_vni(pb::Vni {
                    vni,
                    vlan: 0,
                    l3: true,
                    vrf,
                    rmac: rmac_str,
                })
                .await?;
            anyhow::Ok(())
        }
        .await;
        if let Err(e) = result {
            tracing::warn!("fib: cradle set_vni_l3 {vni} vrf {vrf} failed: {e}");
        }
    }

    /// Remove an L2VNI binding (the VXLAN device is gone). The fabric VTEP
    /// source is left as-is — it is fabric-wide, not per-VNI.
    pub async fn del_vni(&self, vni: u32) {
        {
            let mut m = self.mirror.lock().await;
            m.vnis.remove(&vni);
            m.vnis_l3.remove(&vni);
        }
        let result = async {
            self.client().await?.del_vni(pb::VniDel { vni }).await?;
            anyhow::Ok(())
        }
        .await;
        if let Err(e) = result {
            tracing::warn!("fib: cradle del_vni {vni} failed: {e}");
        }
    }

    /// EVPN multihoming (RFC 7432 §5): name Ethernet Segment `esi`'s local
    /// access ports (replace semantics). Mirrored — the port list is what the
    /// non-DF rows render onto, so a respawned engine needs it back before
    /// any role. cradle resolves the names, so a port it has not attached
    /// yet is a (logged) failure the caller re-sends on the link edge.
    pub async fn set_ethernet_segment(&self, esi: &str, ports: &[String], esi_label: u32) {
        self.mirror
            .lock()
            .await
            .es_ports
            .insert(esi.to_string(), (ports.to_vec(), esi_label));
        let result = async {
            self.client()
                .await?
                .set_ethernet_segment(pb::EthernetSegment {
                    esi: esi.to_string(),
                    ports: ports.to_vec(),
                    esi_label,
                })
                .await?;
            anyhow::Ok(())
        }
        .await;
        if let Err(e) = result {
            tracing::warn!("fib: cradle set_ethernet_segment {esi} {ports:?} failed: {e}");
        }
    }

    /// Forget Ethernet Segment `esi` (its ports forward BUM unconditionally
    /// again) and every role recorded for it.
    pub async fn del_ethernet_segment(&self, esi: &str) {
        {
            let mut m = self.mirror.lock().await;
            m.es_ports.remove(esi);
            m.es_nondf.retain(|(e, _), _| e != esi);
            m.es_peers.remove(esi);
        }
        let result = async {
            self.client()
                .await?
                .del_ethernet_segment(pb::EthernetSegmentDel {
                    esi: esi.to_string(),
                })
                .await?;
            anyhow::Ok(())
        }
        .await;
        if let Err(e) = result {
            tracing::warn!("fib: cradle del_ethernet_segment {esi} failed: {e}");
        }
    }

    /// This PE's Designated Forwarder role for segment `esi` in bridge
    /// domain `bd` (RFC 7432 §8.5): `df == false` is the non-DF BUM filter,
    /// `true` clears it; under `single_active` (§14.1.1) a non-DF port is
    /// a standby that blocks both directions. Only the non-DF side is
    /// mirrored (see `CradleMirror::es_nondf`).
    pub async fn set_es_role(&self, esi: &str, bd: u32, df: bool, single_active: bool) {
        {
            let mut m = self.mirror.lock().await;
            if df {
                m.es_nondf.remove(&(esi.to_string(), bd));
            } else {
                m.es_nondf.insert((esi.to_string(), bd), single_active);
            }
        }
        let result = async {
            self.client()
                .await?
                .set_es_role(pb::EsRole {
                    esi: esi.to_string(),
                    bd,
                    df,
                    single_active,
                })
                .await?;
            anyhow::Ok(())
        }
        .await;
        if let Err(e) = result {
            tracing::warn!(
                "fib: cradle set_es_role {esi} bd {bd} df {df} single-active {single_active} \
                 failed: {e}"
            );
        }
    }

    /// The Ethernet Segment nexthop group for `(esi, bd)` (RFC 7432 §8.4
    /// aliasing; replace semantics, empty = no group). Mirrored; replayed
    /// after the VNI bindings (a VXLAN member takes the domain's VNI from
    /// them) and before the FDB entries that resolve through it.
    pub async fn set_es_nhg(
        &self,
        esi: &str,
        bd: u32,
        members: &[crate::rib::EsNhgMember],
        single_active: bool,
    ) {
        {
            let mut m = self.mirror.lock().await;
            if members.is_empty() {
                m.es_nhg.remove(&(esi.to_string(), bd));
            } else {
                m.es_nhg
                    .insert((esi.to_string(), bd), (single_active, members.to_vec()));
            }
        }
        let pb_members = members
            .iter()
            .map(|mm| match *mm {
                crate::rib::EsNhgMember::Srv6(sid) => pb::EsNhgMember {
                    remote_sid: sid.to_string(),
                    remote_vtep: String::new(),
                    remote_pe: String::new(),
                    remote_label: 0,
                },
                crate::rib::EsNhgMember::Vxlan(vtep) => pb::EsNhgMember {
                    remote_sid: String::new(),
                    remote_vtep: vtep.to_string(),
                    remote_pe: String::new(),
                    remote_label: 0,
                },
                crate::rib::EsNhgMember::Mpls { pe, label } => pb::EsNhgMember {
                    remote_sid: String::new(),
                    remote_vtep: String::new(),
                    remote_pe: pe.to_string(),
                    remote_label: label,
                },
            })
            .collect();
        let result = async {
            self.client()
                .await?
                .set_es_nhg(pb::EsNhg {
                    esi: esi.to_string(),
                    bd,
                    members: pb_members,
                    single_active,
                })
                .await?;
            anyhow::Ok(())
        }
        .await;
        if let Err(e) = result {
            tracing::warn!("fib: cradle set_es_nhg {esi} bd {bd} {members:?} failed: {e}");
        }
    }

    /// `mac` in bridge domain `bd` sits behind Ethernet Segment `esi`: an
    /// overlay FDB entry that resolves through the segment's nexthop group
    /// (`FdbRemote.esi`). Mirrored under the MAC like the other FDB kinds;
    /// `fdb_del` clears it.
    pub async fn fdb_add_es(&self, bd: u32, mac: [u8; 6], esi: &str, etree_leaf: bool) {
        {
            let mut m = self.mirror.lock().await;
            m.fdb.remove(&(bd, mac));
            m.fdb_vxlan.remove(&(bd, mac));
            m.fdb_mpls.remove(&(bd, mac));
            m.fdb_local.remove(&(bd, mac));
            m.fdb_es.insert((bd, mac), esi.to_string());
            m.set_etree_leaf((bd, mac), etree_leaf);
        }
        let mac_str = format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
        );
        let result = async {
            self.client()
                .await?
                .add_fdb_remote(pb::FdbRemote {
                    mac: mac_str.clone(),
                    bd,
                    remote_sid: String::new(),
                    nexthop_id: 0,
                    remote_vtep: String::new(),
                    remote_pe: String::new(),
                    remote_label: 0,
                    esi: esi.to_string(),
                    etree_leaf,
                })
                .await?;
            anyhow::Ok(())
        }
        .await;
        if let Err(e) = result {
            tracing::warn!("fib: cradle fdb_add_es bd {bd} {mac_str} es {esi} failed: {e}");
        }
    }

    /// `mac` in bridge domain `bd` is on a segment this node is attached to:
    /// a static local entry on our access port `port` (`AddFdbLocal` — not
    /// aged, not reported by WatchFdb). Mirrored; `fdb_del` clears it.
    pub async fn fdb_add_local(&self, bd: u32, mac: [u8; 6], port: &str) {
        {
            let mut m = self.mirror.lock().await;
            m.fdb.remove(&(bd, mac));
            m.fdb_vxlan.remove(&(bd, mac));
            m.fdb_mpls.remove(&(bd, mac));
            m.fdb_es.remove(&(bd, mac));
            m.fdb_etree_leaf.remove(&(bd, mac));
            m.fdb_local.insert((bd, mac), port.to_string());
        }
        let mac_str = format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
        );
        let result = async {
            self.client()
                .await?
                .add_fdb_local(pb::FdbLocal {
                    mac: mac_str.clone(),
                    bd,
                    port: port.to_string(),
                })
                .await?;
            anyhow::Ok(())
        }
        .await;
        if let Err(e) = result {
            tracing::warn!("fib: cradle fdb_add_local bd {bd} {mac_str} port {port} failed: {e}");
        }
    }

    /// The other PEs on segment `esi` (their VTEP / overlay source addresses,
    /// from the Type-4 routes; replace semantics) — cradle's split-horizon /
    /// local-bias peer list (RFC 8365 §8.3.1). Mirrored; replayed after the
    /// segment's ports.
    pub async fn set_es_peers(&self, esi: &str, vteps: &[IpAddr]) {
        self.mirror
            .lock()
            .await
            .es_peers
            .insert(esi.to_string(), vteps.to_vec());
        let result = async {
            self.client()
                .await?
                .set_es_peers(pb::EsPeers {
                    esi: esi.to_string(),
                    vteps: vteps.iter().map(|v| v.to_string()).collect(),
                })
                .await?;
            anyhow::Ok(())
        }
        .await;
        if let Err(e) = result {
            tracing::warn!("fib: cradle set_es_peers {esi} {vteps:?} failed: {e}");
        }
    }

    /// Set the local VTEP source (VXLAN outer source + decap match) for
    /// `addr`'s address family — cradle keeps one slot per family, so a
    /// dual-stack fabric sets both. Idempotent; last write per family wins.
    ///
    /// An IPv6 source is also the outer source of our MAC-in-SRv6
    /// encapsulation: an EVPN-over-SRv6 PE declares its VNIs with the same
    /// device shape (an IPv6 `local-address`), and that address — the PE's
    /// EVPN source, its Type-4 Originating IP under `vtep-source` — is what
    /// a multihoming peer matches our overlay BUM against for split
    /// horizon (RFC 8365 §8.3.1). It overrides the first-local-SID fallback
    /// whichever arrives first.
    pub async fn set_vtep_source(&self, addr: IpAddr) {
        {
            let mut m = self.mirror.lock().await;
            match addr {
                IpAddr::V4(v4) => m.vtep_source = Some(v4),
                IpAddr::V6(v6) => m.vtep_source6 = Some(v6),
            }
        }
        if addr.is_ipv6() {
            self.encap_src_set.store(true, Ordering::Relaxed);
            self.set_srv6_encap_source(addr).await;
        }
        let result = async {
            self.client()
                .await?
                .set_vtep_source(pb::VtepSource {
                    addr: addr.to_string(),
                })
                .await?;
            anyhow::Ok(())
        }
        .await;
        if let Err(e) = result {
            tracing::warn!("fib: cradle set_vtep_source {addr} failed: {e}");
        }
    }

    /// Install an egress-protection mirror route (the End.M context): the
    /// protected egress PE's locator `prefix` reproduces locally as an
    /// `End.DT46` decap into `vrf_table` — the cradle twin of the kernel's
    /// mirror-context-table route.
    pub async fn mirror_route_add(&self, ctx: u32, prefix: ipnet::Ipv6Net, vrf_table: u32) {
        self.mirror
            .lock()
            .await
            .mirror_routes
            .insert((ctx, prefix), vrf_table);
        let result = async {
            self.client()
                .await?
                .add_mirror_route(pb::MirrorRoute {
                    ctx,
                    prefix: prefix.addr().to_string(),
                    prefix_len: prefix.prefix_len() as u32,
                    behavior: 4, // SRV6_BH_END_DT46
                    vrf_table_id: cradle_vrf(vrf_table),
                })
                .await?;
            anyhow::Ok(())
        }
        .await;
        if let Err(e) = result {
            tracing::warn!("fib: cradle mirror_route_add {prefix} failed: {e}");
        }
    }

    /// Remove a mirror route.
    pub async fn mirror_route_del(&self, ctx: u32, prefix: ipnet::Ipv6Net) {
        self.mirror
            .lock()
            .await
            .mirror_routes
            .remove(&(ctx, prefix));
        let result = async {
            self.client()
                .await?
                .del_mirror_route(pb::MirrorRouteDel {
                    ctx,
                    prefix: prefix.addr().to_string(),
                    prefix_len: prefix.prefix_len() as u32,
                })
                .await?;
            anyhow::Ok(())
        }
        .await;
        if let Err(e) = result {
            tracing::warn!("fib: cradle mirror_route_del {prefix} failed: {e}");
        }
    }

    /// Feed a resolved neighbor (ARP/ND) into the cradle data plane — the
    /// MPLS egress rewrite (`mpls_l2_xmit`) resolves destination MACs from
    /// this state rather than the kernel neighbor table.
    pub async fn neighbor_add(&self, ip: IpAddr, oif_index: u32, mac: [u8; 6]) {
        self.mirror
            .lock()
            .await
            .neighbors
            .insert((ip, oif_index), mac);
        let mac = format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
        );
        let result = async {
            let mut client = self.client().await?;
            match ip {
                IpAddr::V4(v4) => {
                    client
                        .set_neighbor4(pb::Neighbor4 {
                            oif: String::new(),
                            ip: v4.to_string(),
                            mac,
                            oif_index,
                        })
                        .await?;
                }
                IpAddr::V6(v6) => {
                    client
                        .set_neighbor6(pb::Neighbor6 {
                            oif: String::new(),
                            ip: v6.to_string(),
                            mac,
                            oif_index,
                        })
                        .await?;
                }
            }
            anyhow::Ok(())
        }
        .await;
        if let Err(e) = result {
            tracing::warn!("fib: cradle neighbor_add {ip} failed: {e}");
        }
    }
}

#[cfg(test)]
mod tee_rate {
    use super::*;

    /// Not a test: the rate of the tee against an engine which is running.
    /// How fast the caller, the RIB loop, gets rid of its routes, and how
    /// fast the engine has them.
    ///
    /// ```text
    /// CRADLE_BENCH_ENDPOINT=unix:/run/vpp/cradle.sock CRADLE_BENCH_OIF=<kernel ifindex> \
    ///   CRADLE_BENCH_GATEWAY=<address> [CRADLE_BENCH_GATEWAY6=<address>] \
    ///   [CRADLE_BENCH_ROUTES=<n>] \
    ///   cargo test -p zebra-rs --release tee_rate -- --ignored --nocapture
    /// ```
    ///
    /// The routes are prefixes of 24 bits from 1.0.0.0 on, by one nexthop,
    /// and are deleted again. With a gateway of IPv6 the same follows with
    /// prefixes of 64 bits from 2001:db9:: on.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs a running engine, named by CRADLE_BENCH_ENDPOINT"]
    async fn against_a_live_engine() {
        let var = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"));
        let endpoint = var("CRADLE_BENCH_ENDPOINT");
        let oif: u32 = var("CRADLE_BENCH_OIF").parse().unwrap();
        let gateway: IpAddr = var("CRADLE_BENCH_GATEWAY").parse().unwrap();
        let n: u32 = std::env::var("CRADLE_BENCH_ROUTES")
            .map(|n| n.parse().unwrap())
            .unwrap_or(100_000);

        let cradle = CradleFib::new(&endpoint);
        let stats = cradle.tee_stats();
        let member: Member = (Some(gateway), oif, vec![], vec![], 0, None, None);
        let prefix = |i: u32| Ipv4Net::new(Ipv4Addr::from((1u32 << 24) + (i << 8)), 24).unwrap();
        let drained = || async {
            while stats.pending() > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        };
        let get = |c: &std::sync::atomic::AtomicU64| c.load(Ordering::Relaxed);

        let start = std::time::Instant::now();
        for i in 0..n {
            cradle
                .route_install(prefix(i), 0, vec![member.clone()])
                .await;
        }
        let queued = start.elapsed();
        drained().await;
        let done = start.elapsed();
        println!(
            "{n} routes: the caller was done after {:.3} s ({:.0} routes/s), the engine after \
             {:.3} s ({:.0} routes/s); {} RPCs, {} routes in batches, {} failed, {} dropped",
            queued.as_secs_f64(),
            n as f64 / queued.as_secs_f64(),
            done.as_secs_f64(),
            n as f64 / done.as_secs_f64(),
            get(&stats.rpcs),
            get(&stats.batched),
            get(&stats.failed),
            get(&stats.dropped),
        );
        assert_eq!(get(&stats.failed) + get(&stats.dropped), 0);

        let start = std::time::Instant::now();
        for i in 0..n {
            cradle.route_del(prefix(i), 0).await;
        }
        let queued = start.elapsed();
        drained().await;
        let done = start.elapsed();
        println!(
            "{n} deletes: the caller was done after {:.3} s, the engine after {:.3} s \
             ({:.0} routes/s)",
            queued.as_secs_f64(),
            done.as_secs_f64(),
            n as f64 / done.as_secs_f64(),
        );
        assert_eq!(get(&stats.failed) + get(&stats.dropped), 0);

        let Ok(gateway6) = std::env::var("CRADLE_BENCH_GATEWAY6") else {
            return;
        };
        let gateway6: IpAddr = gateway6.parse().unwrap();
        let member6: Member = (Some(gateway6), oif, vec![], vec![], 0, None, None);
        let prefix6 = |i: u32| {
            let base = u128::from("2001:db9::".parse::<Ipv6Addr>().unwrap());
            Ipv6Net::new(Ipv6Addr::from(base + ((i as u128) << 64)), 64).unwrap()
        };
        let start = std::time::Instant::now();
        for i in 0..n {
            cradle
                .route_install6(prefix6(i), 0, vec![member6.clone()])
                .await;
        }
        let queued = start.elapsed();
        drained().await;
        let done = start.elapsed();
        println!(
            "{n} IPv6 routes: the caller was done after {:.3} s, the engine after {:.3} s \
             ({:.0} routes/s)",
            queued.as_secs_f64(),
            done.as_secs_f64(),
            n as f64 / done.as_secs_f64(),
        );
        assert_eq!(get(&stats.failed) + get(&stats.dropped), 0);

        let start = std::time::Instant::now();
        for i in 0..n {
            cradle.route_del6(prefix6(i), 0).await;
        }
        let queued = start.elapsed();
        drained().await;
        let done = start.elapsed();
        println!(
            "{n} IPv6 deletes: the caller was done after {:.3} s, the engine after {:.3} s \
             ({:.0} routes/s)",
            queued.as_secs_f64(),
            done.as_secs_f64(),
            n as f64 / done.as_secs_f64(),
        );
        assert_eq!(get(&stats.failed) + get(&stats.dropped), 0);
    }
}

#[cfg(test)]
mod encap_source_tests {
    use super::*;
    use crate::rib::{Sid, SidAllocationType, SidBehavior, SidContext, SidOwner};

    fn sid(addr: &str, behavior: SidBehavior) -> Sid {
        Sid {
            addr: addr.parse().unwrap(),
            behavior,
            context: SidContext::None,
            owner: SidOwner::new("isis", 0),
            locator: "LOC1".to_string(),
            allocation_type: SidAllocationType::Dynamic,
            ifindex: 0,
            nh6: None,
            structure: None,
            table_id: 0,
            segs: Vec::new(),
            flavors: 0,
        }
    }

    /// The first local SID lends its address as the source of what we
    /// encapsulate. Whichever is first: IS-IS installs the LIB twin of an
    /// adjacency SID along with the rest, and that one is no address of
    /// this node.
    #[test]
    fn the_lib_twin_of_an_adjacency_sid_is_no_source() {
        assert!(is_encap_source_candidate(&sid(
            "fcbb:bbbb:1::",
            SidBehavior::UN
        )));
        assert!(is_encap_source_candidate(&sid(
            "fcbb:bbbb:1:e000::",
            SidBehavior::UA
        )));
        assert!(is_encap_source_candidate(&sid(
            "fcbb:bbbb:1:40::",
            SidBehavior::EndDT46
        )));
        assert!(!is_encap_source_candidate(&sid(
            "fcbb:bbbb:e000::",
            SidBehavior::UALib
        )));
    }
}

#[cfg(test)]
mod slot_replay_tests {
    use super::*;

    /// A replayed engine gets every flood-slot restriction before the slot
    /// it restricts: a leaf-only VXLAN remote's mark before its slot, and a
    /// PE's leaf and segment slots before its plain MPLS slot.
    #[test]
    fn restrictions_replay_before_their_slots() {
        let pe: IpAddr = "192.0.2.2".parse().unwrap();
        let mut m = CradleMirror::default();
        m.repl_slots_vxlan.insert((100, pe));
        m.etree_remotes.insert((100, pe));
        m.repl_slots_mpls.insert((200, pe, 2200));
        m.repl_slots_mpls_es
            .insert((200, pe, 2200, "00:11:22:33:44:55:66:77:88:99".into(), 2900));
        m.repl_slots_mpls_leaf.insert((200, pe), (2200, 2800));
        m.etree_leaf_label = 1800;

        assert_eq!(
            slot_replay(&m, SlotFamily::Vxlan),
            vec![SlotOp::EtreeRemote(100, pe), SlotOp::VxlanSlot(100, pe)]
        );
        let mpls = slot_replay(&m, SlotFamily::Mpls);
        let at = |want: fn(&SlotOp) -> bool| mpls.iter().position(want).unwrap();
        let plain = at(|op| matches!(op, SlotOp::MplsSlot(..)));
        assert!(at(|op| matches!(op, SlotOp::MplsLeafSlot(..))) < plain);
        assert!(at(|op| matches!(op, SlotOp::MplsEsSlot(..))) < plain);
        assert!(at(|op| matches!(op, SlotOp::EtreeLeafLabel(_))) < plain);
        assert_eq!(mpls.len(), 4);
    }

    /// RFC 9819 §3.2: a root-only SRv6 slot group's mark replays before its
    /// plain slot, so a respawned engine never floods a leaf's BUM to a PE
    /// whose leaf argument cannot be placed.
    #[test]
    fn a_root_only_mark_replays_before_the_srv6_slot() {
        let sid: Ipv6Addr = "fd00:2:0:200::".parse().unwrap();
        let mut m = CradleMirror::default();
        m.repl_slots.insert((300, sid));
        m.etree_root_only.insert(sid);
        assert_eq!(
            slot_replay(&m, SlotFamily::Srv6),
            vec![SlotOp::EtreeRootOnly(sid), SlotOp::Srv6Slot(300, sid)]
        );
    }
}

#[cfg(test)]
mod engine_probe_tests {
    use super::*;

    fn stat(name: &str, packets: u64) -> pb::StatEntry {
        pb::StatEntry {
            name: name.to_string(),
            packets,
        }
    }

    /// The instance id is the `engine_start_time` entry's value; an engine
    /// that reports only packet counters (the eBPF cradle daemon) has none.
    /// Every call names this process, with one value for as long as it runs.
    #[test]
    fn every_call_carries_the_client_instance() {
        let id = client_instance();
        assert_ne!(id, 0, "zero reads as not given");
        assert_eq!(id, client_instance());

        let request = with_client_instance(tonic::Request::new(())).unwrap();
        let sent = request.metadata().get(CLIENT_INSTANCE).unwrap();
        assert_eq!(sent.to_str().unwrap(), id.to_string());
    }

    #[test]
    fn the_instance_id_is_the_engine_start_time_entry() {
        let vpp = [stat("rx", 7), stat("engine_start_time", 1_765_000_000_000)];
        assert_eq!(
            EngineProbe::from_stats(&vpp).instance,
            Some(1_765_000_000_000)
        );
        assert_eq!(EngineProbe::from_stats(&[stat("rx", 7)]).instance, None);
        assert_eq!(EngineProbe::from_stats(&[]).instance, None);
    }
}
