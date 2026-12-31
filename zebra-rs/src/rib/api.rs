use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net};
use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};

use super::{BulkPhase, Link, MacAddr, Rib, RibType, RouteBatch, link::LinkAddr};

/// One nexthop entry inside a `FlexAlgoRoute`. Flattens the IS-IS
/// internal `SpfNexthop` to the public-API minimum: the IPv4 next-hop
/// address, the egress ifindex, and the outer MPLS label to push.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlexAlgoNexthop {
    pub addr: Ipv4Addr,
    pub ifindex: u32,
    /// Outer MPLS label = the route origin's SRGB.start + the algo-N
    /// Prefix-SID index. The receiver of this struct (Color-aware
    /// nexthop resolver) pushes this label as the outermost LSP
    /// segment when forwarding a service route into the Flex-Algo
    /// path.
    pub label: u32,
}

/// Per-algorithm IPv4 route snapshot published from IS-IS (RFC 9350)
/// to RIB. Carries only the fields downstream consumers need —
/// IS-IS internals (`dest_vertex`, TI-LFA backup, raw `SidLabelValue`)
/// stay in the IS-IS module.
///
/// `algo` is the IS-IS Flex-Algorithm id (128..=255). The same
/// `(algo, prefix)` pair may arrive multiple times across IS-IS SPF
/// cycles; each arrival replaces the previous snapshot for that key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlexAlgoRoute {
    pub algo: u8,
    pub prefix: Ipv4Net,
    pub metric: u32,
    pub nexthops: Vec<FlexAlgoNexthop>,
}

/// Per-algorithm SRv6 colour-steering snapshot published from IS-IS to
/// RIB (the SRv6 twin of `FlexAlgoRoute`). Maps a destination `prefix`
/// (IPv4 or IPv6) reachable in algo-N to the *advertising node's* algo-N
/// SRv6 End SID. Unlike SR-MPLS there is no per-prefix SID — every
/// prefix a node advertises maps to that one node End SID — so the
/// colour-aware resolver imposes an H.Encap toward `end_sid` rather than
/// pushing an outer label. The same `(algo, prefix)` may arrive across
/// SPF cycles; each arrival replaces the previous snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlexAlgoSrv6Route {
    pub algo: u8,
    pub prefix: IpNet,
    pub end_sid: Ipv6Addr,
}

/// One bridge-FDB row, distilled from the larger `FibNeighbor` so
/// subscribers don't need to drag the full address-family / state
/// surface around. Sent on `Rib::neighbors` insert / remove for
/// AF_BRIDGE entries whose master maps to a known VNI.
///
/// `flags` carries the kernel's `NTF_*` bits — most importantly
/// `NTF_EXT_LEARNED` (bit 0x10), which an EVPN advertise consumer
/// must check to avoid re-advertising MACs that this same daemon
/// just installed from a remote peer, and `NTF_STICKY` (0x40), a MAC
/// advertised sticky. A remote sticky MAC is installed without
/// `NTF_EXT_LEARNED`; it is on a VXLAN port, and no row there becomes
/// an `FdbEntry`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FdbEntry {
    pub vni: u32,
    pub mac: MacAddr,
    pub ip: Option<IpAddr>,
    pub ifindex: u32,
    pub bridge_ifindex: u32,
    pub flags: u8,
    /// Local VTEP source IP — the `local` address configured on the
    /// VXLAN slave of `bridge_ifindex` (`IFLA_VXLAN_LOCAL` /
    /// `IFLA_VXLAN_LOCAL6`). The EVPN advertise path uses this as
    /// the BGP MP_REACH nexthop per RFC 8365 §5.1.3 — that's the IP
    /// remote peers will encapsulate VXLAN packets to. None when the
    /// VXLAN was created without an explicit `local` (kernel uses
    /// 0.0.0.0 / :: in that case); callers fall back to router-id.
    pub vxlan_local: Option<IpAddr>,
}

pub struct RibRxChannel {
    pub tx: UnboundedSender<RibRx>,
    pub rx: UnboundedReceiver<RibRx>,
}

impl RibRxChannel {
    pub fn new() -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        Self { tx, rx }
    }
}

/// How long the RIB waits, when a VRF is to be deleted, for its
/// subscribers to let go of it ([`RibRx::VrfGoing`]). A subscriber that
/// has nothing in the VRF lets go as it takes the message, and one that
/// closes sockets does so in well under a millisecond; this is the limit
/// for one that is busy or stuck, and the deletion goes on without it.
pub const VRF_RELEASE_WAIT: std::time::Duration = std::time::Duration::from_millis(200);

/// A subscriber's hold on a VRF that is about to be deleted
/// ([`RibRx::VrfGoing`]). The VRF's device and routes stay until every
/// hold is dropped, or [`VRF_RELEASE_WAIT`] is over. A subscriber gives
/// a clone to whatever of it still has a socket in the VRF, to be
/// dropped once the socket is closed; one that has nothing there drops
/// it with the message.
#[derive(Debug, Clone)]
pub struct VrfHold(#[allow(dead_code)] mpsc::Sender<()>);

/// A hold says nothing that could differ from another's: two messages
/// about the same VRF are the same message.
impl PartialEq for VrfHold {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

/// The RIB's end of the holds on a VRF: resolves when the last of them
/// is dropped.
pub struct VrfReleased(mpsc::Receiver<()>);

/// A hold to hand out clones of, and what tells when the last is gone.
pub fn vrf_hold() -> (VrfHold, VrfReleased) {
    let (tx, rx) = mpsc::channel(1);
    (VrfHold(tx), VrfReleased(rx))
}

impl VrfReleased {
    /// Wait until every hold is dropped, for `limit` at most. False if
    /// one was still held then.
    pub async fn wait(mut self, limit: std::time::Duration) -> bool {
        // Nothing is ever sent: the channel ends when its senders do.
        tokio::time::timeout(limit, self.0.recv()).await.is_ok()
    }

    /// For a test: whether every hold is dropped by now.
    #[cfg(test)]
    pub fn is_released(&mut self) -> bool {
        matches!(
            self.0.try_recv(),
            Err(mpsc::error::TryRecvError::Disconnected)
        )
    }
}

// Message from rib to protocol module.
#[derive(Debug, PartialEq)]
pub enum RibRx {
    LinkAdd(Link),
    LinkUp(u32),
    LinkDown(u32),
    /// The kernel link with this ifindex no longer exists. Protocol
    /// subscribers should drop any state keyed off it. Distinct from
    /// `LinkDown` (operational down) — `LinkDel` is permanent for
    /// this ifindex.
    LinkDel(u32),
    /// The `LinkDel` and the `LinkAdd` of this ifindex that follow are
    /// one link moving to another VRF: the same device on the same
    /// wire, not an end and a beginning. To `global_links` subscribers
    /// only, which get both halves. For what a subscriber keeps about
    /// the link's neighbours rather than about the link (`nd`: what its
    /// hosts were told of prefixes), which a deleted device takes with
    /// it and a moved one does not. A link that later has a deleted
    /// one's index is another link, with other neighbours.
    LinkMoving(u32),
    /// The MTU of an already-known link changed (operator
    /// `interface X mtu N`, or an external `ip link set`). Protocol
    /// modules cache MTU per interface for packet generation (OSPF DD
    /// `if_mtu`, IS-IS hello padding / LSP fragmentation) and for their
    /// own `show <proto> interface`; they update that cached value in
    /// place rather than rebuilding link state, so adjacencies/FSMs are
    /// untouched.
    LinkMtu {
        ifindex: u32,
        mtu: u32,
    },
    /// The hardware address of an already-known link changed. The
    /// kernel moves it on a live link in the ordinary course of our
    /// own configuration — a bridge recomputes its address from its
    /// port set on every enslave/release, a bond adopts its first
    /// slave's — and `ip link set ... address` is always available to
    /// the operator. IS-IS caches it as the circuit SNPA: the value
    /// the LAN three-way check compares against a neighbour's IS
    /// Neighbors TLV (ISO 10589 §8.4.2.5) and the DIS-election
    /// tie-breaker (§8.4.5), so a stale copy pins adjacencies at
    /// Init. Subscribers update the cached value in place. A
    /// brand-new link carries its address on `LinkAdd` and never
    /// sees this.
    LinkMac {
        ifindex: u32,
        mac: MacAddr,
    },
    AddrAdd(LinkAddr),
    AddrDel(LinkAddr),
    /// The lifetimes of an address that is known moved, and nothing
    /// else of it did: a lease was renewed, a Router Advertisement
    /// heard again. Not an `AddrAdd`, which has a protocol that
    /// advertises an interface's addresses originate anew: this comes
    /// with every renewal. It is for whoever counts lifetimes down
    /// (`nd`, for the prefixes its Router Advertisements name), and
    /// goes to `global_links` subscribers only.
    AddrRenewed(LinkAddr),
    RouterIdUpdate(Ipv4Addr),
    /// The running config's `system hostname`, `None` when it has none:
    /// the name a protocol advertises for this router when no hostname of
    /// its own is configured (IS-IS TLV 137, BGP's FQDN capability), ahead
    /// of the OS host name. Sent to every subscriber, whatever its VRF,
    /// when a commit changes it, and replayed to one that subscribes
    /// later. Also sent again, unchanged, when `--feature insomnia`
    /// renamed the system itself (`rib::hostname`): a subscriber left
    /// with the OS name then looks at that name again.
    HostnameUpdate(Option<String>),
    /// The name of the interface the RIB installs a local SRv6 SID with
    /// no outgoing interface on (End, uN, End.DT*): `segment-routing
    /// sid-interface` while that interface is up, the `sr0` dummy
    /// otherwise. Sent to every subscriber when it changes and replayed
    /// to one that subscribes later, for a protocol to show its own
    /// SIDs where they are. One that was never told has them on `sr0`.
    SidDevice(String),
    /// Bridge FDB entry just learned (or installed) on this host —
    /// emitted by RIB when a `FibMessage::NewNeighbor` for an
    /// AF_BRIDGE entry resolves to a known VNI. The EVPN advertise
    /// path consumes this to originate Type-2 routes.
    FdbAdd(FdbEntry),
    /// Inverse of `FdbAdd` — emitted on `FibMessage::DelNeighbor`.
    FdbDel(FdbEntry),
    /// Local VXLAN device with `IFLA_VXLAN_LOCAL` set. Emitted by
    /// RIB when a VXLAN slave is registered (`register_vxlan_ifindex`
    /// path in `link_add`) and replayed at subscribe time. The EVPN
    /// advertise path uses it to originate one Type-3 (Inclusive
    /// Multicast) route per local VTEP×VNI pair.
    VxlanAdd {
        vni: u32,
        vtep_local: IpAddr,
    },
    /// Inverse of `VxlanAdd` — emitted when the VXLAN device is
    /// removed or its VNI changes.
    VxlanDel {
        vni: u32,
    },
    /// Every L2VPN EVI a bridge port participates in: the VNIs carried by
    /// the VXLAN slaves of the bridge this port is enslaved to.
    ///
    /// A **snapshot, not a delta** — membership moves for several unrelated
    /// reasons (the port is enslaved or freed, a VXLAN joins or leaves the
    /// bridge, a VXLAN's VNI changes), and reconciling deltas from all of
    /// them is far easier to get wrong than replacing the set. An empty
    /// `vnis` therefore means "in no EVI", which is how a port leaving its
    /// bridge is reported; there is no separate removal message.
    ///
    /// Resolved here rather than in the subscriber because `Link.master`
    /// and `Link.vni` live here: BGP needs to know which EVIs an Ethernet
    /// Segment's access port covers (RFC 7432 §8.4 aliasing needs a
    /// per-EVI Type-1 A-D for each), and that is the only thing it needs —
    /// not a model of bridges.
    L2PortEvis {
        ifindex: u32,
        vnis: std::collections::BTreeSet<u32>,
    },
    /// Local IGMP/MLD membership snooped by the kernel bridge
    /// (`RTM_NEWMDB`), resolved to its VNI. The EVPN advertise path
    /// consumes this to originate a Type-6 SMET route. `source` is
    /// `None` for a `(*,G)` join, `Some` for `(S,G)`.
    SnoopJoin {
        vni: u32,
        vtep_local: IpAddr,
        group: IpAddr,
        source: Option<IpAddr>,
    },
    /// Inverse of `SnoopJoin` — emitted on `RTM_DELMDB`.
    SnoopLeave {
        vni: u32,
        vtep_local: IpAddr,
        group: IpAddr,
        source: Option<IpAddr>,
    },
    /// A Linux VRF master device the operator has committed. Emitted
    /// when [`crate::rib::inst::Message::VrfAdd`] has allocated a
    /// `table_id` and the netlink-side `ip link add` succeeded; also
    /// replayed at subscribe time so a late-subscribing protocol
    /// (e.g. BGP spawning after VRFs were configured at startup)
    /// catches the running set. The global BGP runtime uses this
    /// signal to lift `BgpVrf` from a placeholder
    /// `ProtoContext::default_table_no_rib` to a real
    /// `ProtoContext::for_vrf(rib, table_id, name)` once the kernel
    /// has acknowledged the VRF master.
    VrfAdd {
        name: String,
        table_id: u32,
        ifindex: u32,
    },
    /// The VRF master is about to be torn down, and is still there:
    /// its device, its routes, and so the way out for what a subscriber
    /// has in it. A connection closed now is closed for its peer too;
    /// one closed at [`Self::VrfDel`] is not, since a socket bound to a
    /// device that is gone has no way to say so. The RIB waits for
    /// `hold` to be dropped by every subscriber before it goes on
    /// ([`VrfHold`]), and sends `VrfDel` after the device is gone.
    VrfGoing {
        name: String,
        hold: VrfHold,
    },
    /// Inverse of [`Self::VrfAdd`] — the VRF master has been torn
    /// down.
    VrfDel {
        name: String,
    },
    /// Route-target sets attached to a VRF.
    /// `set vrf X {ipv4,ipv6} route-target {import,export} ...`
    /// flows in through `VrfBuilder` and lands here as a snapshot
    /// (the full set replaces whatever the subscriber had).
    /// Replayed at subscribe time alongside `VrfAdd` so a
    /// late-subscribing BGP catches the running config.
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
    EoR,
    /// The cradle eBPF tee just came up (`system cradle enabled` at config
    /// load, or the engine restarted). Whatever a subscriber teed through
    /// the FIB handle before this point was dropped, and the RIB's mirror
    /// replay cannot know about it — so a subscriber that diffs against
    /// what it believes it already sent must forget that and re-send. BGP
    /// re-syncs its Ethernet Segment state (ports and ESI label, DF roles,
    /// peers, aliasing groups, ESI-label slots).
    CradleUp,

    // ---- redistribute route push ---------------------------------
    //
    // Per-filter-row delivery of routes matched by a subscriber's
    // `RedistAdd` / `RedistUpdate`. `rtype` is at the message level
    // (every entry in a batch shares it by construction); `subtype`
    // is per-entry inside `RouteEntryV4`/`V6` so a wildcard
    // subscription replays in a single pass with one final EoR
    // instead of N walks and N EoRs. Self-route filtering is
    // enforced by RIB before send — a subscriber whose proto maps
    // to `rtype` will never see a RouteAdd of that rtype.
    RouteAdd {
        rtype: RibType,
        routes: RouteBatch,
        bulk: BulkPhase,
    },
    RouteDel {
        rtype: RibType,
        routes: RouteBatch,
        bulk: BulkPhase,
    },

    /// The forwarding plane's verdict on a prefix this speaker
    /// installed, from an FPM offload acknowledgement.
    ///
    /// Delivered to the BGP subscriber only, not broadcast: there is one
    /// of these per installed route, and no other protocol consumes
    /// them. `success = false` is a programming *failure* reported by
    /// the acknowledger — distinct from never hearing back at all, which
    /// the consumer's own timeout covers.
    RouteOffload {
        prefix: IpNet,
        success: bool,
    },

    // ---- `redistribute table <id>` route push ---------------------
    //
    // Per-kernel-table delivery for `Message::RedistTableAdd`
    // subscribers: routes the kernel holds in a non-main, non-VRF
    // routing table (installed externally, e.g. `ip route ... table
    // N`). Same batch/EoR discipline as RouteAdd/RouteDel; keyed by
    // `table_id` so a consumer redistributing several tables can
    // demux. v4-only today (FRR parity: only ospfd has a `table`
    // source).
    TableRouteAdd {
        table_id: u32,
        routes: RouteBatch,
        bulk: BulkPhase,
    },
    TableRouteDel {
        table_id: u32,
        routes: RouteBatch,
        bulk: BulkPhase,
    },

    // ---- IS-IS Flex-Algorithm route fan-out -----------------------
    //
    // BGP ↔ IS-IS Flex-Algorithm integration: IS-IS publishes per-algo
    // route snapshots to RIB via `Message::FlexAlgoRouteAdd/Del`;
    // RIB shadows them in `flex_algo_routes` and re-broadcasts via
    // the two RibRx variants below. The colour-aware nexthop
    // resolver is the first consumer; today the fan-out lands on
    // every subscribed protocol and they ignore it.
    FlexAlgoRouteAdd {
        route: FlexAlgoRoute,
    },
    FlexAlgoRouteDel {
        algo: u8,
        prefix: Ipv4Net,
    },
    /// SRv6 twin of `FlexAlgoRouteAdd/Del`: per-algo (prefix → node End
    /// SID) snapshots the colour-aware resolver LPMs to impose an
    /// H.Encap toward the destination node's algo-N End SID.
    FlexAlgoSrv6RouteAdd {
        route: FlexAlgoSrv6Route,
    },
    FlexAlgoSrv6RouteDel {
        algo: u8,
        prefix: IpNet,
    },

    // ---- Next-Hop Tracking ----------------------------------------
    //
    // Resolution result for a nexthop a client registered via
    // `Message::NexthopRegister`. The first update is pushed
    // immediately on registration; subsequent updates fire whenever
    // the covering route changes. `reachable == false` means the
    // nexthop no longer resolves.
    NexthopUpdate {
        /// The table the registration named (`Message::NexthopRegister`'s
        /// `vrf_id`, 0 = global) — the same address may be tracked in
        /// several tables with independent resolutions.
        vrf_id: u32,
        nh: IpAddr,
        resolution: super::nht::NexthopResolution,
    },
    /// Local labels were freed after this instance's pool found none:
    /// reconcile its local labels again (`LabelSpace::take_starved`).
    LocalLabelsFreed,
    /// A configured SID claimed `label`, which this instance holds for a
    /// dynamic SID: give the SID another label and let this one go.
    LabelRevoked {
        label: u32,
    },
    /// This instance now has `label`, which it claimed for a configured
    /// SID: advertise and install it.
    LabelGranted {
        label: u32,
    },
}

impl Rib {
    /// Resolve a link's VRF id (kernel `rtm_table` value) by
    /// matching its `master` field against the ifindex of each
    /// known VRF master. Returns `0` for top-level links and for
    /// slaves of non-VRF masters (e.g. bridges) — both equate to
    /// the default routing table.
    fn link_vrf_id(&self, link: &Link) -> u32 {
        self.master_vrf_id(link.master)
    }

    /// Resolve a VRF id (kernel `rtm_table` value) from a raw `master`
    /// ifindex. Returns `0` for `None` and for masters that aren't a
    /// known VRF device (e.g. bridges) — both equate to the default
    /// routing table. Exposed so the link-update path can compare the
    /// VRF id *before* and *after* a master change.
    pub(crate) fn master_vrf_id(&self, master: Option<u32>) -> u32 {
        let Some(master) = master else {
            return 0;
        };
        self.vrfs
            .values()
            .find(|v| v.ifindex == master)
            .map(|v| v.table_id)
            .unwrap_or(0)
    }

    /// Resolve the VRF id for a link looked up by ifindex. Returns
    /// `0` when the ifindex is unknown — fail-safe to default-VRF,
    /// matching the inbound dispatcher's behaviour for ghost
    /// `ProtoId`s.
    pub(crate) fn ifindex_vrf_id(&self, ifindex: u32) -> u32 {
        self.links
            .get(&ifindex)
            .map(|l| self.link_vrf_id(l))
            .unwrap_or(0)
    }

    /// Push `LinkAdd` only to subscribers bound to this link's VRF.
    pub fn api_link_add(&self, link: &Link) {
        self.api_link_add_vrf(link, self.link_vrf_id(link));
    }

    /// Push `LinkAdd` to subscribers bound to an explicit `vrf_id`.
    /// Used when an interface is re-enslaved across a VRF boundary:
    /// the link's `master` already points at the *new* VRF, so the
    /// target VRF must be named rather than re-derived.
    ///
    /// Link events additionally reach every `global_links` subscriber
    /// (`iter_link_subs`); a cross-VRF move therefore appears to them
    /// as a `LinkDel` + `LinkAdd` bounce of the same ifindex, with the
    /// `LinkAdd` carrying the new `master`.
    pub fn api_link_add_vrf(&self, link: &Link, vrf_id: u32) {
        for (_, sub) in self.client_registry.iter_link_subs(vrf_id) {
            let _ = sub.rib_rx_tx.send(RibRx::LinkAdd(link.clone()));
        }
    }

    pub fn api_link_up(&self, ifindex: u32) {
        let vrf_id = self.ifindex_vrf_id(ifindex);
        for (_, sub) in self.client_registry.iter_link_subs(vrf_id) {
            let _ = sub.rib_rx_tx.send(RibRx::LinkUp(ifindex));
        }
    }

    pub fn api_link_down(&self, ifindex: u32) {
        let vrf_id = self.ifindex_vrf_id(ifindex);
        for (_, sub) in self.client_registry.iter_link_subs(vrf_id) {
            let _ = sub.rib_rx_tx.send(RibRx::LinkDown(ifindex));
        }
    }

    /// Push an MTU change to subscribers bound to this link's VRF.
    pub fn api_link_mtu(&self, ifindex: u32, mtu: u32) {
        let vrf_id = self.ifindex_vrf_id(ifindex);
        for (_, sub) in self.client_registry.iter_link_subs(vrf_id) {
            let _ = sub.rib_rx_tx.send(RibRx::LinkMtu { ifindex, mtu });
        }
    }

    /// Push a hardware-address change to subscribers bound to this
    /// link's VRF.
    pub fn api_link_mac(&self, ifindex: u32, mac: MacAddr) {
        let vrf_id = self.ifindex_vrf_id(ifindex);
        for (_, sub) in self.client_registry.iter_link_subs(vrf_id) {
            let _ = sub.rib_rx_tx.send(RibRx::LinkMac { ifindex, mac });
        }
    }

    /// Announce that the kernel link is gone. Call this BEFORE
    /// removing the link from `self.links`, otherwise
    /// `ifindex_vrf_id` falls back to default VRF and the message
    /// goes to the wrong subscribers.
    pub fn api_link_del(&self, ifindex: u32) {
        self.api_link_del_vrf(ifindex, self.ifindex_vrf_id(ifindex));
    }

    /// Tell the `global_links` subscribers that the `LinkDel` and
    /// `LinkAdd` of `ifindex` they are about to get are a move to
    /// another VRF (`RibRx::LinkMoving`).
    pub fn api_link_moving(&self, ifindex: u32) {
        let subs = self.client_registry.iter_link_subs(0);
        for (_, sub) in subs.filter(|(_, sub)| sub.global_links) {
            let _ = sub.rib_rx_tx.send(RibRx::LinkMoving(ifindex));
        }
    }

    /// Push `LinkDel` to subscribers bound to an explicit `vrf_id`.
    /// Used when an interface leaves a VRF: by the time we notify, the
    /// link's `master` already names the *new* VRF, so the *old* VRF
    /// id must be passed in.
    pub fn api_link_del_vrf(&self, ifindex: u32, vrf_id: u32) {
        for (_, sub) in self.client_registry.iter_link_subs(vrf_id) {
            let _ = sub.rib_rx_tx.send(RibRx::LinkDel(ifindex));
        }
    }

    pub fn api_addr_add(&self, addr: &LinkAddr) {
        self.api_addr_add_vrf(addr, self.ifindex_vrf_id(addr.ifindex));
    }

    /// Push `AddrAdd` to the subscribers of `vrf_id`, the VRF the
    /// address's interface sits in.
    ///
    /// Like link events, an address event also reaches every
    /// `global_links` subscriber: the subscribe-time dump already gives
    /// them every link's addresses, and ND (one process-wide instance)
    /// needs a VRF interface's link-local to come and go — DAD
    /// completion included — to know when it can source an RA there.
    pub fn api_addr_add_vrf(&self, addr: &LinkAddr, vrf_id: u32) {
        for (_, sub) in self.client_registry.iter_link_subs(vrf_id) {
            let _ = sub.rib_rx_tx.send(RibRx::AddrAdd(addr.clone()));
        }
    }

    /// Push `AddrRenewed` to the `global_links` subscribers: the ones
    /// that follow every interface, whichever VRF it is in.
    pub fn api_addr_renewed(&self, addr: &LinkAddr) {
        let vrf_id = self.ifindex_vrf_id(addr.ifindex);
        let subs = self.client_registry.iter_link_subs(vrf_id);
        for (_, sub) in subs.filter(|(_, sub)| sub.global_links) {
            let _ = sub.rib_rx_tx.send(RibRx::AddrRenewed(addr.clone()));
        }
    }

    /// Replay `AddrAdd` to the *new* VRF's clients as an interface is
    /// re-enslaved across a VRF boundary: they weren't subscribed when
    /// the address was first learned. Not to `global_links` subscribers
    /// (see [`ClientRegistry::iter_vrf_only`]), which already hold it.
    ///
    /// [`ClientRegistry::iter_vrf_only`]: super::client::ClientRegistry::iter_vrf_only
    pub fn api_addr_replay_vrf(&self, addr: &LinkAddr, vrf_id: u32) {
        for (_, sub) in self.client_registry.iter_vrf_only(vrf_id) {
            let _ = sub.rib_rx_tx.send(RibRx::AddrAdd(addr.clone()));
        }
    }

    pub fn api_addr_del(&self, addr: &LinkAddr) {
        self.api_addr_del_vrf(addr, self.ifindex_vrf_id(addr.ifindex));
    }

    /// Push `AddrDel` to the subscribers of `vrf_id`, the VRF the
    /// address's interface sits in. Reaches `global_links` subscribers
    /// too, as [`Self::api_addr_add_vrf`] does.
    pub fn api_addr_del_vrf(&self, addr: &LinkAddr, vrf_id: u32) {
        for (_, sub) in self.client_registry.iter_link_subs(vrf_id) {
            let _ = sub.rib_rx_tx.send(RibRx::AddrDel(addr.clone()));
        }
    }

    /// Push `AddrDel` to the *old* VRF's clients as an interface leaves
    /// it, so the old VRF id must be passed in. Not to `global_links`
    /// subscribers: the address has gone nowhere they
    /// can't see, and the `LinkDel` / `LinkAdd` pair they get for the
    /// move carries the link's full address list. ND, one of them,
    /// took the withdraw for a lost link-local and logged RA held for
    /// a sender the `LinkDel` was about to drop.
    pub fn api_addr_withdraw_vrf(&self, addr: &LinkAddr, vrf_id: u32) {
        for (_, sub) in self.client_registry.iter_vrf_only(vrf_id) {
            let _ = sub.rib_rx_tx.send(RibRx::AddrDel(addr.clone()));
        }
    }

    /// Push a Router-ID change to one VRF's subscriber set — `0` for
    /// the default VRF (global effective value), a kernel `table_id`
    /// for a named VRF (its per-VRF effective value). Emitted by
    /// `Rib::router_id_update`, which owns the derivation.
    pub fn api_router_id_update(&self, vrf_id: u32, router_id: Ipv4Addr) {
        for (_, sub) in self.client_registry.iter_vrf(vrf_id) {
            let _ = sub.rib_rx_tx.send(RibRx::RouterIdUpdate(router_id));
        }
    }

    /// Push the system hostname ([`RibRx::HostnameUpdate`]) to every
    /// subscriber: the name is the router's, not one VRF's.
    pub fn api_hostname_update(&self, hostname: Option<String>) {
        for (_, sub) in self.client_registry.iter() {
            let _ = sub.rib_rx_tx.send(RibRx::HostnameUpdate(hostname.clone()));
        }
    }

    /// Push the device of the local SIDs with no outgoing interface
    /// ([`RibRx::SidDevice`]) to every subscriber: the SIDs are in the
    /// main table, whatever VRF their owner runs in.
    pub fn api_sid_device_update(&self, name: &str) {
        for (_, sub) in self.client_registry.iter() {
            let _ = sub.rib_rx_tx.send(RibRx::SidDevice(name.to_string()));
        }
    }

    /// FDB / VXLAN events are EVPN-specific and today flow to every
    /// subscriber regardless of VRF — EVPN consumers (BGP) run as a
    /// single instance and need the full view. Per-VRF EVPN will
    /// pick up a filter here when multi-instance BGP is introduced.
    pub fn api_fdb_add(&self, entry: &FdbEntry) {
        for (_, sub) in self.client_registry.iter() {
            let _ = sub.rib_rx_tx.send(RibRx::FdbAdd(entry.clone()));
        }
    }

    pub fn api_fdb_del(&self, entry: &FdbEntry) {
        for (_, sub) in self.client_registry.iter() {
            let _ = sub.rib_rx_tx.send(RibRx::FdbDel(entry.clone()));
        }
    }

    pub fn api_vxlan_add(&self, vni: u32, vtep_local: IpAddr) {
        for (_, sub) in self.client_registry.iter() {
            let _ = sub.rib_rx_tx.send(RibRx::VxlanAdd { vni, vtep_local });
        }
    }

    /// Announce that the cradle tee is up (see [`RibRx::CradleUp`]).
    pub fn api_cradle_up(&self) {
        for (_, sub) in self.client_registry.iter() {
            let _ = sub.rib_rx_tx.send(RibRx::CradleUp);
        }
    }

    /// Announce a bridge port's current EVI membership (see
    /// [`RibRx::L2PortEvis`]). Always a full snapshot, so re-sending an
    /// unchanged set is harmless — subscribers compare and act only on a
    /// change, which is why this side keeps no per-port cache.
    pub fn api_l2_port_evis(&self, ifindex: u32, vnis: std::collections::BTreeSet<u32>) {
        for (_, sub) in self.client_registry.iter() {
            let _ = sub.rib_rx_tx.send(RibRx::L2PortEvis {
                ifindex,
                vnis: vnis.clone(),
            });
        }
    }

    /// Announce / withdraw a snooped IGMP/MLD membership to EVPN
    /// subscribers (BGP), resolved to its VNI + local VTEP. Like
    /// FDB/VXLAN events, broadcast to every subscriber (single BGP
    /// instance consumes the full view).
    pub fn api_snoop_join(
        &self,
        vni: u32,
        vtep_local: IpAddr,
        group: IpAddr,
        source: Option<IpAddr>,
    ) {
        for (_, sub) in self.client_registry.iter() {
            let _ = sub.rib_rx_tx.send(RibRx::SnoopJoin {
                vni,
                vtep_local,
                group,
                source,
            });
        }
    }

    pub fn api_snoop_leave(
        &self,
        vni: u32,
        vtep_local: IpAddr,
        group: IpAddr,
        source: Option<IpAddr>,
    ) {
        for (_, sub) in self.client_registry.iter() {
            let _ = sub.rib_rx_tx.send(RibRx::SnoopLeave {
                vni,
                vtep_local,
                group,
                source,
            });
        }
    }

    /// Announce a Linux VRF master device. Only default-VRF
    /// subscribers see this — per-VRF subscribers, once they exist,
    /// don't need cross-VRF visibility (they only care about their
    /// own kernel context, which is implicit in the
    /// `ProtoContext::for_vrf` they were spawned with).
    pub fn api_vrf_add(&self, vrf: &crate::rib::vrf::Vrf) {
        for (_, sub) in self.client_registry.iter_vrf(0) {
            let _ = sub.rib_rx_tx.send(RibRx::VrfAdd {
                name: vrf.name.clone(),
                table_id: vrf.table_id,
                ifindex: vrf.ifindex,
            });
        }
    }

    /// Tell the subscribers that the VRF `name` is about to be deleted,
    /// each with a hold on it. What is returned resolves when the last
    /// hold is dropped: at once if nobody subscribes.
    pub fn api_vrf_going(&self, name: &str) -> VrfReleased {
        let (hold, released) = vrf_hold();
        for (_, sub) in self.client_registry.iter_vrf(0) {
            // A subscriber that is gone gives the message back, and its
            // hold with it.
            let _ = sub.rib_rx_tx.send(RibRx::VrfGoing {
                name: name.to_string(),
                hold: hold.clone(),
            });
        }
        released
    }

    pub fn api_vrf_del(&self, name: &str) {
        for (_, sub) in self.client_registry.iter_vrf(0) {
            let _ = sub.rib_rx_tx.send(RibRx::VrfDel {
                name: name.to_string(),
            });
        }
    }

    /// Push the current RT snapshot for `vrf` to default-VRF
    /// subscribers. BGP caches the snapshot on
    /// `Bgp::rib_known_vrfs` for import / export decisions against
    /// the matching RT set.
    pub fn api_vrf_route_targets(&self, vrf: &crate::rib::vrf::Vrf) {
        for (_, sub) in self.client_registry.iter_vrf(0) {
            let _ = sub.rib_rx_tx.send(RibRx::VrfRouteTargets {
                name: vrf.name.clone(),
                ipv4_import_rts: vrf.ipv4_import_rts.clone(),
                ipv4_export_rts: vrf.ipv4_export_rts.clone(),
                ipv6_import_rts: vrf.ipv6_import_rts.clone(),
                ipv6_export_rts: vrf.ipv6_export_rts.clone(),
                mup_import_rts: vrf.mup_import_rts.clone(),
                mup_export_rts: vrf.mup_export_rts.clone(),
                evpn_import_rts: vrf.evpn_import_rts.clone(),
                evpn_export_rts: vrf.evpn_export_rts.clone(),
            });
        }
    }

    pub fn api_vxlan_del(&self, vni: u32) {
        for (_, sub) in self.client_registry.iter() {
            let _ = sub.rib_rx_tx.send(RibRx::VxlanDel { vni });
        }
    }

    /// Fan-out a Flex-Algorithm route add to every default-VRF
    /// subscriber. Per-algo routes are global today — IS-IS runs as a
    /// single instance and the colour-aware nexthop resolver (BGP)
    /// resolves against the default-VRF table. When per-VRF flex-algo
    /// arrives a vrf_id filter slots in here.
    pub fn api_flex_algo_route_add(&self, route: &FlexAlgoRoute) {
        for (_, sub) in self.client_registry.iter_vrf(0) {
            let _ = sub.rib_rx_tx.send(RibRx::FlexAlgoRouteAdd {
                route: route.clone(),
            });
        }
    }

    pub fn api_flex_algo_route_del(&self, algo: u8, prefix: Ipv4Net) {
        for (_, sub) in self.client_registry.iter_vrf(0) {
            let _ = sub.rib_rx_tx.send(RibRx::FlexAlgoRouteDel { algo, prefix });
        }
    }

    /// SRv6 twin of `api_flex_algo_route_add` — fan-out a per-algo
    /// (prefix → node End SID) add to every default-VRF subscriber.
    pub fn api_flex_algo_srv6_route_add(&self, route: &FlexAlgoSrv6Route) {
        for (_, sub) in self.client_registry.iter_vrf(0) {
            let _ = sub.rib_rx_tx.send(RibRx::FlexAlgoSrv6RouteAdd {
                route: route.clone(),
            });
        }
    }

    pub fn api_flex_algo_srv6_route_del(&self, algo: u8, prefix: IpNet) {
        for (_, sub) in self.client_registry.iter_vrf(0) {
            let _ = sub
                .rib_rx_tx
                .send(RibRx::FlexAlgoSrv6RouteDel { algo, prefix });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rib::client::ProtoId;
    use tokio::sync::mpsc::unbounded_channel;

    fn drain(rx: &mut UnboundedReceiver<RibRx>) -> Vec<RibRx> {
        let mut out = Vec::new();
        while let Ok(msg) = rx.try_recv() {
            out.push(msg);
        }
        out
    }

    /// An address event of a VRF interface reaches that VRF's
    /// subscribers and every `global_links` subscriber (ND follows
    /// link-locals across VRFs), but not an ordinary default-VRF one.
    /// A `global_links` subscriber bound to the same VRF gets it once.
    #[tokio::test]
    async fn addr_events_reach_global_links_subscribers() {
        let mut rib = Rib::new(false).expect("rib");
        let (tx_nd, mut rx_nd) = unbounded_channel();
        let (tx_bgp, mut rx_bgp) = unbounded_channel();
        let (tx_vrf, mut rx_vrf) = unbounded_channel();
        let reg = &mut rib.client_registry;
        reg.register_with_id(ProtoId::from_raw(0), "nd", tx_nd, 0, true);
        reg.register_with_id(ProtoId::from_raw(1), "bgp", tx_bgp, 0, false);
        reg.register_with_id(ProtoId::from_raw(2), "bgp:vrf:v1", tx_vrf, 10, false);
        let addr = LinkAddr {
            addr: "fe80::1/64".parse().unwrap(),
            ifindex: 7,
            ..Default::default()
        };

        rib.api_addr_add_vrf(&addr, 10);
        rib.api_addr_del_vrf(&addr, 10);
        for rx in [&mut rx_nd, &mut rx_vrf] {
            let got = drain(rx);
            assert!(matches!(
                got.as_slice(),
                [RibRx::AddrAdd(a), RibRx::AddrDel(d)] if a.addr == addr.addr && d.addr == addr.addr
            ));
        }
        assert!(drain(&mut rx_bgp).is_empty());

        rib.api_addr_add_vrf(&addr, 0);
        assert_eq!(drain(&mut rx_nd).len(), 1);
        assert_eq!(drain(&mut rx_bgp).len(), 1);
        assert!(drain(&mut rx_vrf).is_empty());

        // A VRF move's withdraw / replay is for the VRF's own clients:
        // a `global_links` subscriber already holds the address.
        rib.api_addr_withdraw_vrf(&addr, 10);
        rib.api_addr_replay_vrf(&addr, 10);
        assert!(drain(&mut rx_nd).is_empty());
        assert_eq!(drain(&mut rx_vrf).len(), 2);
    }

    /// A VRF is held until the last hold on it is dropped, and the RIB
    /// waits for that no longer than it is told to.
    #[tokio::test(start_paused = true)]
    async fn a_vrf_is_held_until_its_last_hold_is_dropped() {
        use std::time::Duration;
        use tokio::time::Instant;
        let limit = Duration::from_millis(200);

        // Nobody holds it: there is nothing to wait for.
        let (hold, released) = vrf_hold();
        drop(hold);
        let started = Instant::now();
        assert!(released.wait(limit).await);
        assert_eq!(started.elapsed(), Duration::ZERO);

        // Two do, and the second lets go after 50 ms: that long.
        let (hold, mut released) = vrf_hold();
        let second = hold.clone();
        drop(hold);
        assert!(!released.is_released());
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            drop(second);
        });
        let started = Instant::now();
        assert!(released.wait(limit).await);
        assert_eq!(started.elapsed(), Duration::from_millis(50));

        // One that is never dropped: the limit, and not released.
        let (hold, released) = vrf_hold();
        let started = Instant::now();
        assert!(!released.wait(limit).await);
        assert_eq!(started.elapsed(), limit);
        drop(hold);

        // The limit the RIB gives a VRF's deletion, spelled out.
        assert_eq!(VRF_RELEASE_WAIT, Duration::from_millis(200));
    }

    /// A VRF about to be deleted is announced to those `VrfAdd` and
    /// `VrfDel` go to, each with a hold of its own. The VRF is released
    /// when each has dropped its message, and the RIB keeps no hold
    /// itself. A subscriber that is gone holds nothing.
    #[tokio::test]
    async fn a_vrf_about_to_go_is_announced_with_a_hold_each() {
        let mut rib = Rib::new(false).expect("rib");
        // Nobody subscribes: released as it is announced.
        assert!(rib.api_vrf_going("blue").is_released());

        let (tx_rpki, mut rx_rpki) = unbounded_channel();
        let (tx_bgp, mut rx_bgp) = unbounded_channel();
        let (tx_gone, rx_gone) = unbounded_channel();
        let (tx_vrf, mut rx_vrf) = unbounded_channel();
        drop(rx_gone);
        let reg = &mut rib.client_registry;
        reg.register_with_id(ProtoId::from_raw(0), "rpki", tx_rpki, 0, false);
        reg.register_with_id(ProtoId::from_raw(1), "bgp", tx_bgp, 0, false);
        reg.register_with_id(ProtoId::from_raw(2), "ospf", tx_gone, 0, false);
        reg.register_with_id(ProtoId::from_raw(3), "bgp:vrf:blue", tx_vrf, 10, false);

        let mut released = rib.api_vrf_going("blue");
        // An instance inside a VRF is not told of VRFs.
        assert!(drain(&mut rx_vrf).is_empty());
        let (rpki, bgp) = (drain(&mut rx_rpki), drain(&mut rx_bgp));
        for got in [&rpki, &bgp] {
            assert!(matches!(
                got.as_slice(),
                [RibRx::VrfGoing { name, .. }] if name == "blue"
            ));
        }
        assert!(!released.is_released());
        drop(rpki);
        assert!(!released.is_released());
        drop(bgp);
        assert!(released.is_released());
    }
}
