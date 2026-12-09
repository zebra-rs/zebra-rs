//! The cradle supervisor task: consumes `/system/ebpf/*` (its own knob),
//! `/system/cradle/*` (shared with the tee) and `/interface/ebpf/*` (port
//! membership) from the config broadcast, watches link lifecycle through a
//! RIB subscription, and reconciles both the engine process (via
//! [`supervisor`]) and the engine's port set (`SetPort`/`DelPort` over the
//! gRPC control API) against the committed state.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};
use tokio::sync::watch;
use tracing::{info, warn};

use crate::config::{
    ConfigChannel, ConfigOp, ConfigRequest, DisplayRequest, ShowChannel, path_from_command,
};
use crate::context::Task;
use crate::fib::cradle::{CradleFib, EngineCapabilities};
use crate::rib::api::RibRx;
use crate::rib::client::RibClient;

use super::supervisor::{self, EngineEvent};

/// The tee's default endpoint (`fib/cradle.rs` / `rib`), which is also
/// cradle's own `--grpc` default: a Linux abstract socket, per-netns.
pub const DEFAULT_ENDPOINT: &str = "unix:cradle/grpc";

/// Retry cadence for ports that could not be applied yet (engine still
/// coming up, transient RPC failure, …). The reconcile is diff-based, so a
/// quiet tick is a no-op.
const RETRY_TICK: std::time::Duration = std::time::Duration::from_secs(3);

/// A running supervisor loop for one desired endpoint.
struct Engine {
    endpoint: String,
    /// `true` for the managed engine (`system ebpf enabled`): adopt-or-spawn.
    /// `false` for an external engine (`system cradle enabled` alone): the
    /// loop never spawns or kills anything.
    managed: bool,
    /// Whether the loop of an external engine probes it (`system cradle
    /// probe`); always `false` for a managed one. A change restarts it.
    probe: bool,
    /// The `--ebpf-mode` this engine was spawned with; a change restarts it.
    mode: Option<String>,
    /// Flipping this to `true` asks the loop to stop: it SIGTERMs a child
    /// it spawned (never an adopted instance) and exits.
    shutdown: watch::Sender<bool>,
    task: Task<()>,
}

/// What the port reconcile needs to know about a kernel link, from
/// `RibRx::LinkAdd` (the subscription is `global_links`, so links are
/// visible wherever they are enslaved).
struct LinkState {
    name: String,
    /// `IFLA_MASTER` — the bridge or VRF device this link is enslaved to.
    master: Option<u32>,
    /// `IFLA_VRF_TABLE` when this link IS a VRF master device.
    vrf_table: Option<u32>,
    /// This link IS a kernel bridge (`IFLA_INFO_KIND == "bridge"`).
    bridge: bool,
    /// `IFLA_VXLAN_ID` when this link is a VXLAN device — a bridge's
    /// VXLAN slave names the EVPN bridge domain (VNI) the bridge carries.
    vni: Option<u32>,
}

/// A request from another subsystem for the cradle port supervisor to
/// attach/detach `cradle_xdp` on an interface, *independent* of the
/// operator's `interface … ebpf enabled` config. Today the only source is
/// BFD: a single-hop Echo / detect-offload session needs its egress port to
/// be a cradle port so the in-kernel `cradle_xdp` reflect / `bpf_timer`
/// watchdog actually runs (otherwise the arm RPCs fire but nothing is
/// attached). Keyed by ifindex — the [`Cradle`] instance resolves the name
/// from its own link state, so it survives interface renames and needs no
/// name plumbing on the BFD side.
///
/// The desired port set is the *union* of these requests and the config
/// leaves: a port stays attached while either side wants it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PortRequest {
    /// This ifindex now needs the eBPF datapath (first Echo/detect-offload
    /// session on it appeared).
    Acquire(u32),
    /// This ifindex no longer needs it (its last such session went away).
    Release(u32),
}

/// How an `interface … ebpf enabled` port binds into the data plane,
/// derived from the interface's `master` in link state.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum PortRole {
    /// Routed port: ingress lookups (and derived local/connected routes)
    /// use VRF table `vrf` (0 = global).
    L3 { vrf: u32 },
    /// Switched port: L2 learn/forward/flood in bridge domain `bd`.
    L2 { bd: u16 },
}

/// Last observed engine availability, tracked from [`EngineEvent`]s for
/// `show ebpf`.
#[derive(Default)]
struct EngineStatus {
    up: bool,
    /// Spawned child's pid; `None` when adopted (or down).
    pid: Option<u32>,
    adopted: bool,
    /// When the current up-edge happened.
    since: Option<tokio::time::Instant>,
    /// Since when an external engine has not been answering: the start of
    /// its probe loop, or its last down-edge. `None` while it is up.
    down_since: Option<tokio::time::Instant>,
    /// Up-edges seen; `ups - 1` = restarts/takeovers since the first start.
    ups: u32,
    /// What the engine said it is when it came up; `None` while it is down
    /// or when it did not answer the question.
    capabilities: Option<EngineCapabilities>,
    /// Up-edges at which the engine kept what it held ([`Cradle::resync_begin`]).
    resyncs: u32,
}

/// Top-level supervisor instance, registered like the other modules
/// (`spawn_cradle` in `config/cradle.rs`).
pub struct Cradle {
    /// Config-manager subscription endpoints; drained by [`Self::event_loop`].
    pub cm: ConfigChannel,
    /// `show ebpf` subscription endpoints; drained by [`Self::event_loop`].
    pub show: ShowChannel,
    /// Sender half of the RIB subscription — carries
    /// `Message::CradleEngineUp` so the tee replays its mirrored FIB
    /// state into a fresh engine (`CradleFib::replay`).
    rib: RibClient,
    rib_rx: UnboundedReceiver<RibRx>,
    /// Engine availability events from the supervisor loop(s). Shared by
    /// successive managed loops; an external engine's probe loop gets a
    /// channel of its own ([`Self::reconcile_engine`]).
    events_tx: UnboundedSender<EngineEvent>,
    events_rx: UnboundedReceiver<EngineEvent>,
    /// Staged `system ebpf enabled` (applied at `CommitEnd`).
    ebpf_enabled: bool,
    /// Staged `system ebpf mode` — the single-hook benchmark mode
    /// (`tc-only`/`xdp-only`) passed to the managed engine as `--ebpf-mode`.
    /// `None` = full pipeline. A change restarts the engine (applied at spawn).
    ebpf_mode: Option<String>,
    /// Staged `system cradle enabled` — in external mode (engine not
    /// managed) an enabled tee has the endpoint probed, and usable for
    /// port pushes while the engine answers there.
    cradle_enabled: bool,
    /// Staged `system cradle grpc-endpoint` override.
    grpc_endpoint: Option<String>,
    /// Staged `system cradle probe`: probe an external engine for liveness.
    /// Off, the engine is taken to be up for as long as the tee is enabled.
    cradle_probe: bool,
    /// Staged `interface <name> ebpf enabled` leaves, keyed by if-name.
    if_ebpf: BTreeMap<String, bool>,
    /// Ifindexes another subsystem (BFD) has asked to attach automatically —
    /// see [`PortRequest`]. Folded into the port reconcile as a union with
    /// `if_ebpf`, so a BFD Echo/detect-offload interface becomes a cradle
    /// port without an explicit `interface … ebpf enabled` line.
    bfd_ports: std::collections::HashSet<u32>,
    /// Inbound [`PortRequest`] stream (from BFD). Always present: when no
    /// producer is wired the receiver is a dropped-sender channel that never
    /// fires, so the event-loop branch stays uniform with the others.
    port_rx: UnboundedReceiver<PortRequest>,
    /// Kernel links keyed by ifindex, from the RIB subscription (seeded
    /// by the link dump at subscribe time; `global_links`, so VRF
    /// enslavement never hides a link).
    links: HashMap<u32, LinkState>,
    /// Bridge-domain id per bridge device (ifindex), recomputed from link
    /// state on every link change: a VXLAN slave's VNI when the bridge
    /// carries one (EVPN — ports must share the bd the FDB tee uses),
    /// else an id auto-allocated per bridge name.
    bd_by_ifindex: HashMap<u32, u16>,
    /// Stable auto-allocated bd ids, keyed by bridge name so a bridge
    /// keeps its id across ifindex churn.
    bd_alloc: BTreeMap<String, u16>,
    /// Bridge name → EVI id, from `router bgp afi-safi evpn evi <id>
    /// bridge <name>` (EVPN over MPLS). Takes precedence over both the
    /// VXLAN-slave VNI and the auto-allocated id in [`Self::recompute_bds`]:
    /// the EVI id *is* the bridge domain, so the control plane's `(mac, bd)`
    /// and the datapath's agree.
    evi_by_bridge: BTreeMap<String, u16>,
    /// EVPN E-Tree (RFC 8317) leaf ACs, by interface name, from `router bgp
    /// afi-safi evpn etree leaf-interface <name>` (config is broadcast, as
    /// for the EVI bridge above). Every other port is a root.
    etree_leaves: BTreeSet<String>,
    /// The leaf roles the current engine has acknowledged (`SetEtreeRole`).
    /// A leaf in `etree_leaves` but not here is held out of the data plane:
    /// not attached, or detached, until its role lands, so cradle never
    /// switches it as a root. Reset with `applied`.
    applied_etree: BTreeSet<String>,
    /// The kernel bridge guard last sent per leaf AC (ifindex → blocked):
    /// a leaf cradle does not switch is an ordinary bridge port, so it is
    /// made `isolated` always, and held in the listening state (no
    /// learning, no forwarding) while it must be cradle's and is not
    /// ([`Self::etree_guards`]).
    etree_guard_sent: HashMap<u32, bool>,
    engine: Option<Engine>,
    /// Last observed engine availability (from [`EngineEvent`]s).
    status: EngineStatus,
    /// Ports applied to the current engine:
    /// if-name → (ifindex, role) used in the `SetPort`.
    applied: HashMap<String, (u32, PortRole)>,
    /// Flood-member lists last sent per bridge domain (`SetL2Domain` is
    /// replace-style); re-derived from `applied` and re-sent on drift.
    applied_domains: HashMap<u16, Vec<String>>,
    /// Port-programming client for [`Self::client_endpoint`].
    ports_client: Option<CradleFib>,
    client_endpoint: Option<String>,
    /// Where the configured endpoint ([`Self::endpoint`]) is published at
    /// the end of each commit, for the BFD offload driver, which dials the
    /// engine on a connection of its own. `None` when nothing is wired
    /// (a direct test construction).
    endpoint_tx: Option<watch::Sender<String>>,
}

impl Cradle {
    pub fn new(
        rib: RibClient,
        rib_rx: UnboundedReceiver<RibRx>,
        port_rx: Option<UnboundedReceiver<PortRequest>>,
    ) -> Self {
        let (events_tx, events_rx) = mpsc::unbounded_channel();
        // No producer wired (e.g. a direct test construction): a channel whose
        // sender is immediately dropped resolves `recv()` to `None` forever, so
        // the select branch simply never fires.
        let port_rx = port_rx.unwrap_or_else(|| mpsc::unbounded_channel().1);
        Self {
            cm: ConfigChannel::new(),
            show: ShowChannel::new(),
            rib,
            rib_rx,
            events_tx,
            events_rx,
            ebpf_enabled: false,
            ebpf_mode: None,
            cradle_enabled: false,
            grpc_endpoint: None,
            cradle_probe: false,
            if_ebpf: BTreeMap::new(),
            bfd_ports: std::collections::HashSet::new(),
            port_rx,
            links: HashMap::new(),
            bd_by_ifindex: HashMap::new(),
            bd_alloc: BTreeMap::new(),
            evi_by_bridge: BTreeMap::new(),
            etree_leaves: BTreeSet::new(),
            applied_etree: BTreeSet::new(),
            etree_guard_sent: HashMap::new(),
            engine: None,
            status: EngineStatus::default(),
            applied: HashMap::new(),
            applied_domains: HashMap::new(),
            ports_client: None,
            client_endpoint: None,
            endpoint_tx: None,
        }
    }

    /// Wire the channel the configured endpoint is published on (from
    /// `ConfigManager`, which hands its receiver to BFD). The current value
    /// is published at once.
    pub fn set_endpoint_tx(&mut self, tx: watch::Sender<String>) {
        tx.send_replace(self.endpoint());
        self.endpoint_tx = Some(tx);
    }

    /// Publish the configured endpoint, if it changed.
    fn publish_endpoint(&self) {
        if let Some(tx) = &self.endpoint_tx {
            let endpoint = self.endpoint();
            tx.send_if_modified(|current| {
                if *current == endpoint {
                    return false;
                }
                *current = endpoint;
                true
            });
        }
    }

    pub async fn event_loop(&mut self) {
        let mut tick = tokio::time::interval(RETRY_TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                msg = self.cm.rx.recv() => {
                    let Some(msg) = msg else { return };
                    self.process_cm_msg(msg).await;
                }
                Some(msg) = self.rib_rx.recv() => {
                    // Address events change nothing here, and as a
                    // `global_links` subscriber we get every VRF's.
                    let reconcile = !matches!(
                        msg,
                        RibRx::AddrAdd(_)
                            | RibRx::AddrDel(_)
                            | RibRx::AddrRenewed(_)
                            | RibRx::LinkMoving(_)
                    );
                    self.process_rib_msg(msg);
                    if reconcile {
                        self.reconcile_ports().await;
                    }
                }
                Some(req) = self.port_rx.recv() => {
                    self.process_port_request(req);
                    self.reconcile_ports().await;
                }
                Some(ev) = self.events_rx.recv() => {
                    self.handle_engine_event(ev).await;
                }
                Some(dmsg) = self.show.rx.recv() => {
                    self.process_show_msg(dmsg).await;
                }
                _ = tick.tick() => self.reconcile_ports().await,
            }
        }
    }

    async fn process_cm_msg(&mut self, msg: ConfigRequest) {
        match msg.op {
            ConfigOp::Set | ConfigOp::Delete => {
                let (path, mut args) = path_from_command(&msg.paths);
                match path.as_str() {
                    "/system/ebpf/enabled" => {
                        self.ebpf_enabled = msg.op.is_set() && args.boolean().unwrap_or(false);
                    }
                    "/system/ebpf/mode" => {
                        self.ebpf_mode = if msg.op.is_set() { args.string() } else { None };
                    }
                    "/system/cradle/enabled" => {
                        self.cradle_enabled = msg.op.is_set() && args.boolean().unwrap_or(false);
                    }
                    "/system/cradle/grpc-endpoint" => {
                        self.grpc_endpoint = if msg.op.is_set() { args.string() } else { None };
                    }
                    "/system/cradle/probe" => {
                        self.cradle_probe = msg.op.is_set() && args.boolean().unwrap_or(false);
                    }
                    "/interface/ebpf/enabled" => {
                        let Some(if_name) = args.string() else { return };
                        if msg.op.is_set() && args.boolean().unwrap_or(false) {
                            self.if_ebpf.insert(if_name, true);
                        } else {
                            self.if_ebpf.remove(&if_name);
                        }
                    }
                    // `router bgp afi-safi evpn evi <id> bridge <name>` — an
                    // EVPN-over-MPLS instance. Config is broadcast to every
                    // subscriber, so this arrives here directly and pins the
                    // bridge's domain id to the EVI, exactly as a VXLAN
                    // slave's VNI does for the vxlan/srv6 overlays. Without
                    // it the bridge would take an auto-allocated bd and the
                    // EVPN tee's `(mac, bd)` would not match the datapath's.
                    "/router/bgp/afi-safi/evi/bridge" => {
                        let Some(afi_safi) = args.string() else {
                            return;
                        };
                        if afi_safi != "evpn" {
                            return;
                        }
                        let Some(evi) = args.u32() else { return };
                        let Some(bridge) = args.string() else { return };
                        // EVI ids run to 2^24; a bridge domain is a u16. A
                        // wider EVI simply keeps its auto-allocated bd.
                        match (msg.op.is_set(), u16::try_from(evi)) {
                            (true, Ok(bd)) => {
                                self.evi_by_bridge.insert(bridge, bd);
                            }
                            (true, Err(_)) => {
                                warn!(
                                    "cradle: evi {evi} on {bridge} exceeds the bridge-domain range; \
                                     using an auto-allocated id"
                                );
                                self.evi_by_bridge.remove(&bridge);
                            }
                            (false, _) => {
                                self.evi_by_bridge.remove(&bridge);
                            }
                        }
                        self.recompute_bds();
                    }
                    // `router bgp afi-safi evpn etree leaf-interface <name>`:
                    // an E-Tree leaf AC. Applied by `reconcile_ports` at
                    // CommitEnd, before any port moves.
                    "/router/bgp/afi-safi/etree/leaf-interface" => {
                        if args.string().as_deref() != Some("evpn") {
                            return;
                        }
                        let Some(name) = args.string() else { return };
                        if msg.op.is_set() {
                            self.etree_leaves.insert(name);
                        } else {
                            self.etree_leaves.remove(&name);
                        }
                    }
                    _ => {}
                }
            }
            ConfigOp::CommitEnd => {
                self.publish_endpoint();
                self.reconcile_engine();
                self.reconcile_ports().await;
            }
            _ => {}
        }
    }

    fn process_rib_msg(&mut self, msg: RibRx) {
        match msg {
            RibRx::LinkAdd(link) => {
                self.links.insert(
                    link.index,
                    LinkState {
                        name: link.name,
                        master: link.master,
                        vrf_table: link.vrf_table,
                        bridge: link.bridge,
                        vni: link.vni,
                    },
                );
                self.recompute_bds();
            }
            RibRx::LinkDel(ifindex) => {
                self.links.remove(&ifindex);
                self.recompute_bds();
                self.etree_guard_sent.remove(&ifindex);
            }
            // The bridge puts a port back to forwarding when the port's
            // carrier comes back or the bridge itself comes up, and refuses
            // a state while the port is down: send every leaf's guard
            // again. Our own bridge-port writes raise only `LinkAdd`, so
            // this does not feed itself.
            RibRx::LinkUp(_) | RibRx::LinkDown(_) => {
                self.etree_guard_sent.clear();
            }
            _ => {}
        }
    }

    /// Record a BFD auto-attach request. The set drives the port reconcile
    /// (union with `if_ebpf`); the caller re-reconciles right after. Edges are
    /// idempotent — a duplicate Acquire/Release just leaves the set unchanged.
    fn process_port_request(&mut self, req: PortRequest) {
        match req {
            PortRequest::Acquire(ifindex) => {
                self.bfd_ports.insert(ifindex);
            }
            PortRequest::Release(ifindex) => {
                self.bfd_ports.remove(&ifindex);
            }
        }
    }

    /// Whether `name` should carry the eBPF datapath: the operator enabled it
    /// (`interface … ebpf enabled`) *or* a BFD session on its ifindex requested
    /// it. Union semantics — a port stays wanted while either side wants it.
    fn is_port_wanted(&self, name: &str) -> bool {
        if self.if_ebpf.get(name).copied().unwrap_or(false) {
            return true;
        }
        self.links
            .iter()
            .any(|(ifindex, l)| l.name == name && self.bfd_ports.contains(ifindex))
    }

    /// Whether a BFD auto-attach request currently covers `name` (used only to
    /// label the source in `show ebpf`).
    fn is_bfd_port(&self, name: &str) -> bool {
        self.links
            .iter()
            .any(|(ifindex, l)| l.name == name && self.bfd_ports.contains(ifindex))
    }

    /// The full set of interface names that should be attached: the enabled
    /// `if_ebpf` leaves plus every BFD-requested ifindex that resolves to a
    /// known link. Sorted/deduped so the reconcile order is stable.
    fn wanted_port_names(&self) -> Vec<String> {
        let mut names: std::collections::BTreeSet<String> = self
            .if_ebpf
            .iter()
            .filter(|(_, en)| **en)
            .map(|(name, _)| name.clone())
            .collect();
        for ifindex in &self.bfd_ports {
            if let Some(l) = self.links.get(ifindex) {
                names.insert(l.name.clone());
            }
        }
        names.into_iter().collect()
    }

    /// Whether port `name` is an E-Tree leaf whose role the current engine
    /// has not acknowledged: it must not forward, because it would forward
    /// as a root.
    fn etree_held(&self, name: &str) -> bool {
        self.etree_leaves.contains(name) && !self.applied_etree.contains(name)
    }

    /// The kernel bridge guard each leaf AC needs, by ifindex: `true` when
    /// it must also be blocked. Every leaf that is a bridge port is
    /// `isolated`, so the bridge keeps it from the other leaves whenever it
    /// switches it: before cradle attaches it, while the engine is down, at
    /// boot. A leaf that must be cradle's (a managed engine, or a port this
    /// supervisor attaches) is also blocked until it is attached with its
    /// role acknowledged, so nothing reaches or leaves it through the bridge
    /// meanwhile. A port an external engine attaches itself is only
    /// isolated: its attach state is not ours to know.
    fn etree_guards(&self) -> HashMap<u32, bool> {
        let mut out = HashMap::new();
        for name in &self.etree_leaves {
            let Some((&ifindex, link)) = self.links.iter().find(|(_, l)| &l.name == name) else {
                continue;
            };
            let bridged = link
                .master
                .and_then(|m| self.links.get(&m))
                .is_some_and(|m| m.bridge);
            if !bridged {
                continue;
            }
            let attached =
                self.applied.contains_key(name.as_str()) && self.applied_etree.contains(name);
            let ours = self.ebpf_enabled || self.is_port_wanted(name);
            out.insert(ifindex, ours && !attached);
        }
        out
    }

    /// Bring the kernel bridge guards to [`Self::etree_guards`]: a new
    /// leaf is isolated (and blocked if it must be), a leaf that becomes
    /// attached is unblocked, one that stops being attached is blocked, and
    /// a port that stops being a leaf gets both undone. The state is only
    /// touched where the guard sets or clears a block, so a root keeps
    /// whatever the bridge gave it.
    fn sync_etree_guards(&mut self) {
        let desired = self.etree_guards();
        for (&ifindex, &blocked) in &desired {
            let state = match self.etree_guard_sent.get(&ifindex) {
                Some(&sent) if sent == blocked => continue,
                Some(_) => Some(blocked),
                None => blocked.then_some(true),
            };
            let _ = self.rib.send(crate::rib::Message::EtreeBridgePort {
                ifindex,
                isolated: true,
                blocked: state,
            });
        }
        for (&ifindex, &blocked) in &self.etree_guard_sent {
            if desired.contains_key(&ifindex) || !self.links.contains_key(&ifindex) {
                continue;
            }
            let _ = self.rib.send(crate::rib::Message::EtreeBridgePort {
                ifindex,
                isolated: false,
                blocked: blocked.then_some(false),
            });
        }
        self.etree_guard_sent = desired;
    }

    /// Bring the engine's E-Tree roles to `etree_leaves`: `SetEtreeRole`
    /// leaf for each new leaf, root for each one no longer configured. A
    /// failure leaves the name where it was, to retry on the next
    /// reconcile; meanwhile a new leaf stays held (`etree_held`) and a
    /// former leaf stays a leaf — both fail closed.
    async fn sync_etree_roles(&mut self, client: &CradleFib) {
        let add: Vec<String> = self
            .etree_leaves
            .difference(&self.applied_etree)
            .cloned()
            .collect();
        let remove: Vec<String> = self
            .applied_etree
            .difference(&self.etree_leaves)
            .cloned()
            .collect();
        for name in add {
            match client.set_etree_role(&name, true).await {
                Ok(()) => {
                    info!("cradle: E-Tree leaf {name}");
                    self.applied_etree.insert(name);
                }
                Err(e) => warn!(
                    "cradle: SetEtreeRole {name} leaf failed: {e} (port held out of the \
                     data plane; will retry)"
                ),
            }
        }
        for name in remove {
            match client.set_etree_role(&name, false).await {
                Ok(()) => {
                    info!("cradle: E-Tree root {name}");
                    self.applied_etree.remove(&name);
                }
                Err(e) => warn!("cradle: SetEtreeRole {name} root failed: {e} (will retry)"),
            }
        }
    }

    /// Re-derive every bridge's domain id from link state. Preference
    /// order per bridge: a configured EVI id (EVPN over MPLS — the operator
    /// named this bridge's instance), else the VNI of a VXLAN slave when it
    /// fits a u16 (EVPN over VXLAN/SRv6), else a stable auto-allocated id
    /// (smallest unused, per bridge name, skipping ids claimed by any known
    /// VNI). The first two exist for the same reason: the ports must land in
    /// the same bd the EVPN FDB tee programs.
    ///
    /// A VXLAN slave whose VNI is 0 has none yet: that is what the kernel
    /// says of a device of ours (`external vnifilter`), whose VNI is in our
    /// configuration, until the RIB has read it. It is not the domain 0,
    /// and not a bridge without a VNI either: such a bridge has no domain
    /// until the VNI is known, so its ports are not bound
    /// ([`Self::port_binding`]). An engine which kept them over our restart
    /// keeps them where they are, instead of moving them to a domain we
    /// made up and back.
    fn recompute_bds(&mut self) {
        self.bd_by_ifindex.clear();
        let vni_claimed: std::collections::HashSet<u16> = self
            .links
            .values()
            .filter_map(|l| l.vni)
            .filter(|v| *v != 0)
            .filter_map(|v| u16::try_from(v).ok())
            .collect();
        let bridges: Vec<(u32, String)> = self
            .links
            .iter()
            .filter(|(_, l)| l.bridge)
            .map(|(ifindex, l)| (*ifindex, l.name.clone()))
            .collect();
        for (ifindex, name) in bridges {
            let vni = self
                .links
                .values()
                .find(|l| l.master == Some(ifindex) && l.vni.is_some())
                .and_then(|l| l.vni);
            let evi = self.evi_by_bridge.get(&name).copied();
            if evi.is_none() && vni == Some(0) {
                continue;
            }
            let vni_bd = vni.filter(|v| *v != 0).and_then(|v| u16::try_from(v).ok());
            let bd = match evi.or(vni_bd) {
                Some(bd) => bd,
                None => match self.bd_alloc.get(&name) {
                    Some(bd) => *bd,
                    None => {
                        let used: std::collections::HashSet<u16> = self
                            .bd_alloc
                            .values()
                            .copied()
                            .chain(vni_claimed.iter().copied())
                            .collect();
                        let Some(bd) = (1..=4094u16).find(|id| !used.contains(id)) else {
                            warn!("cradle: no free bridge-domain id for {name}");
                            continue;
                        };
                        self.bd_alloc.insert(name.clone(), bd);
                        bd
                    }
                },
            };
            self.bd_by_ifindex.insert(ifindex, bd);
        }
    }

    /// An engine came up or went away. On the way up, in this order:
    ///
    /// 1. ask what it is, and begin a resync if it knows of them
    ///    ([`Self::resync_begin`]) — before anything of this process
    ///    changes it,
    /// 2. apply the ports,
    /// 3. have the RIB send everything else, and end the resync when it
    ///    has. The ports are there by then: an end which came before them
    ///    would take the interfaces of an engine that kept them out of
    ///    their tables, for the ports to put them back.
    async fn handle_engine_event(&mut self, ev: EngineEvent) {
        if !self.process_engine_event(ev) {
            self.reconcile_ports().await;
            return;
        }
        let resync = self.resync_begin().await;
        self.reconcile_ports().await;
        self.engine_up_to_rib(resync);
    }

    /// What the engine is, and the begin of a resync when it has the
    /// feature: an engine which outlived the zebra-rs that programmed it
    /// (VPP) then keeps forwarding by what it holds, until the RIB of this
    /// one has sent what it wants and ends the resync. `false` for an
    /// engine which is programmed from nothing, as one without the feature
    /// is, and one whose begin failed: that one removes what it holds at
    /// the first change.
    async fn resync_begin(&mut self) -> bool {
        use crate::fib::cradle::{FEATURE_RESYNC, engine_capabilities, resync_begin};

        let endpoint = self.endpoint();
        self.status.capabilities = engine_capabilities(&endpoint).await;
        let Some(caps) = &self.status.capabilities else {
            warn!("cradle: the engine at {endpoint} does not say what it is");
            return false;
        };
        if !caps.has(FEATURE_RESYNC) {
            return false;
        }
        match resync_begin(&endpoint).await {
            Ok(()) => {
                self.status.resyncs = self.status.resyncs.saturating_add(1);
                info!(
                    "cradle: resync with the {} engine begun, it keeps what it holds meanwhile",
                    caps.engine
                );
                true
            }
            Err(e) => {
                warn!("cradle: no resync with the engine, it starts from nothing: {e}");
                false
            }
        }
    }

    /// Ports re-apply in this task (`reconcile_ports`); the FIB half —
    /// routes, ILM, SIDs, EVPN, GTP — is mirrored by the tee in the RIB
    /// task, so ask it to replay into the engine.
    fn engine_up_to_rib(&self, resync: bool) {
        let _ = self.rib.send(crate::rib::Message::CradleEngineUp {
            endpoint: self.endpoint(),
            resync,
        });
    }

    /// Track the engine's availability. `true` on an up-edge, which the
    /// caller follows up ([`Self::handle_engine_event`]).
    fn process_engine_event(&mut self, ev: EngineEvent) -> bool {
        // Both edges reset the applied set: a fresh (or vanished) engine
        // has no ports, so everything must be re-applied on the next Up.
        // One which kept its ports takes them again without moving them.
        self.applied.clear();
        self.applied_etree.clear();
        match ev {
            EngineEvent::Up { pid, adopted } => {
                self.status.up = true;
                self.status.pid = pid;
                self.status.adopted = adopted;
                self.status.since = Some(tokio::time::Instant::now());
                self.status.down_since = None;
                self.status.ups = self.status.ups.saturating_add(1);
                true
            }
            EngineEvent::Down => {
                // `Down` is idempotent: only a real edge restarts the clock.
                if self.status.up {
                    self.status.down_since = Some(tokio::time::Instant::now());
                }
                self.status.up = false;
                self.status.pid = None;
                self.status.since = None;
                self.status.capabilities = None;
                false
            }
        }
    }

    /// The `SetPort` binding for an interface: its ifindex plus the role
    /// its `master` implies, straight from link state — so config-driven
    /// (`interface X vrf|bridge …`) and externally-applied enslavement
    /// both bind the port:
    /// - master is a bridge  ⇒ `L2` in the bridge's domain
    ///   (`bd_by_ifindex`),
    /// - master is a VRF     ⇒ `L3` in that kernel table,
    /// - no master           ⇒ `L3` in the global table.
    fn port_binding(&self, name: &str) -> Option<(u32, PortRole)> {
        let (ifindex, link) = self.links.iter().find(|(_, l)| l.name.as_str() == name)?;
        let role = match link.master {
            None => PortRole::L3 { vrf: 0 },
            // A master which is not known yet: the links come one by one,
            // and a VRF made after its members comes after them. No binding
            // until it has: the global table would be a guess, and an engine
            // which kept the port in its VRF would move it out and back.
            Some(m) => match self.links.get(&m)? {
                master if master.bridge => PortRole::L2 {
                    bd: *self.bd_by_ifindex.get(&m)?,
                },
                master => PortRole::L3 {
                    vrf: master.vrf_table.unwrap_or(0),
                },
            },
        };
        Some((*ifindex, role))
    }

    /// The configured endpoint (override or default), independent of
    /// whether anything answers there.
    fn endpoint(&self) -> String {
        self.grpc_endpoint
            .clone()
            .unwrap_or_else(|| DEFAULT_ENDPOINT.to_string())
    }

    /// Endpoint to push ports to, when one is expected to answer: the
    /// engine — managed, or the external one the enabled tee (`system
    /// cradle enabled`) dials — once its supervisor loop reports it up.
    /// `None` = clear state.
    fn usable_endpoint(&self) -> Option<String> {
        ((self.ebpf_enabled || self.cradle_enabled) && self.status.up).then(|| self.endpoint())
    }

    /// `show ebpf …` dispatch. The bare command renders supervisor/port
    /// status; the table subcommands proxy the engine's structured
    /// `Dump`/`GetStats` responses (see `super::show` — text mirrors
    /// cradle's own CLI, `json` renders the same data as JSON).
    async fn process_show_msg(&self, msg: DisplayRequest) {
        use crate::fib::cradle::pb::DumpTable;
        let (path, mut args) = path_from_command(&msg.paths);
        let out = match path.as_str() {
            "/show/ebpf" => self.render_show(msg.json).await,
            "/show/ebpf/stats" => self.render_engine_stats(msg.json).await,
            "/show/ebpf/l2" => {
                self.render_engine_dump(DumpTable::DumpL2, 0, msg.json)
                    .await
            }
            "/show/ebpf/ipv4" => {
                self.render_engine_dump(DumpTable::DumpIpv4, 0, msg.json)
                    .await
            }
            "/show/ebpf/ipv6" => {
                self.render_engine_dump(DumpTable::DumpIpv6, 0, msg.json)
                    .await
            }
            "/show/ebpf/ipv4/vrf" | "/show/ebpf/ipv6/vrf" => {
                let table = if path.contains("ipv4") {
                    DumpTable::DumpIpv4
                } else {
                    DumpTable::DumpIpv6
                };
                let Some(name) = args.string() else { return };
                match self.vrf_table_by_name(&name) {
                    Some(vrf) => self.render_engine_dump(table, vrf, msg.json).await,
                    None => {
                        if msg.json {
                            serde_json::json!({ "error": format!("unknown VRF {name}") })
                                .to_string()
                        } else {
                            format!("%% unknown VRF {name}\n")
                        }
                    }
                }
            }
            "/show/ebpf/mpls" => {
                self.render_engine_dump(DumpTable::DumpMpls, 0, msg.json)
                    .await
            }
            "/show/ebpf/srv6" => {
                self.render_engine_dump(DumpTable::DumpSrv6, 0, msg.json)
                    .await
            }
            "/show/ebpf/nexthop" => {
                self.render_engine_dump(DumpTable::DumpNexthop, 0, msg.json)
                    .await
            }
            _ => return,
        };
        let _ = msg.resp.send(out).await;
    }

    /// Resolve a VRF name to its kernel table id from link state (the VRF
    /// master device's `IFLA_VRF_TABLE`) — the same source the port
    /// reconcile binds with, so `show ebpf ipv4 vrf <name>` and the ports
    /// agree on table ids.
    fn vrf_table_by_name(&self, name: &str) -> Option<u32> {
        self.links
            .values()
            .find(|l| l.name == name)
            .and_then(|l| l.vrf_table)
    }

    /// The endpoint a `show ebpf <table>` query may reach: same predicate
    /// as the FIB-summary line (managed engine up, or an enabled external
    /// tee).
    fn reachable_endpoint(&self) -> Option<String> {
        (self.status.up || self.cradle_enabled).then(|| self.endpoint())
    }

    fn unreachable_msg(json: bool) -> String {
        if json {
            serde_json::json!({
                "error": "eBPF engine not reachable (enable system ebpf or system cradle)"
            })
            .to_string()
        } else {
            "%% eBPF engine not reachable (enable system ebpf or system cradle)\n".to_string()
        }
    }

    async fn render_engine_dump(
        &self,
        table: crate::fib::cradle::pb::DumpTable,
        vrf: u32,
        json: bool,
    ) -> String {
        let Some(endpoint) = self.reachable_endpoint() else {
            return Self::unreachable_msg(json);
        };
        match crate::fib::cradle::dump_table(&endpoint, table, vrf).await {
            Ok(entries) => super::show::render_dump(&entries, json),
            Err(e) => {
                if json {
                    serde_json::json!({ "error": e.to_string() }).to_string()
                } else {
                    format!("%% engine dump failed: {e}\n")
                }
            }
        }
    }

    async fn render_engine_stats(&self, json: bool) -> String {
        let Some(endpoint) = self.reachable_endpoint() else {
            return Self::unreachable_msg(json);
        };
        match crate::fib::cradle::engine_stats(&endpoint).await {
            Ok(entries) => super::show::render_stats(&entries, json),
            Err(e) => {
                if json {
                    serde_json::json!({ "error": e.to_string() }).to_string()
                } else {
                    format!("%% engine stats failed: {e}\n")
                }
            }
        }
    }

    async fn render_show(&self, json: bool) -> String {
        use std::fmt::Write;

        let endpoint = self.endpoint();
        // An external engine: the tee alone, never spawned, and probed
        // only with `system cradle probe`.
        let external = self.cradle_enabled && !self.ebpf_enabled;
        let engine = if external && !self.cradle_probe && self.status.up {
            "external (not probed, taken to be up; never spawned)".to_string()
        } else if external && !self.cradle_probe {
            "down (external engine; not probed, never spawned)".to_string()
        } else if external && self.status.up {
            "external (probed for liveness; never spawned)".to_string()
        } else if external {
            "down (external engine not answering; probing, never spawned)".to_string()
        } else if !self.ebpf_enabled {
            "off (system ebpf disabled)".to_string()
        } else if !self.status.up {
            "down (supervisor retrying)".to_string()
        } else if self.status.adopted {
            "adopted (externally started; probed for liveness)".to_string()
        } else {
            match self.status.pid {
                Some(pid) => format!("managed (pid {pid})"),
                None => "managed".to_string(),
            }
        };
        let up_secs = self.status.since.map(|t| t.elapsed().as_secs());
        let down_secs = self
            .status
            .down_since
            .filter(|_| external)
            .map(|t| t.elapsed().as_secs());
        let restarts = self.status.ups.saturating_sub(1);
        // The engine's own IPv4 FIB summary, when someone answers the
        // endpoint (managed-and-up, or an external instance).
        let fib = if self.status.up || self.cradle_enabled {
            crate::fib::cradle::fib_summary(&endpoint).await
        } else {
            None
        };

        // What the engine said it is; an engine from before it could be
        // asked says nothing.
        let caps = self
            .status
            .capabilities
            .as_ref()
            .filter(|c| !c.engine.is_empty());
        // The queue between the RIB and the engine.
        let tee = crate::fib::cradle::tee_stats();

        if json {
            let ports: Vec<serde_json::Value> = self
                .wanted_port_names()
                .iter()
                .map(|name| {
                    let binding = self.port_binding(name);
                    let config = self.if_ebpf.get(name).copied().unwrap_or(false);
                    let bfd = self.is_bfd_port(name);
                    serde_json::json!({
                        "name": name,
                        "ifindex": binding.map(|(i, _)| i),
                        "config": config,
                        "bfd": bfd,
                        "vrf": binding.and_then(|(_, role)| match role {
                            PortRole::L3 { vrf } => Some(vrf),
                            PortRole::L2 { .. } => None,
                        }),
                        "bd": binding.and_then(|(_, role)| match role {
                            PortRole::L2 { bd } => Some(bd),
                            PortRole::L3 { .. } => None,
                        }),
                        "attached": binding.is_some()
                            && self.applied.get(name) == binding.as_ref(),
                        "etreeLeaf": self.etree_leaves.contains(name),
                    })
                })
                .collect();
            return serde_json::json!({
                "systemEbpfEnabled": self.ebpf_enabled,
                "ebpfMode": self.ebpf_mode,
                "teeEnabled": self.cradle_enabled || self.ebpf_enabled,
                "endpoint": endpoint,
                "engine": engine,
                "engineUpSeconds": up_secs,
                "engineDownSeconds": down_secs,
                "engineRestarts": restarts,
                "engineKind": caps.map(|c| c.engine.clone()),
                "engineVersion": caps.map(|c| c.version.clone()),
                "engineFeatures": caps.map(|c| c.features.clone()),
                "engineResyncs": self.status.resyncs,
                "tee": tee.as_ref().map(|t| {
                    let get = |c: &std::sync::atomic::AtomicU64| {
                        c.load(std::sync::atomic::Ordering::Relaxed)
                    };
                    serde_json::json!({
                        "queued": get(&t.queued),
                        "sent": get(&t.sent),
                        "batched": get(&t.batched),
                        "rpcs": get(&t.rpcs),
                        "dropped": get(&t.dropped),
                        "failed": get(&t.failed),
                        "pending": t.pending(),
                    })
                }),
                "ports": ports,
                "etreeLeaves": self
                    .etree_leaves
                    .iter()
                    .map(|name| serde_json::json!({
                        "name": name,
                        "programmed": self.applied_etree.contains(name),
                    }))
                    .collect::<Vec<_>>(),
                "fib4Mode": fib.as_ref().map(|f| f.fib4_mode.clone()),
                "fib4Routes": fib.as_ref().map(|f| f.routes4),
            })
            .to_string();
        }

        let mut out = String::new();
        writeln!(out, "eBPF data plane").unwrap();
        writeln!(
            out,
            "  System ebpf:     {}",
            if self.ebpf_enabled {
                "enabled"
            } else {
                "disabled"
            }
        )
        .unwrap();
        // Single-hook benchmark mode — shown only when set (unset = full pipeline).
        if let Some(mode) = &self.ebpf_mode {
            writeln!(
                out,
                "  Mode:            {mode} (single-hook L3-only benchmark)"
            )
            .unwrap();
        }
        writeln!(
            out,
            "  FIB tee:         {}",
            if self.ebpf_enabled {
                "enabled"
            } else if self.cradle_enabled {
                "enabled (system cradle, external engine)"
            } else {
                "disabled"
            }
        )
        .unwrap();
        // The gRPC endpoint is plumbing, not operator surface — json keeps
        // the field for debugging; the text form omits it.
        match (up_secs, down_secs) {
            (Some(secs), _) => writeln!(out, "  Engine:          {engine}, up {secs}s").unwrap(),
            (None, Some(secs)) => {
                writeln!(out, "  Engine:          {engine}, for {secs}s").unwrap()
            }
            (None, None) => writeln!(out, "  Engine:          {engine}").unwrap(),
        }
        writeln!(out, "  Engine restarts: {restarts}").unwrap();
        if let Some(caps) = caps {
            let features = if caps.features.is_empty() {
                "none".to_string()
            } else {
                caps.features.join(", ")
            };
            writeln!(
                out,
                "  Engine kind:     {} {}, features: {features}",
                caps.engine, caps.version
            )
            .unwrap();
            if self.status.resyncs > 0 {
                writeln!(out, "  Engine resyncs:  {}", self.status.resyncs).unwrap();
            }
        }
        if let Some(t) = &tee {
            let get =
                |c: &std::sync::atomic::AtomicU64| c.load(std::sync::atomic::Ordering::Relaxed);
            writeln!(
                out,
                "  Tee queue:       {} calls, {} sent in {} RPCs ({} routes in batches), {} dropped, \
                 {} failed, {} pending",
                get(&t.queued),
                get(&t.sent),
                get(&t.rpcs),
                get(&t.batched),
                get(&t.dropped),
                get(&t.failed),
                t.pending()
            )
            .unwrap();
        }
        if let Some(f) = fib {
            // `routes4` is the dir24 engine's shadow count; the lpm engine
            // does not track one (always 0) — show it only when meaningful.
            if f.fib4_mode == "dir24" {
                writeln!(
                    out,
                    "  Engine v4 FIB:   mode dir24, {} routes (tbl8 {}/{})",
                    f.routes4,
                    f.tbl8_used,
                    f.tbl8_used + f.tbl8_free
                )
                .unwrap();
            } else {
                writeln!(out, "  Engine v4 FIB:   mode {}", f.fib4_mode).unwrap();
            }
        }
        let wanted = self.wanted_port_names();
        let config_count = self.if_ebpf.values().filter(|en| **en).count();
        let bfd_count = wanted.iter().filter(|n| self.is_bfd_port(n)).count();
        writeln!(
            out,
            "  Ports:           {} wanted ({config_count} config, {bfd_count} bfd), {} attached",
            wanted.len(),
            self.applied.len()
        )
        .unwrap();
        for name in &wanted {
            // How this port was requested: operator config, BFD auto-attach,
            // or both.
            let src = match (
                self.if_ebpf.get(name).copied().unwrap_or(false),
                self.is_bfd_port(name),
            ) {
                (true, true) => "config,bfd",
                (true, false) => "config",
                (false, true) => "bfd",
                (false, false) => "-",
            };
            match (self.port_binding(name), self.applied.get(name)) {
                (Some(binding), applied) => {
                    let (ifindex, role) = binding;
                    let role_col = match role {
                        PortRole::L3 { vrf } => format!("vrf {vrf}"),
                        PortRole::L2 { bd } => format!("bd {bd}"),
                    };
                    let state = if applied == Some(&binding) {
                        "attached"
                    } else if self.etree_held(name) {
                        "held (E-Tree leaf role pending)"
                    } else {
                        "pending"
                    };
                    writeln!(
                        out,
                        "    {name:<16} ifindex {ifindex:<6} {role_col:<9} {src:<11} {state}"
                    )
                    .unwrap();
                }
                (None, _) => {
                    writeln!(out, "    {name:<16} {:<20} {src:<11} link absent", "-").unwrap();
                }
            }
        }
        if !self.etree_leaves.is_empty() {
            let leaves: Vec<String> = self
                .etree_leaves
                .iter()
                .map(|name| {
                    if self.applied_etree.contains(name) {
                        name.clone()
                    } else {
                        format!("{name} (pending)")
                    }
                })
                .collect();
            writeln!(out, "  E-Tree leaves:   {}", leaves.join(", ")).unwrap();
        }
        out
    }

    /// Converge the running supervisor loop on the committed state. An
    /// endpoint change restarts the loop (the engine must re-listen there);
    /// disabling stops it gracefully. `system ebpf enabled` runs the
    /// managed loop (adopt-or-spawn); the tee alone (`system cradle
    /// enabled`) means an external engine, whose loop only probes.
    fn reconcile_engine(&mut self) {
        let managed = self.ebpf_enabled;
        let desired = (managed || self.cradle_enabled).then(|| self.endpoint());
        // `--ebpf-mode` only reaches an engine we spawn.
        let mode = self.ebpf_mode.clone().filter(|_| managed);
        // `system cradle probe` only concerns an engine we do not run.
        let probe = self.cradle_probe && !managed;
        // Restart on endpoint OR mode change — the mode is applied to the child
        // only at spawn (`--ebpf-mode`), so a live change must respawn it.
        // Turning the probe of an external engine on or off restarts its loop.
        let unchanged = match (&self.engine, &desired) {
            (Some(e), Some(ep)) => {
                e.endpoint == *ep && e.managed == managed && e.mode == mode && e.probe == probe
            }
            (None, None) => true,
            _ => false,
        };
        if unchanged {
            return;
        }
        let external = desired.is_some() && !managed;
        let mut fresh_events = external;
        if let Some(engine) = self.engine.take() {
            info!("cradle: stopping engine supervisor for {}", engine.endpoint);
            let _ = engine.shutdown.send(true);
            // Let the loop run its graceful SIGTERM path instead of
            // aborting it (Task aborts on drop).
            engine.task.detach();
            fresh_events |= !engine.managed;
        }
        if fresh_events {
            // A probe loop reports `Up` once per engine instance, so an
            // event from another loop must not undo it: a `Down` from the
            // managed loop it replaces arrives late (a spawned child takes
            // up to its grace period to stop) and would leave an answering
            // engine down for good. Starting or stopping a probe loop
            // therefore moves to a fresh channel — what the old loop still
            // sends is dropped — and the status restarts from down here.
            (self.events_tx, self.events_rx) = mpsc::unbounded_channel();
            self.process_engine_event(EngineEvent::Down);
        }
        self.status.down_since = external.then(tokio::time::Instant::now);
        if let Some(endpoint) = desired {
            let (shutdown, shutdown_rx) = watch::channel(false);
            let ep = endpoint.clone();
            let events = self.events_tx.clone();
            let task = if managed {
                info!(
                    "cradle: starting engine supervisor for {endpoint}{}",
                    mode.as_deref()
                        .map(|m| format!(" (ebpf-mode {m})"))
                        .unwrap_or_default()
                );
                let spawn_mode = mode.clone();
                Task::spawn(async move {
                    supervisor::run(ep, spawn_mode, shutdown_rx, events).await;
                })
            } else {
                if probe {
                    info!("cradle: probing external engine at {endpoint} (never spawned)");
                } else {
                    info!(
                        "cradle: external engine at {endpoint} taken to be up \
                         (not probed, never spawned; see `system cradle probe`)"
                    );
                }
                Task::spawn(async move {
                    supervisor::run_external(ep, probe, shutdown_rx, events).await;
                })
            };
            self.engine = Some(Engine {
                endpoint,
                managed,
                probe,
                mode,
                shutdown,
                task,
            });
        }
    }

    /// Flood-member list for bridge domain `bd`, derived from the applied
    /// ports (single source of truth — `SetL2Domain` is replace-style).
    fn domain_members(&self, bd: u16) -> Vec<String> {
        let mut members: Vec<String> = self
            .applied
            .iter()
            .filter(|(_, (_, role))| *role == (PortRole::L2 { bd }))
            .map(|(name, _)| name.clone())
            .collect();
        members.sort();
        members
    }

    /// Re-send every bridge domain whose derived flood-member list drifted
    /// from the last successful `SetL2Domain` (including down to empty).
    async fn sync_domains(&mut self, client: &CradleFib) {
        let bds: std::collections::BTreeSet<u16> = self
            .applied_domains
            .keys()
            .copied()
            .chain(self.applied.values().filter_map(|(_, role)| match role {
                PortRole::L2 { bd } => Some(*bd),
                PortRole::L3 { .. } => None,
            }))
            .collect();
        for bd in bds {
            let members = self.domain_members(bd);
            if self.applied_domains.get(&bd).map(|m| m.as_slice()) == Some(members.as_slice()) {
                continue;
            }
            match client.set_l2_domain(bd, members.clone()).await {
                Ok(()) => {
                    info!("cradle: bd {bd} flood members {members:?}");
                    if members.is_empty() {
                        self.applied_domains.remove(&bd);
                    } else {
                        self.applied_domains.insert(bd, members);
                    }
                }
                Err(e) => warn!("cradle: SetL2Domain bd {bd} failed: {e} (will retry)"),
            }
        }
    }

    /// Diff-based port reconcile: make the engine's port set — and the L2
    /// flood domains — match the `interface <name> ebpf enabled` config
    /// for the links that currently exist. Three phases keep the design
    /// invariant "a port is never reachable by the flood path while its
    /// PORTS entry says L3": domain removals land before role flips, and
    /// domain additions after. Failures stay pending and are retried on
    /// [`RETRY_TICK`].
    /// Converge the engine's ports on the wanted set, with the E-Tree
    /// bridge guards around it: a leaf about to be detached is blocked
    /// first, and one just attached is unblocked after.
    async fn reconcile_ports(&mut self) {
        self.sync_etree_guards();
        self.reconcile_engine_ports().await;
        self.sync_etree_guards();
    }

    async fn reconcile_engine_ports(&mut self) {
        let Some(endpoint) = self.usable_endpoint() else {
            // No engine to program (disabled, or the engine is not up):
            // its state is gone or not ours — just reset ours.
            self.applied.clear();
            self.applied_domains.clear();
            self.applied_etree.clear();
            self.ports_client = None;
            self.client_endpoint = None;
            return;
        };
        if self.client_endpoint.as_deref() != Some(endpoint.as_str()) {
            // (Re)pointed: the previously-applied state belongs to another
            // engine instance; start over against the new endpoint.
            self.ports_client = Some(CradleFib::new(&endpoint));
            self.client_endpoint = Some(endpoint.clone());
            self.applied.clear();
            self.applied_domains.clear();
            self.applied_etree.clear();
        }
        let client = self.ports_client.as_ref().expect("set above").clone();

        // Phase 0 — E-Tree roles, before any port moves: a leaf must never
        // forward as a root, not even while its role is in flight
        // (docs/design/bgp-evpn-e-tree-plan.md §7.3, invariant 6). cradle
        // keeps a role by port name, so it may precede the port, and a
        // fresh engine gets every leaf role back before its ports are
        // re-attached below.
        self.sync_etree_roles(&client).await;

        // Phase A — take leavers out of their flood domains first: ports
        // being detached, and ports staying attached but leaving a bd
        // (L2→L3 or a bridge move). Dropping them from `applied` makes
        // `domain_members` exclude them; `sync_domains` pushes the
        // shrunken lists. The ports re-enter `applied` in phase B with
        // their new binding; those that left a bd but stay attached also
        // get their learned MACs flushed at the end.
        let mut flush_after: Vec<String> = Vec::new();
        for (name, (applied_ifindex, applied_role)) in self.applied.clone() {
            // A leaf whose role the engine has not acknowledged is detached
            // rather than left forwarding as a root.
            let enabled = self.is_port_wanted(&name) && !self.etree_held(&name);
            let binding = self.port_binding(&name);
            let same_device =
                enabled && binding.is_some_and(|(ifindex, _)| ifindex == applied_ifindex);
            let same_binding = same_device && binding.is_some_and(|(_, role)| role == applied_role);
            if same_binding {
                continue;
            }
            if matches!(applied_role, PortRole::L2 { .. }) {
                // Out of the flood list before anything else changes.
                self.applied.remove(&name);
                if same_device {
                    flush_after.push(name.clone());
                }
            }
            if !same_device {
                // Disabled, link gone, or re-created under a new ifindex:
                // full detach (DelPort flushes the port's MACs engine-side
                // and tolerates already-gone devices).
                self.applied.remove(&name);
                match client.del_port(&name).await {
                    Ok(()) => info!("cradle: detached port {name}"),
                    Err(e) => warn!("cradle: DelPort {name} failed: {e} (will retry)"),
                }
            }
        }
        self.sync_domains(&client).await;

        // Phase B — apply `SetPort` for every wanted port (config leaf or BFD
        // auto-attach) whose (ifindex, role) isn't current: first attach,
        // re-attach after a detach, and in-place role/VRF/bd moves (cradle
        // overwrites the port entry and re-reconciles its derived routes).
        let wanted = self.wanted_port_names();
        for name in wanted {
            let Some((ifindex, role)) = self.port_binding(&name) else {
                continue;
            };
            if self.applied.get(&name) == Some(&(ifindex, role)) {
                continue;
            }
            // Fail closed: no attach until the leaf role has landed (retried
            // with the role on the next reconcile).
            if self.etree_held(&name) {
                continue;
            }
            let (l3, vlan, vrf) = match role {
                PortRole::L3 { vrf } => (true, 0, vrf),
                PortRole::L2 { bd } => (false, bd, 0),
            };
            match client.set_port(&name, l3, vlan, vrf).await {
                Ok(()) => {
                    match role {
                        PortRole::L3 { vrf } => {
                            info!("cradle: attached port {name} (ifindex {ifindex}, vrf {vrf})");
                        }
                        PortRole::L2 { bd } => {
                            info!("cradle: attached port {name} (ifindex {ifindex}, bd {bd})");
                        }
                    }
                    self.applied.insert(name, (ifindex, role));
                }
                Err(e) => warn!("cradle: SetPort {name} failed: {e} (will retry)"),
            }
        }

        // Phase C — grow the flood domains to include the newly-applied L2
        // ports (their mode is already switched), then flush the learned
        // MACs of ports that left a bd but stayed attached.
        self.sync_domains(&client).await;
        for name in flush_after {
            match client.flush_fdb_port(&name).await {
                Ok(()) => {
                    info!("cradle: flushed learned MACs on {name} (left its bridge domain)");
                }
                Err(e) => warn!("cradle: FlushFdb {name} failed: {e}"),
            }
        }
    }
}

pub fn serve(mut cradle: Cradle) -> Task<()> {
    Task::spawn(async move {
        cradle.event_loop().await;
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rib::client::ProtoId;

    /// A bare `Cradle` with dead RIB/port channels — enough to exercise the
    /// pure port-selection helpers (`process_port_request`, `is_port_wanted`,
    /// `wanted_port_names`) by poking `links`/`if_ebpf` directly.
    fn test_cradle() -> Cradle {
        let (rib_in_tx, _rib_in_rx) = mpsc::unbounded_channel();
        let rib_client = RibClient::new(rib_in_tx, ProtoId::from_raw(0));
        let (_rib_tx, rib_rx) = mpsc::unbounded_channel();
        Cradle::new(rib_client, rib_rx, None)
    }

    fn add_link(c: &mut Cradle, ifindex: u32, name: &str) {
        c.links.insert(
            ifindex,
            LinkState {
                name: name.to_string(),
                master: None,
                vrf_table: None,
                bridge: false,
                vni: None,
            },
        );
    }

    /// br100 (10) with the port e1 (11) and the VXLAN device vxlan100 (12).
    fn bridged_cradle(vni: Option<u32>) -> Cradle {
        let mut c = test_cradle();
        add_link(&mut c, 10, "br100");
        c.links.get_mut(&10).unwrap().bridge = true;
        add_link(&mut c, 11, "e1");
        c.links.get_mut(&11).unwrap().master = Some(10);
        add_link(&mut c, 12, "vxlan100");
        c.links.get_mut(&12).unwrap().master = Some(10);
        c.links.get_mut(&12).unwrap().vni = vni;
        c.recompute_bds();
        c
    }

    #[test]
    fn a_bridge_has_the_domain_of_the_vni_of_its_vxlan_device() {
        let c = bridged_cradle(Some(100));
        assert_eq!(c.port_binding("e1"), Some((11, PortRole::L2 { bd: 100 })));
    }

    /// The kernel knows no VNI of a device of ours: it says 0 until the
    /// configuration, which has it, is read. A zebra-rs which starts again
    /// sees the device of the earlier run like that.
    #[test]
    fn a_bridge_whose_vni_is_not_known_yet_has_no_domain() {
        let mut c = bridged_cradle(Some(0));
        // Not the domain 0, and not one made up: no binding, so the engine
        // is told nothing and the port stays where it is.
        assert_eq!(c.port_binding("e1"), None);
        assert!(c.bd_alloc.is_empty());

        // The VNI comes with the configuration.
        c.links.get_mut(&12).unwrap().vni = Some(100);
        c.recompute_bds();
        assert_eq!(c.port_binding("e1"), Some((11, PortRole::L2 { bd: 100 })));

        // A configured EVI names the domain whatever the device says.
        let mut c = bridged_cradle(Some(0));
        c.evi_by_bridge.insert("br100".to_string(), 7);
        c.recompute_bds();
        assert_eq!(c.port_binding("e1"), Some((11, PortRole::L2 { bd: 7 })));
    }

    /// A bridge without a VXLAN device is one without a VNI, and gets an id
    /// of its own.
    #[test]
    fn a_bridge_without_a_vxlan_device_gets_an_id_of_its_own() {
        let mut c = bridged_cradle(None);
        c.links.remove(&12);
        c.recompute_bds();
        assert_eq!(c.port_binding("e1"), Some((11, PortRole::L2 { bd: 1 })));
    }

    #[test]
    fn bfd_request_makes_port_wanted() {
        let mut c = test_cradle();
        add_link(&mut c, 5, "eth0");
        assert!(!c.is_port_wanted("eth0"));

        // A BFD Acquire on the ifindex enrolls the port, no config leaf.
        c.process_port_request(PortRequest::Acquire(5));
        assert!(c.is_port_wanted("eth0"));
        assert!(c.is_bfd_port("eth0"));
        assert_eq!(c.wanted_port_names(), vec!["eth0".to_string()]);

        // Releasing the last session drops it (config never wanted it).
        c.process_port_request(PortRequest::Release(5));
        assert!(!c.is_port_wanted("eth0"));
        assert!(c.wanted_port_names().is_empty());
    }

    #[test]
    fn config_and_bfd_union() {
        let mut c = test_cradle();
        add_link(&mut c, 5, "eth0");

        // Operator config alone wants it.
        c.if_ebpf.insert("eth0".to_string(), true);
        assert!(c.is_port_wanted("eth0"));
        assert!(!c.is_bfd_port("eth0"));

        // BFD also wants it — still one name, source is both.
        c.process_port_request(PortRequest::Acquire(5));
        assert!(c.is_bfd_port("eth0"));
        assert_eq!(c.wanted_port_names(), vec!["eth0".to_string()]);

        // BFD releasing does NOT detach while config still wants it.
        c.process_port_request(PortRequest::Release(5));
        assert!(c.is_port_wanted("eth0"));
    }

    fn guard_cradle() -> (
        Cradle,
        mpsc::UnboundedReceiver<crate::rib::client::RibInbound>,
    ) {
        let (rib_in_tx, rib_in_rx) = mpsc::unbounded_channel();
        let rib_client = RibClient::new(rib_in_tx, ProtoId::from_raw(0));
        let (_rib_tx, rib_rx) = mpsc::unbounded_channel();
        let mut c = Cradle::new(rib_client, rib_rx, None);
        // br0 (10) with leaves ce1 (11) and ce2 (12) and root r1 (13);
        // ce3 (14) is a leaf on no bridge.
        add_link(&mut c, 10, "br0");
        c.links.get_mut(&10).unwrap().bridge = true;
        for (ifindex, name) in [(11, "ce1"), (12, "ce2"), (13, "r1")] {
            add_link(&mut c, ifindex, name);
            c.links.get_mut(&ifindex).unwrap().master = Some(10);
        }
        add_link(&mut c, 14, "ce3");
        for leaf in ["ce1", "ce2", "ce3"] {
            c.etree_leaves.insert(leaf.to_string());
        }
        (c, rib_in_rx)
    }

    fn guard_msgs(
        rx: &mut mpsc::UnboundedReceiver<crate::rib::client::RibInbound>,
    ) -> Vec<(u32, bool, Option<bool>)> {
        let mut out = Vec::new();
        while let Ok(inbound) = rx.try_recv() {
            if let crate::rib::Message::EtreeBridgePort {
                ifindex,
                isolated,
                blocked,
            } = inbound.msg
            {
                out.push((ifindex, isolated, blocked));
            }
        }
        out.sort();
        out
    }

    fn attach(c: &mut Cradle, name: &str, ifindex: u32) {
        c.applied
            .insert(name.to_string(), (ifindex, PortRole::L2 { bd: 1 }));
        c.applied_etree.insert(name.to_string());
    }

    /// Plan §7.3 invariant 6: a leaf cradle does not switch is an ordinary
    /// bridge port, so every leaf on a bridge is isolated, and one that
    /// must be cradle's is blocked until it is attached with its role.
    #[test]
    fn a_leaf_cradle_does_not_switch_is_guarded_in_the_bridge() {
        let (mut c, mut rx) = guard_cradle();
        c.ebpf_enabled = true;
        // Nothing attached: both bridged leaves isolated and blocked; the
        // root and the unbridged leaf untouched.
        c.sync_etree_guards();
        assert_eq!(
            guard_msgs(&mut rx),
            vec![(11, true, Some(true)), (12, true, Some(true))]
        );
        c.sync_etree_guards();
        assert_eq!(guard_msgs(&mut rx), vec![], "unchanged, nothing sent");

        // Attached with its role acknowledged: unblocked, still isolated.
        attach(&mut c, "ce1", 11);
        c.sync_etree_guards();
        assert_eq!(guard_msgs(&mut rx), vec![(11, true, Some(false))]);
        // Attached as a root before its leaf role landed: blocked.
        c.applied
            .insert("ce2".to_string(), (12, PortRole::L2 { bd: 1 }));
        c.sync_etree_guards();
        assert_eq!(guard_msgs(&mut rx), vec![]);

        // The engine goes away: everything is blocked again.
        c.process_engine_event(EngineEvent::Down);
        c.sync_etree_guards();
        assert_eq!(guard_msgs(&mut rx), vec![(11, true, Some(true))]);

        // A link edge (the bridge re-enables a disabled port when its
        // carrier or the bridge comes back): every guard is sent again.
        c.process_rib_msg(RibRx::LinkUp(10));
        c.sync_etree_guards();
        assert_eq!(
            guard_msgs(&mut rx),
            vec![(11, true, Some(true)), (12, true, Some(true))]
        );

        // No longer a leaf: isolation and the block undone.
        c.etree_leaves.remove("ce1");
        c.sync_etree_guards();
        assert_eq!(guard_msgs(&mut rx), vec![(11, false, Some(false))]);
    }

    /// With an external engine, a leaf this supervisor does not attach is
    /// only isolated (its attach state is not ours to know); one it does
    /// attach is blocked until attached. An unblocked leaf's state is never
    /// touched, so taking the leaf away leaves the state alone too.
    #[test]
    fn an_external_engines_own_port_is_only_isolated() {
        let (mut c, mut rx) = guard_cradle();
        c.if_ebpf.insert("ce2".to_string(), true);
        c.sync_etree_guards();
        assert_eq!(
            guard_msgs(&mut rx),
            vec![(11, true, None), (12, true, Some(true))]
        );
        c.etree_leaves.remove("ce1");
        c.sync_etree_guards();
        assert_eq!(guard_msgs(&mut rx), vec![(11, false, None)]);
    }

    /// With no usable engine the reconcile returns early, and the guard
    /// still blocks every leaf the managed engine should switch.
    #[tokio::test]
    async fn a_leaf_is_blocked_while_the_engine_is_down() {
        let (mut c, mut rx) = guard_cradle();
        c.ebpf_enabled = true;
        attach(&mut c, "ce1", 11);
        c.reconcile_ports().await;
        // Before: ce1 attached, so only isolated. After the reconcile found
        // no engine and forgot the attach: blocked.
        assert_eq!(
            guard_msgs(&mut rx),
            vec![
                (11, true, None),
                (11, true, Some(true)),
                (12, true, Some(true))
            ]
        );
    }

    /// An E-Tree leaf is held out of the data plane until the engine has
    /// acknowledged its role; a root never is, and a former leaf is no
    /// longer held once it leaves the config.
    #[test]
    fn an_unacknowledged_leaf_is_held() {
        let mut c = test_cradle();
        c.etree_leaves.insert("ce1".to_string());
        assert!(c.etree_held("ce1"));
        assert!(!c.etree_held("ce2"), "a root is never held");
        c.applied_etree.insert("ce1".to_string());
        assert!(!c.etree_held("ce1"));
        // A fresh engine forgets every acknowledgement.
        c.process_engine_event(EngineEvent::Down);
        assert!(c.etree_held("ce1"));
        c.etree_leaves.remove("ce1");
        assert!(!c.etree_held("ce1"));
    }

    /// The `Up` an external engine's probe loop sends.
    const EXTERNAL_UP: EngineEvent = EngineEvent::Up {
        pid: None,
        adopted: true,
    };

    /// A filesystem socket that is not there: a probe of it fails at once,
    /// so a test's probe loop never reaches a real engine.
    const NO_ENGINE: &str = "unix:/nonexistent/zebra-rs-test/cradle.sock";

    /// The `CradleEngineUp` (replay) requests the RIB got since the last
    /// call: whether each said that a resync was begun.
    fn replays(rx: &mut mpsc::UnboundedReceiver<crate::rib::client::RibInbound>) -> Vec<bool> {
        std::iter::from_fn(|| rx.try_recv().ok())
            .filter_map(|inbound| match inbound.msg {
                crate::rib::Message::CradleEngineUp { endpoint, resync } => {
                    assert_eq!(endpoint, DEFAULT_ENDPOINT);
                    Some(resync)
                }
                _ => None,
            })
            .collect()
    }

    /// The links come one at a time, and a VRF device which was made after
    /// its members comes after them. Until it has, a member is not a port
    /// of the global table: an engine which kept it in its VRF across a
    /// restart of zebra-rs would move the interface out and back.
    #[test]
    fn a_port_waits_for_a_master_which_is_not_known_yet() {
        let mut c = test_cradle();
        add_link(&mut c, 7, "e1");
        assert_eq!(c.port_binding("e1"), Some((7, PortRole::L3 { vrf: 0 })));

        c.links.get_mut(&7).unwrap().master = Some(9);
        assert_eq!(c.port_binding("e1"), None, "blue (9) is not known yet");

        add_link(&mut c, 9, "blue");
        c.links.get_mut(&9).unwrap().vrf_table = Some(1000);
        assert_eq!(c.port_binding("e1"), Some((7, PortRole::L3 { vrf: 1000 })));
    }

    /// External mode (`system cradle enabled` alone): ports go to the
    /// endpoint only while the probe loop reports the engine up, and every
    /// up-edge forgets the applied ports and asks the RIB for a replay, so
    /// a restarted engine is programmed again.
    #[test]
    fn an_external_engine_takes_ports_only_while_it_is_up() {
        let (mut c, mut rx) = guard_cradle();
        c.cradle_enabled = true;
        assert_eq!(c.usable_endpoint(), None, "not probed up yet");

        // An up-edge is followed up (`handle_engine_event`): the ports,
        // and the word to the RIB.
        assert!(c.process_engine_event(EXTERNAL_UP));
        assert_eq!(c.usable_endpoint().as_deref(), Some(DEFAULT_ENDPOINT));
        c.engine_up_to_rib(false);
        assert_eq!(replays(&mut rx), [false]);

        // A restart: what the old instance had is gone with it.
        attach(&mut c, "ce1", 11);
        assert!(!c.process_engine_event(EngineEvent::Down));
        assert_eq!(c.usable_endpoint(), None);
        assert!(c.applied.is_empty() && c.applied_etree.is_empty());
        assert_eq!(replays(&mut rx), [] as [bool; 0]);
        assert!(c.process_engine_event(EXTERNAL_UP));
        assert_eq!(c.usable_endpoint().as_deref(), Some(DEFAULT_ENDPOINT));
        // ... or kept, by an engine which was told of a resync.
        c.engine_up_to_rib(true);
        assert_eq!(replays(&mut rx), [true]);

        // Without the tee there is no engine to program, whatever answers.
        c.cradle_enabled = false;
        assert_eq!(c.usable_endpoint(), None);
    }

    /// The configured endpoint is published for BFD when the channel is
    /// wired and at the end of each commit, and only when it changed.
    #[test]
    fn the_endpoint_is_published_for_bfd() {
        let mut c = test_cradle();
        let (tx, mut rx) = watch::channel(String::new());
        c.set_endpoint_tx(tx);
        assert!(rx.has_changed().unwrap());
        assert_eq!(*rx.borrow_and_update(), DEFAULT_ENDPOINT);

        c.publish_endpoint();
        assert!(!rx.has_changed().unwrap(), "unchanged is not published");

        c.grpc_endpoint = Some("unix:/run/vpp/cradle.sock".to_string());
        c.publish_endpoint();
        assert!(rx.has_changed().unwrap());
        assert_eq!(*rx.borrow_and_update(), "unix:/run/vpp/cradle.sock");

        // Deleting the leaf goes back to the default.
        c.grpc_endpoint = None;
        c.publish_endpoint();
        assert_eq!(*rx.borrow_and_update(), DEFAULT_ENDPOINT);
    }

    /// `show ebpf` in external mode: probed, never spawned, up or down and
    /// for how long.
    #[tokio::test]
    async fn show_ebpf_reports_an_external_engine() {
        let mut c = test_cradle();
        c.cradle_enabled = true;
        c.cradle_probe = true;
        c.grpc_endpoint = Some(NO_ENGINE.to_string());
        c.reconcile_engine();
        assert!(c.engine.as_ref().is_some_and(|e| !e.managed && e.probe));
        let down =
            "  Engine:          down (external engine not answering; probing, never spawned), for ";
        let text = c.render_show(false).await;
        assert!(text.contains(down), "{text}");

        c.process_engine_event(EXTERNAL_UP);
        let up = "  Engine:          external (probed for liveness; never spawned), up ";
        let text = c.render_show(false).await;
        assert!(text.contains(up), "{text}");
        assert!(text.contains("  FIB tee:         enabled (system cradle, external engine)\n"));

        c.process_engine_event(EngineEvent::Down);
        let text = c.render_show(false).await;
        assert!(text.contains(down), "{text}");
        let json: serde_json::Value = serde_json::from_str(&c.render_show(true).await).unwrap();
        assert!(json["engineUpSeconds"].is_null(), "{json}");
        assert!(json["engineDownSeconds"].is_u64(), "{json}");

        // Neither switch: no probe loop, and no engine to speak of.
        c.cradle_enabled = false;
        c.reconcile_engine();
        assert!(c.engine.is_none());
        let text = c.render_show(false).await;
        assert!(
            text.contains("  Engine:          off (system ebpf disabled)\n"),
            "{text}"
        );
    }

    /// Without `system cradle probe` an external engine is not dialed: its
    /// loop reports it up at once, whatever is at the endpoint, and `show
    /// ebpf` says so. Setting the leaf restarts the loop as a probe loop.
    #[tokio::test]
    async fn an_external_engine_is_not_probed_unless_asked() {
        let mut c = test_cradle();
        c.cradle_enabled = true;
        c.grpc_endpoint = Some(NO_ENGINE.to_string());
        c.reconcile_engine();
        assert!(c.engine.as_ref().is_some_and(|e| !e.managed && !e.probe));
        let ev = c.events_rx.recv().await.expect("the loop reports up");
        assert_eq!(ev, EXTERNAL_UP, "nothing answers at the endpoint");
        c.process_engine_event(ev);
        let text = c.render_show(false).await;
        let up = "  Engine:          external (not probed, taken to be up; never spawned), up ";
        assert!(text.contains(up), "{text}");

        c.cradle_probe = true;
        c.reconcile_engine();
        assert!(c.engine.as_ref().is_some_and(|e| e.probe));
        assert!(!c.status.up, "the status restarts with the probe loop");

        // The leaf means nothing for an engine zebra-rs runs itself.
        c.cradle_enabled = false;
        c.reconcile_engine();
        c.ebpf_enabled = true;
        c.reconcile_engine();
        assert!(c.engine.as_ref().is_some_and(|e| e.managed && !e.probe));
        c.ebpf_enabled = false;
        c.reconcile_engine();
    }

    /// An external engine's status is only what its own probe loop says.
    /// The managed loop it replaces reports `Down` late, once its child has
    /// stopped, and the probe loop reports `Up` once per instance: that
    /// late `Down` must not take the external engine down for good.
    #[tokio::test]
    async fn a_replaced_loop_cannot_take_an_external_engine_down() {
        let mut c = test_cradle();
        // A managed engine that is up, by hand (no child is spawned).
        c.ebpf_enabled = true;
        let (shutdown, _) = watch::channel(false);
        c.engine = Some(Engine {
            endpoint: c.endpoint(),
            managed: true,
            probe: false,
            mode: None,
            shutdown,
            task: Task::spawn(async {}),
        });
        let managed_loop = c.events_tx.clone();
        c.process_engine_event(EngineEvent::Up {
            pid: Some(1),
            adopted: false,
        });

        // Now an external engine at another endpoint, in one commit.
        c.ebpf_enabled = false;
        c.cradle_enabled = true;
        c.grpc_endpoint = Some(NO_ENGINE.to_string());
        c.reconcile_engine();
        assert!(c.engine.as_ref().is_some_and(|e| !e.managed));
        assert!(!c.status.up, "the status restarts with the new loop");

        // The probe loop finds its engine; then the managed child is gone.
        c.process_engine_event(EXTERNAL_UP);
        let _ = managed_loop.send(EngineEvent::Down);
        assert!(c.events_rx.try_recv().is_err(), "not the probe loop's");
        assert!(c.status.up);

        // Stopping the probe loop takes the status down with it.
        let probe_loop = c.events_tx.clone();
        c.cradle_enabled = false;
        c.reconcile_engine();
        assert!(c.engine.is_none() && !c.status.up);
        let _ = probe_loop.send(EXTERNAL_UP);
        assert!(c.events_rx.try_recv().is_err());
    }

    #[test]
    fn bfd_request_for_unknown_link_is_pending() {
        let mut c = test_cradle();
        // No link learned for ifindex 9 yet: recorded but not yet nameable, so
        // it contributes nothing to the wanted set until the link appears.
        c.process_port_request(PortRequest::Acquire(9));
        assert!(c.wanted_port_names().is_empty());

        add_link(&mut c, 9, "eth9");
        assert_eq!(c.wanted_port_names(), vec!["eth9".to_string()]);
    }
}
