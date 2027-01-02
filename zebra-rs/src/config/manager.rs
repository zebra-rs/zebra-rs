use crate::config::api::{ClearTxResponse, DeployResponse, DisplayTxRequest, DisplayTxResponse};

use super::api::{CompletionResponse, ConfigOp, ExecuteResponse, Message};
use super::bfd::{despawn_bfd, spawn_bfd};
use super::bgp::{despawn_bgp, spawn_bgp};
use super::check;
use super::commands::Mode;
use super::commands::{configure_mode_create, exec_mode_create, prettify_json};
use super::configs::{carbon_copy, delete, set};
use super::cradle::spawn_cradle;
use super::dhcpc::spawn_dhcpc;
use super::files::load_config_file;
use super::history::CommitHistory;
use super::isis::{despawn_isis, spawn_isis};
use super::json::{DocError, json_read};
use super::label_check;
use super::moved;
use super::nd::spawn_nd;
use super::ospf::{despawn_ospf, despawn_ospfv3, spawn_ospf, spawn_ospfv3};
use super::parse::State;
use super::parse::parse;
use super::paths::{path_from_command, path_try_trim, paths_str};
use super::pim::{despawn_pim, spawn_pim};
use super::stamp::{despawn_stamp, spawn_stamp};
use super::subscribe::{ConfigSubscriber, path_has_prefix, pb as config_pb};
use super::util::trim_first_line;
use super::vrf_redirect_split;
use super::vty::CommandPath;
use super::yaml::yaml_read;
use super::{ApplyCode, Completion, Config, ConfigRequest, DisplayRequest, ExecCode};

use crate::context::Task;
use libyang::{Entry, YangStore, to_entry};
use similar::TextDiff;
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use tokio::sync::mpsc::{self, Receiver, Sender, UnboundedReceiver, UnboundedSender};
use tokio::sync::oneshot;

/// What a commit is answered with when its change of CONFIG_DB was not
/// made, or not known to have been.
///
/// Only with no writer is it certain that CONFIG_DB is as it was.
/// SONiC's updater can fail after it has written some or all of a
/// change (its last step checks CONFIG_DB against what it meant to
/// write, and fails when anything else wrote meanwhile), and a writer
/// that does not answer may yet finish. Whatever did reach CONFIG_DB is
/// copied back here, so `compare` then shows what is left.
fn config_db_refusal(why: &str) -> String {
    let why = why.trim_end();
    if why == super::writer::NO_WRITER {
        return format!("% CONFIG_DB was not changed, and nothing is committed: {why}\n");
    }
    format!(
        "% The change of CONFIG_DB failed, and nothing is committed here: {why}\n\
         % CONFIG_DB may have been changed in part: `compare` shows what is still pending\n"
    )
}

/// A document as its length and a hash of it: enough to know the one
/// that was copied last when it is given again
/// (`ConfigManager::config_db_seen`).
fn document_mark(document: &str) -> (usize, u64) {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    document.hash(&mut hasher);
    (document.len(), hasher.finish())
}

/// How long a commit waits for the writer of CONFIG_DB. SONiC's updater
/// takes about three seconds for a small change from the shell, and
/// longer where a service has to settle after it.
const CONFIG_DB_WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);

/// What a commit that changes `sonic` is answered with.
const SONIC_IS_A_COPY: &str = "% `sonic` is a copy of CONFIG_DB and is changed there: \
     give `compare config-db` to SONiC's `config apply-patch`, or `discard`\n";

/// What a change of `sonic` is answered with before CONFIG_DB has been
/// copied here once. Until then the running subtree is empty because
/// nothing is known, not because CONFIG_DB is: a patch made against it
/// would add every table it names, and so replace the ones CONFIG_DB
/// has.
const CONFIG_DB_NOT_COPIED: &str = "% CONFIG_DB has not been copied here yet, so what a change \
     of `sonic` changes in it cannot be told: try again when it has been\n";

/// What a commit is answered with when CONFIG_DB has its change of
/// `sonic` and the commit was then refused here. The check that refused
/// it passed before the change was written, so the configuration was
/// changed meanwhile by another writer.
fn refused_after_config_db(why: &str) -> String {
    let why = why.trim_end();
    format!(
        "% CONFIG_DB has the change of `sonic`, but the commit was then refused here:\n\
         {why}\n\
         % Nothing was committed here. `sonic` follows at the next copy of CONFIG_DB; \
         the rest is still pending\n"
    )
}

/// What a typed line needs of the writer of CONFIG_DB before it runs
/// (`ConfigManager::config_db_write_for`).
enum ConfigDbWrite {
    /// Nothing: it is not a commit, or its commit changes nothing of
    /// `sonic`.
    No,
    /// It is a commit that changes `sonic`, and is refused with this
    /// before anything is written.
    Refused(String),
    /// This patch, written.
    Patch(String),
}

/// How a commit stands to the `sonic` subtree where that is a copy of
/// CONFIG_DB (`ConfigManager::sonic_mirror`).
#[derive(Clone, Copy, PartialEq)]
enum SonicChange {
    /// A commit that would change the subtree is refused: the change is
    /// made in CONFIG_DB, and comes here with the copy of it.
    Refused,
    /// The writer has made this commit's change of the subtree in
    /// CONFIG_DB, and it is committed here with the rest.
    Written,
}

/// The configure-mode commands that do not change the candidate, by
/// their first word. They are the ones taken while a commit waits for
/// the writer of CONFIG_DB (`ConfigManager::config_db_write_for`). A
/// command that is not named here is not taken then: one added later is
/// held until it is known to belong here.
const CANDIDATE_READERS: [&str; 8] = [
    "show", "compare", "exit", "help", "save", "clear", "cli", "run",
];

/// What a second commit is answered with while one waits for the writer.
const COMMIT_IS_WAITING: &str = "% Another commit is waiting for CONFIG_DB to be changed\n";

/// What an edit is answered with while a commit waits for the writer.
const CANDIDATE_IS_HELD: &str = "% A commit is waiting for CONFIG_DB to be changed, and the \
     configuration is not edited meanwhile: try again when it is made\n";

pub struct ConfigStore {
    pub running: RefCell<Rc<Config>>,
    pub candidate: RefCell<Rc<Config>>,
    /// The candidate holds a config file whose commit was refused
    /// (`ConfigManager::load_config`), and nothing has committed or
    /// dropped it since. It differs from the running config as an
    /// operator's uncommitted edits do, and is not that: see
    /// `ConfigManager::deploy`, the one place that tells them apart.
    pub refused_load: Cell<bool>,
}

impl ConfigStore {
    pub fn new() -> Self {
        Self {
            running: RefCell::new(Rc::new(Config::new("".to_string(), None))),
            candidate: RefCell::new(Rc::new(Config::new("".to_string(), None))),
            refused_load: Cell::new(false),
        }
    }

    pub fn commit(&self) {
        let running = carbon_copy(&self.candidate.borrow(), None);
        self.running.replace(running);
        self.refused_load.set(false);
    }

    pub fn discard(&self) {
        let candidate = carbon_copy(&self.running.borrow(), None);
        self.candidate.replace(candidate);
        self.refused_load.set(false);
    }

    pub fn candidate_clear(&self) {
        let candidate = Rc::new(Config::new("".to_string(), None));
        self.candidate.replace(candidate);
        self.refused_load.set(false);
    }
}

/// Send-capable subset of [`ConfigManager`] that knows how to mint
/// RIB subscriptions. Cloned into spawn sites that run inside a
/// tokio task — `ConfigManager` itself is `!Send` (it holds
/// `RefCell`s), so per-task code reaches for this instead.
#[derive(Clone)]
pub struct RibSubscriber {
    rib_tx: UnboundedSender<crate::rib::Message>,
    rib_inbound_tx: UnboundedSender<crate::rib::client::RibInbound>,
    next_proto_id: std::sync::Arc<std::sync::atomic::AtomicU32>,
    label_space: crate::rib::label_space::SharedLabelSpace,
}

impl RibSubscriber {
    /// Test-only constructor — production code reaches for
    /// [`ConfigManager::rib_subscriber`].
    #[cfg(test)]
    pub fn for_test(
        rib_tx: UnboundedSender<crate::rib::Message>,
        rib_inbound_tx: UnboundedSender<crate::rib::client::RibInbound>,
        next_proto_id: std::sync::Arc<std::sync::atomic::AtomicU32>,
    ) -> Self {
        Self {
            rib_tx,
            rib_inbound_tx,
            next_proto_id,
            label_space: Default::default(),
        }
    }

    /// The node's MPLS label space, the RIB's, which every IGP instance's
    /// Adjacency-SID pool draws its local labels from
    /// (`SharedLabelSpace::pool`).
    pub fn label_space(&self) -> &crate::rib::label_space::SharedLabelSpace {
        &self.label_space
    }

    /// Mint a `RibClient` and `RibRx` for `proto` bound to
    /// `vrf_id`. Mirrors [`ConfigManager::subscribe_to_rib_for_vrf`]
    /// but is callable from a `Send` context.
    pub fn subscribe_for_vrf(
        &self,
        proto: &str,
        vrf_id: u32,
    ) -> (
        crate::rib::client::RibClient,
        tokio::sync::mpsc::UnboundedReceiver<crate::rib::api::RibRx>,
    ) {
        use std::sync::atomic::Ordering;
        let id_raw = self.next_proto_id.fetch_add(1, Ordering::Relaxed);
        let proto_id = crate::rib::client::ProtoId::from_raw(id_raw);

        let chan = crate::rib::api::RibRxChannel::new();
        let _ = self.rib_tx.send(crate::rib::Message::Subscribe {
            proto_id,
            proto: proto.to_string(),
            tx: chan.tx.clone(),
            vrf_id,
            global_links: false,
        });

        let client = crate::rib::client::RibClient::new(self.rib_inbound_tx.clone(), proto_id);
        (client, chan.rx)
    }

    /// Send a `Message::IlmAdd` directly to RIB. The per-VRF BGP
    /// spawn site uses this to install the AF_MPLS Decap ILM bound
    /// to the VRF master interface. The legacy `rib_tx` is the
    /// right channel — `IlmAdd` is a global RIB mutation, not a
    /// per-protocol envelope, so the `RibInbound` path doesn't fit.
    pub fn send_ilm_add(&self, label: u32, ilm: crate::rib::inst::IlmEntry) {
        let _ = self.rib_tx.send(crate::rib::Message::IlmAdd { label, ilm });
    }

    /// Inverse of [`Self::send_ilm_add`]. Reclaims the AF_MPLS
    /// route at `despawn_bgp_vrf` time so a freed VRF doesn't
    /// leave its decap route in the FIB.
    pub fn send_ilm_del(&self, label: u32, ilm: crate::rib::inst::IlmEntry) {
        let _ = self.rib_tx.send(crate::rib::Message::IlmDel { label, ilm });
    }

    /// Install an SRv6 SID via the RIB SID registry — the per-VRF BGP
    /// spawn site uses this to program an `encapsulation srv6` VRF's
    /// End.DT46 seg6local decap into the VRF table. Like
    /// [`Self::send_ilm_add`], a SID install is a global RIB mutation,
    /// so it rides the legacy `rib_tx` channel.
    pub fn send_sid_add(&self, sid: crate::rib::Sid) {
        let _ = self.rib_tx.send(crate::rib::Message::SidAdd { sid });
    }

    /// Withdraw a previously-installed SID by its address — the inverse
    /// of [`Self::send_sid_add`], used at despawn / locator-change.
    pub fn send_sid_del(&self, addr: std::net::Ipv6Addr) {
        let _ = self.rib_tx.send(crate::rib::Message::SidDel { addr });
    }

    /// Send a `ProtoCleanup` for `proto` to RIB. Used at per-VRF IS-IS
    /// despawn to drop the child's client-registry / SR / redistribute
    /// rows; the VRF's FIB routes are reclaimed separately by RIB's
    /// `VrfDel` handling. Rides the legacy `rib_tx` like the other
    /// registration-time messages.
    pub fn send_proto_cleanup(&self, proto: &str) {
        let _ = self.rib_tx.send(crate::rib::Message::ProtoCleanup {
            proto: proto.to_string(),
        });
    }

    /// Register a redistribute subscription on the **main** RIB channel
    /// (`rib_tx`), the same channel `Subscribe` and `ProtoCleanup` use.
    ///
    /// Spawn-time per-VRF redistribution must use this rather than the
    /// per-task `RibClient` (`ctx.rib`, which rides the separate
    /// `inbound` channel): the `Subscribe` that registers the VRF's
    /// subscriber and this `RedistAdd` are issued back-to-back at spawn,
    /// and `redist_register` drops the filter if the subscriber isn't
    /// recorded yet. Cross-channel ordering is undefined, so a `RibClient`
    /// `RedistAdd` can race ahead of the `Subscribe` and silently lose
    /// the filter. Routing it through `rib_tx` keeps it FIFO-ordered
    /// after the `Subscribe` (and after a respawn's `ProtoCleanup`).
    pub fn send_redist_add(
        &self,
        proto: &str,
        afi: crate::rib::RedistAfi,
        rtype: crate::rib::RibType,
        subtypes: std::collections::BTreeSet<crate::rib::RibSubType>,
    ) {
        let _ = self.rib_tx.send(crate::rib::Message::RedistAdd {
            proto: proto.to_string(),
            afi,
            rtype,
            subtypes,
        });
    }

    /// Return a label block `[start, start+size)` taken from the shared
    /// label space (BGP's service-label chunks) to the RIB, on the same
    /// channel as [`Self::send_ilm_del`], so the RIB frees it behind the
    /// ILM deletions for its labels.
    pub fn send_label_block_release(&self, proto: &str, start: u32, size: u32) {
        let _ = self.rib_tx.send(crate::rib::Message::LabelBlockRelease {
            proto: proto.to_string(),
            start,
            size,
        });
    }
}

pub struct ConfigManager {
    pub yang_path: String,
    /// `--feature` specs (`feature` or `module:feature`) enabling RFC
    /// 7950 YANG features on the schema store; see [`enable_features`].
    pub features: Vec<String>,
    pub config_path: PathBuf,
    /// What was logged of the schema as it was built.
    pub(crate) schema_warnings: Vec<SchemaWarning>,
    /// Serialization `save` writes back to [`Self::config_path`]: the
    /// format the file was last *loaded* in, so a `--config-file` handed
    /// to the daemon as YAML (or JSON, or `set`/`delete`) comes back out
    /// as YAML rather than being silently rewritten in the CLI brace
    /// format. Set by [`Self::load_config`] on every successful parse —
    /// both the startup load and the configure-mode `load` command — and
    /// left at `Cli` when there was nothing to load: a missing file, an
    /// empty one, or the comment-only conffile the .deb ships. (That
    /// last case matters: comment-only used to reach the sniffer, whose
    /// no-content fallback is YAML, so every default install saved its
    /// first config as YAML instead of CLI.)
    ///
    /// Deliberately *not* driven by `vtyctl apply`: a streamed-in
    /// document is a config injection, not the on-disk file, so applying
    /// YAML over a CLI-format config file must not flip what `save`
    /// writes to that file.
    pub config_format: RefCell<ConfigFormat>,
    pub store: ConfigStore,
    /// This daemon has a `sonic` subtree, and it is a copy of CONFIG_DB:
    /// it runs with `--feature sonic` and found SONiC's models
    /// (`Self::init`). Said once, there, and asked by everything that
    /// treats `sonic` differently from the rest of the configuration.
    ///
    /// The running subtree is then what CONFIG_DB holds and nothing
    /// else. A copy of CONFIG_DB replaces it
    /// (`Self::import_config_db`), and a commit changes it only by
    /// having the change written to CONFIG_DB first
    /// (`Self::config_db_write_for`); any other commit that would is
    /// refused. `save` leaves the subtree out, and an earlier commit or
    /// a whole document is taken with the subtree as it is now.
    ///
    /// Unset, a `sonic` subtree put under `set` is configuration like
    /// any other, which is how the tests of the schema have it.
    pub sonic_mirror: Cell<bool>,
    /// Where a commit's change of CONFIG_DB is handed to the process
    /// that writes it, and its answer waited for (`config::writer`).
    pub config_db_writer: std::sync::Arc<super::writer::WriterHub>,
    /// A commit is parked, waiting for the writer's answer. One at a
    /// time: a second would be a patch against a CONFIG_DB the first is
    /// about to change. The candidate is not edited meanwhile either:
    /// the commit is made of it when the writer has answered, and has to
    /// be of what was written.
    config_db_writing: Cell<bool>,
    /// The rows the last copy of CONFIG_DB had that the running `sonic`
    /// subtree does not stand for (`configdb::LeftOut`): what a patch
    /// needs to know of CONFIG_DB besides the subtree. `None` until
    /// CONFIG_DB has been copied once.
    config_db_left_out: RefCell<Option<super::configdb::LeftOut>>,
    /// The document of the last copy, as its length and a hash of it,
    /// while the running subtree is still what that document came to.
    /// The process that copies CONFIG_DB may give the same document
    /// again and again (the prototype polls), and one that is known is
    /// not read again: reading it is a parse of the document and of
    /// every line it translates to. Forgotten when a commit changes the
    /// subtree by writing CONFIG_DB, after which the same document is
    /// no longer what is running.
    config_db_seen: Cell<Option<(usize, u64)>>,
    /// What the last copy said it could not copy, or copied incomplete.
    /// A copy says only what the one before it did not: the same
    /// CONFIG_DB has the same faults at every copy.
    config_db_said: RefCell<Vec<String>>,
    /// What the last commits produced, for `rollback`.
    pub history: CommitHistory,
    pub modes: HashMap<String, Mode>,
    pub tx: Sender<Message>,
    pub rx: Receiver<Message>,
    pub cm_clients: RefCell<HashMap<String, UnboundedSender<ConfigRequest>>>,
    /// External gRPC subscribers to running-config commits
    /// (`zebra.config.v1.ConfigService/Subscribe`), in either PATH
    /// (per-commit change batch) or JSON (whole post-commit subtree)
    /// form — the JSON form is how the out-of-process firewall/IPsec
    /// daemon consumes its subtrees. Unlike `cm_clients` these
    /// register at runtime (the snapshot event replaces the
    /// startup-commit replay) and are pruned instead of trusted:
    /// delivery is a bounded `try_send`, and a subscriber whose
    /// channel is closed (client gone) or full (client not reading)
    /// is dropped — the client resyncs by resubscribing.
    pub config_subscribers: RefCell<Vec<ConfigSubscriber>>,
    pub show_clients: RefCell<HashMap<String, UnboundedSender<DisplayRequest>>>,
    /// Per-instance show channels keyed `"<proto>:vrf:<name>"`. Populated
    /// at runtime as protocols spawn VRF tasks (via
    /// [`Message::SubscribeShowVrf`]); lets the manager redirect
    /// `show <proto> vrf <name> …` into the instance task.
    pub show_vrf_clients: RefCell<HashMap<String, UnboundedSender<DisplayRequest>>>,
    pub rib_tx: UnboundedSender<crate::rib::Message>,
    /// Inbound envelope channel toward RIB. Mints every `RibClient`
    /// handed out by [`Self::subscribe_to_rib`]; protocol-side sends
    /// flow through here. The legacy `rib_tx` survives in parallel
    /// for `Subscribe` / `ProtoCleanup` and other registration-time
    /// messages that are not attributable to a single subscriber.
    pub rib_inbound_tx: UnboundedSender<crate::rib::client::RibInbound>,
    /// Monotonic allocator for `ProtoId`s handed out at
    /// `subscribe_to_rib` time. `Arc<AtomicU32>` so per-protocol
    /// tasks that need to mint their own subscriptions later (e.g.
    /// the per-VRF BGP spawn site) can clone the allocator and
    /// call `fetch_add` from a tokio task without re-entering
    /// `ConfigManager` (which is `!Send`).
    pub next_proto_id: std::sync::Arc<std::sync::atomic::AtomicU32>,
    /// The node's MPLS label space, shared with the RIB: every protocol
    /// instance's Adjacency-SID pool draws from it, so no two hand out the
    /// same label and no block is handed out over one. Reaches the
    /// instances through [`RibSubscriber::label_space`].
    pub label_space: crate::rib::label_space::SharedLabelSpace,
    pub policy_tx: UnboundedSender<crate::policy::Message>,
    /// The RPKI task's validation database and where to subscribe to
    /// its changes. Set once at start-up, before any configuration is
    /// applied (`main.rs`); a BGP instance takes a clone at its spawn.
    /// `None` only where no RPKI task runs (unit tests): BGP then finds
    /// every route not-found.
    pub rpki: RefCell<Option<crate::rpki::Handle>>,
    /// Sender side of the BFD client-request channel. Populated by
    /// [`super::bfd::spawn_bfd`], which a consumer protocol (BGP / OSPF /
    /// IS-IS) calls eagerly before its own spawn; cleared by `despawn_bfd`
    /// when the last consumer is gone. Protocol modules clone this at
    /// their own spawn time so they can later submit
    /// `ClientReq::Subscribe` / `Unsubscribe` against the running BFD
    /// instance. `None` indicates BFD has not (yet) been spawned — clients
    /// with a `None` handle silently skip their BFD attach logic.
    pub bfd_client_tx: RefCell<Option<UnboundedSender<crate::bfd::inst::ClientReq>>>,
    /// Sender side of the STAMP client-request channel. Same contract
    /// as `bfd_client_tx`: populated by [`super::stamp::spawn_stamp`]
    /// (eager-spawned by the OSPF / IS-IS commit arms before those
    /// protocols), cleared by `despawn_stamp` when the last consumer
    /// is gone, captured by value at protocol spawn time. `None` means
    /// STAMP is not running (never configured, or its reflector port
    /// could not be bound) — consumers silently skip measurement.
    pub stamp_client_tx: RefCell<Option<UnboundedSender<crate::stamp::client::ClientReq>>>,
    /// Sender side of the ND client-request channel. Populated by
    /// [`super::nd::spawn_nd`] on either the first
    /// `ipv6 router-advertisements` line or the first `router bgp`
    /// line — whichever comes first in the commit. `spawn_bgp`
    /// captures the handle by value, so the eager spawn-before-BGP
    /// step in `commit_config` is what guarantees BGP unnumbered
    /// always sees a live handle. `None` while ND has not been
    /// spawned, or while ND failed to start (missing `CAP_NET_RAW`,
    /// kernel rejecting a socket option, …); consumers silently skip
    /// in that case.
    pub nd_client_tx: RefCell<Option<UnboundedSender<crate::nd::inst::NdClientReq>>>,
    /// Where the sources of name servers (the DHCP client, the RA host)
    /// report what they learn: the resolver task's inbox. Populated by
    /// [`super::resolver::spawn_resolver`], which every source's spawn
    /// calls, so a source always gets a live sender. `None` until then.
    pub resolver_tx: RefCell<Option<crate::resolver::ResolverTx>>,
    /// How long after startup what an earlier run left behind is kept
    /// for this run to claim (`--leftover-sweep-time`). The RIB has its
    /// own copy for the routes; this one is the resolver task's, for the
    /// name servers ([`super::resolver::spawn_resolver`]).
    pub leftover_sweep_time: Cell<std::time::Duration>,
    /// BGP task inbox sender, captured at `spawn_bgp` time so the IS-IS
    /// task can push BGP Link-State (RFC 9552) producer routes to BGP.
    /// Populated by [`super::bgp::spawn_bgp`]; `None` while no BGP task
    /// exists. `spawn_isis` captures it by value, so `commit_config`
    /// pre-spawns BGP before IS-IS when both appear in one commit (same
    /// by-value contract as `bfd_client_tx`).
    pub bgp_tx: RefCell<Option<mpsc::Sender<crate::bgp::inst::Message>>>,
    /// Sender side of the BFD → cradle auto-attach stream. Unlike the
    /// `*_client_tx` handles above this is created eagerly in [`Self::new`] and
    /// never cleared, so it is valid regardless of BFD/cradle spawn order: BFD
    /// clones it at spawn and emits [`crate::cradle::PortRequest`] edges as
    /// single-hop Echo / detect-offload sessions come and go, and the cradle
    /// port supervisor folds those ifindexes into its attach set (union with
    /// `interface … ebpf enabled`). Unbounded so edges buffer harmlessly until
    /// the cradle task (if any) takes the receiver.
    pub cradle_port_tx: UnboundedSender<crate::cradle::PortRequest>,
    /// Receiver half of [`Self::cradle_port_tx`], taken by
    /// [`super::cradle::spawn_cradle`] the first time the cradle task starts.
    /// `None` after it has been taken (or if cradle never spawns — the sender
    /// then just buffers into a channel nobody drains, which is harmless).
    pub(super) cradle_port_rx: RefCell<Option<UnboundedReceiver<crate::cradle::PortRequest>>>,
    /// The configured cradle endpoint (`system cradle grpc-endpoint`, else
    /// the default), as the cradle task publishes it at the end of each
    /// commit. Created eagerly in [`Self::new`], like
    /// [`Self::cradle_port_tx`], so BFD can take a receiver whichever task
    /// spawns first: its Echo / detect-offload driver dials the engine on a
    /// connection of its own, and follows the leaf through this. Until a
    /// cradle task runs it holds the default.
    pub cradle_endpoint_rx: tokio::sync::watch::Receiver<String>,
    /// Sender half of [`Self::cradle_endpoint_rx`], taken by
    /// [`super::cradle::spawn_cradle`] the first time the cradle task starts.
    pub(super) cradle_endpoint_tx: RefCell<Option<tokio::sync::watch::Sender<String>>>,
    pub protocol_tasks: RefCell<HashMap<String, Task<()>>>,
}

/// Features enabled unconditionally. Before the schema became
/// feature-aware libyang ignored `if-feature` entirely, so every
/// guarded node in the shipped IETF modules was simply present; each
/// such node that zebra-rs exposes needs its feature listed here or it
/// silently drops out of the CLI grammar (the bgp_config_audit tests
/// pin the tree). New zebra features must NOT be listed — they belong
/// in zebra-features.yang and default off.
const DEFAULT_FEATURES: &[(&str, &str)] = &[
    // ietf-bgp-neighbor gates the per-AFI `graceful-restart` container
    // on `if-feature "bt:graceful-restart"`; the per-VRF neighbor copy
    // in zebra-bgp-vrf re-models the same knob ungated, and the
    // vrf_afi_knob_parity audit requires the two to match.
    ("iana-bgp-types", "graceful-restart"),
];

/// Enable RFC 7950 YANG features on the schema store before any mode
/// is loaded: first the always-on compatibility set above, then the
/// `--feature` specs. Each spec is `feature` or `module:feature`; a
/// bare name refers to the central `zebra-features` registry module,
/// so `--feature insomnia` enables `zebra-features:insomnia`. Schema nodes
/// guarded by `if-feature` are pruned from the entry tree unless
/// their expression holds for the enabled set.
fn enable_features(yang: &mut YangStore, features: &[String]) {
    for (module, feature) in DEFAULT_FEATURES {
        yang.enable_feature(module, feature);
    }
    for spec in features {
        let (module, feature) = feature_spec(spec);
        yang.enable_feature(module, feature);
    }
}

/// Features renamed after a release shipped them, as `(module, old,
/// new)`. The old name still enables the feature, with a warning at
/// startup, so a router whose unit file says `--feature iso` keeps its
/// firewall, IPsec and VRRP configuration across the upgrade.
const RENAMED_FEATURES: &[(&str, &str, &str)] = &[("zebra-features", "iso", "insomnia")];

/// Split a `--feature` spec into `(module, feature)`. A bare name
/// belongs to the `zebra-features` registry module, and a renamed
/// feature resolves to its current name.
fn feature_spec(spec: &str) -> (&str, &str) {
    let (module, feature) = spec.split_once(':').unwrap_or(("zebra-features", spec));
    let feature = RENAMED_FEATURES
        .iter()
        .find(|(m, old, _)| *m == module && *old == feature)
        .map_or(feature, |(_, _, new)| *new);
    (module, feature)
}

/// Whether the `--feature` specs enable `feature` of `module`, under its
/// current name or one it was renamed from. This is for the few places
/// where a feature changes what the daemon does rather than what the
/// schema holds (`system hostname`, see `rib::hostname`).
pub fn feature_enabled(specs: &[String], module: &str, feature: &str) -> bool {
    specs
        .iter()
        .any(|spec| feature_spec(spec) == (module, feature))
}

/// Something the schema was built without, or was asked for in a way
/// that is going away. The daemon logs it and starts; the offline modes
/// have no log, and read it from [`ConfigManager::schema_warnings`].
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct SchemaWarning {
    pub message: String,
    /// A `--feature` that was asked for is not in the schema: what is
    /// said of the schema is not said of the one that was meant.
    pub absent: bool,
}

/// The startup warnings for the `--feature` specs: one for each spec
/// using a renamed feature's old name, and one for each spec no loaded
/// module declares. The schema store records any name it is asked to
/// enable, and a name no `feature` statement defines guards nothing, so
/// a misspelled or guessed flag (`--feature firewall`) would otherwise
/// start the daemon exactly as if it had been left out. Call once every
/// mode is loaded, so the imported modules are all known.
fn feature_flag_warnings(yang: &YangStore, features: &[String]) -> Vec<SchemaWarning> {
    let warned = |message| {
        Some(SchemaWarning {
            message,
            absent: false,
        })
    };
    let absent = |message| {
        Some(SchemaWarning {
            message,
            absent: true,
        })
    };
    features
        .iter()
        .filter_map(|spec| {
            let (module, feature) = feature_spec(spec);
            let named = spec.split_once(':').map_or(spec.as_str(), |(_, f)| f);
            if named != feature {
                let current = if spec.contains(':') {
                    format!("{module}:{feature}")
                } else {
                    feature.to_string()
                };
                return warned(format!(
                    "--feature {spec} is deprecated: the feature is now named \"{feature}\"; it is enabled, but use --feature {current}"
                ));
            }
            let Some(m) = yang.find_module(module) else {
                return absent(format!(
                    "--feature {spec}: no loaded YANG module is named \"{module}\"; the flag has no effect"
                ));
            };
            // A submodule's features belong to the module including it.
            let mut declared: Vec<&str> = m.feature.iter().map(|f| f.name.as_str()).collect();
            for include in &m.include {
                if let Some(sub) = yang.find_submodule(&include.name) {
                    declared.extend(sub.feature.iter().map(|f| f.name.as_str()));
                }
            }
            if declared.contains(&feature) {
                return None;
            }
            declared.sort_unstable();
            let known = if declared.is_empty() {
                String::from("none")
            } else {
                declared.join(", ")
            };
            absent(format!(
                "--feature {spec}: module \"{module}\" declares no feature \"{feature}\" (it declares: {known}); the flag has no effect"
            ))
        })
        .collect()
}

impl ConfigManager {
    pub fn new(
        yang_path: String,
        features: Vec<String>,
        config_file: Option<String>,
        rib_tx: UnboundedSender<crate::rib::Message>,
        rib_inbound_tx: UnboundedSender<crate::rib::client::RibInbound>,
        policy_tx: UnboundedSender<crate::policy::Message>,
        label_space: crate::rib::label_space::SharedLabelSpace,
    ) -> anyhow::Result<Self> {
        // Configuration file search order when `--config-file` is not given:
        //   1. `~/.zebra-rs/zebra-rs.conf`, if it exists
        //   2. `/etc/zebra-rs/zebra-rs.conf` (the default load/save target)
        // This is the load AND save target, so when neither exists it still
        // defaults to the system path (the daemon creates/saves there). This is
        // decoupled from `yang_path`: the schemas now live under /usr/share, but
        // the config stays under /etc (where the .deb ships it as a conffile).
        // `--config-file FILENAME` overrides both load and save, and may be in
        // any format `load_config` understands (CLI brace, JSON, YAML,
        // set/delete) — see `config_to_commands`.
        let config_path = match config_file {
            Some(path) => PathBuf::from(path),
            None => dirs::home_dir()
                .map(|mut p| {
                    p.push(".zebra-rs");
                    p.push("zebra-rs.conf");
                    p
                })
                .filter(|p| p.exists())
                .unwrap_or_else(|| PathBuf::from("/etc/zebra-rs/zebra-rs.conf")),
        };

        // `--feature sonic` changes how configuration is read and
        // written, not only what there is to configure (`sonic::enabled`),
        // so it is settled before anything is read.
        super::sonic::set_enabled(feature_enabled(&features, "zebra-features", "sonic"));

        let (tx, rx) = mpsc::channel(255);
        let (cradle_port_tx, cradle_port_rx) = mpsc::unbounded_channel();
        let (cradle_endpoint_tx, cradle_endpoint_rx) =
            tokio::sync::watch::channel(crate::cradle::DEFAULT_ENDPOINT.to_string());
        let mut cm = Self {
            yang_path,
            features,
            config_path,
            schema_warnings: Vec::new(),
            config_format: RefCell::new(ConfigFormat::Cli),
            modes: HashMap::new(),
            store: ConfigStore::new(),
            sonic_mirror: Cell::new(false),
            config_db_writer: Default::default(),
            config_db_writing: Cell::new(false),
            config_db_left_out: RefCell::new(None),
            config_db_seen: Cell::new(None),
            config_db_said: RefCell::new(Vec::new()),
            history: CommitHistory::default(),
            tx,
            rx,
            cm_clients: RefCell::new(HashMap::new()),
            config_subscribers: RefCell::new(Vec::new()),
            show_clients: RefCell::new(HashMap::new()),
            show_vrf_clients: RefCell::new(HashMap::new()),
            bgp_tx: RefCell::new(None),
            rib_tx,
            rib_inbound_tx,
            next_proto_id: std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0)),
            label_space,
            policy_tx,
            rpki: RefCell::new(None),
            bfd_client_tx: RefCell::new(None),
            stamp_client_tx: RefCell::new(None),
            nd_client_tx: RefCell::new(None),
            resolver_tx: RefCell::new(None),
            leftover_sweep_time: Cell::new(std::time::Duration::from_secs(120)),
            cradle_port_tx,
            cradle_port_rx: RefCell::new(Some(cradle_port_rx)),
            cradle_endpoint_rx,
            cradle_endpoint_tx: RefCell::new(Some(cradle_endpoint_tx)),
            protocol_tasks: RefCell::new(HashMap::new()),
        };
        cm.init()?;

        // ND is no longer spawned at daemon startup — `commit_config`
        // calls `spawn_nd` on the first config line that mentions
        // `ipv6 router-advertisements`, matching the conditional
        // pattern used by OSPF / IS-IS / BGP / BFD. Rationale: the
        // raw ICMPv6 socket needs `CAP_NET_RAW` *and* a kernel that
        // accepts every option we set (e.g. `IPV6_CHECKSUM` is
        // unavailable in some namespaces / kernels), so an
        // unconditional spawn produces a warn on every cold start
        // for users who never touch RAs. BGP unnumbered, which also
        // depends on ND, reads `nd_client_tx` at `spawn_bgp` time —
        // if it spawns before any RA config the handle stays None.
        Ok(cm)
    }

    /// Allocate a `ProtoId`, build a `RibClient` bound to it, and
    /// register the matching `RibRx` sender with RIB via
    /// `Message::Subscribe`. Returns the bound client plus the
    /// receiver half the caller polls for notifications.
    ///
    /// Default-VRF subscriptions go through this entry point; the
    /// per-VRF sibling [`Self::subscribe_to_rib_for_vrf`] is used
    /// to hand out subscriptions with a non-zero VRF id so the
    /// inbound dispatcher routes installs into the matching
    /// per-VRF table.
    pub fn subscribe_to_rib(
        &self,
        proto: &str,
    ) -> (
        crate::rib::client::RibClient,
        tokio::sync::mpsc::UnboundedReceiver<crate::rib::api::RibRx>,
    ) {
        self.subscribe_to_rib_for_vrf(proto, 0)
    }

    /// Clone the Send-capable subset of [`ConfigManager`] used to
    /// mint RIB subscriptions from inside a spawned task.
    /// `ConfigManager` itself is `!Send` (holds `RefCell`s), but the
    /// three fields the subscriber needs — `rib_tx`,
    /// `rib_inbound_tx`, `next_proto_id` — are all clone-Send. Used
    /// by the BGP-per-VRF spawn site so each new per-VRF task can
    /// register its own `RibClient` with a non-zero `vrf_id`.
    pub fn rib_subscriber(&self) -> RibSubscriber {
        RibSubscriber {
            rib_tx: self.rib_tx.clone(),
            rib_inbound_tx: self.rib_inbound_tx.clone(),
            next_proto_id: std::sync::Arc::clone(&self.next_proto_id),
            label_space: self.label_space.clone(),
        }
    }

    /// VRF-aware counterpart to [`Self::subscribe_to_rib`]. Used by
    /// the per-VRF BGP spawn site: every per-VRF task gets a fresh
    /// `ProtoId` whose `Subscriber` row is bound to the VRF's
    /// kernel `table_id`, so the inbound dispatcher routes the
    /// task's route installs into `vrf_tables[vrf_id]` instead of
    /// the global table.
    pub fn subscribe_to_rib_for_vrf(
        &self,
        proto: &str,
        vrf_id: u32,
    ) -> (
        crate::rib::client::RibClient,
        tokio::sync::mpsc::UnboundedReceiver<crate::rib::api::RibRx>,
    ) {
        use std::sync::atomic::Ordering;
        let id_raw = self.next_proto_id.fetch_add(1, Ordering::Relaxed);
        let proto_id = crate::rib::client::ProtoId::from_raw(id_raw);

        let chan = crate::rib::api::RibRxChannel::new();
        let _ = self.rib_tx.send(crate::rib::Message::Subscribe {
            proto_id,
            proto: proto.to_string(),
            tx: chan.tx.clone(),
            vrf_id,
            global_links: false,
        });

        let client = crate::rib::client::RibClient::new(self.rib_inbound_tx.clone(), proto_id);
        (client, chan.rx)
    }

    /// Like [`Self::subscribe_to_rib`] (default-VRF installs) but the
    /// subscriber additionally receives **link** and **address** events
    /// for every VRF (`Subscriber::global_links`). Used by the cradle
    /// port reconcile, which follows `interface … ebpf enabled`
    /// interfaces across VRF enslavement, and by ND.
    pub fn subscribe_to_rib_global_links(
        &self,
        proto: &str,
    ) -> (
        crate::rib::client::RibClient,
        tokio::sync::mpsc::UnboundedReceiver<crate::rib::api::RibRx>,
    ) {
        use std::sync::atomic::Ordering;
        let id_raw = self.next_proto_id.fetch_add(1, Ordering::Relaxed);
        let proto_id = crate::rib::client::ProtoId::from_raw(id_raw);

        let chan = crate::rib::api::RibRxChannel::new();
        let _ = self.rib_tx.send(crate::rib::Message::Subscribe {
            proto_id,
            proto: proto.to_string(),
            tx: chan.tx.clone(),
            vrf_id: 0,
            global_links: true,
        });

        let client = crate::rib::client::RibClient::new(self.rib_inbound_tx.clone(), proto_id);
        (client, chan.rx)
    }

    fn init(&mut self) -> anyhow::Result<()> {
        let mut yang = YangStore::new();
        yang.add_path(&self.yang_path);
        enable_features(&mut yang, &self.features);

        let entry = self.load_mode(&mut yang, "exec")?;
        let exec = entry.clone();
        let exec_mode = exec_mode_create(entry.clone());
        self.modes.insert("exec".to_string(), exec_mode);

        let entry = self.load_mode(&mut yang, "configure")?;
        entry.dir.borrow_mut().push(run_from_exec(exec.clone()));
        if let Some(exec_show) = top_from_exec(&exec, "show") {
            entry.dir.borrow_mut().push(exec_show);
        }
        if let Some(exec_cli) = top_from_exec(&exec, "cli") {
            entry.dir.borrow_mut().push(exec_cli);
        }
        // `--feature sonic`: SONiC's tables under `set sonic` and
        // `delete sonic`, from SONiC's own models (`config::sonic`).
        if feature_enabled(&self.features, "zebra-features", "sonic") {
            match super::sonic::models_dir(&self.yang_path) {
                Some(dir) => {
                    let (sonic, problems) = super::sonic::sonic_entry(&self.yang_path, &dir);
                    for problem in problems {
                        let message = format!("sonic yang: {problem}");
                        tracing::warn!("{message}");
                        self.schema_warnings.push(SchemaWarning {
                            message,
                            absent: false,
                        });
                    }
                    super::sonic::graft(&entry, &sonic);
                    self.sonic_mirror.set(true);
                }
                None => {
                    let message = format!(
                        "--feature sonic: no `sonic` directory with SONiC's YANG models under the YANG path {}; there is no `sonic` configuration",
                        self.yang_path
                    );
                    tracing::error!("{message}");
                    self.schema_warnings.push(SchemaWarning {
                        message,
                        absent: true,
                    });
                }
            }
        }
        let configure_mode = configure_mode_create(entry);
        self.modes.insert("configure".to_string(), configure_mode);

        // Schema-build problems (skipped augments, dangling if-feature
        // references from a typo'd --feature module, …) are warnings:
        // the tree is still built, but silently dropping them would
        // make a misspelled feature module look like a no-op.
        for diag in yang.take_diagnostics() {
            let message = format!("yang: {diag}");
            tracing::warn!("{message}");
            self.schema_warnings.push(SchemaWarning {
                message,
                absent: false,
            });
        }
        for warning in feature_flag_warnings(&yang, &self.features) {
            tracing::warn!("{}", warning.message);
            self.schema_warnings.push(warning);
        }

        Ok(())
    }

    pub fn subscribe(&self, name: &str, cm_tx: UnboundedSender<ConfigRequest>) {
        self.cm_clients.borrow_mut().insert(name.to_owned(), cm_tx);
    }

    pub fn subscribe_show(&self, name: &str, show_tx: UnboundedSender<DisplayRequest>) {
        self.show_clients
            .borrow_mut()
            .insert(name.to_owned(), show_tx);
    }

    /// Serialize the running-config subtree at `prefix` to JSON —
    /// `"{}"` when no such node exists (the subtree was deleted or was
    /// never set).
    fn subtree_json(&self, prefix: &[String]) -> String {
        let mut node: Rc<Config> = self.store.running.borrow().clone();
        for seg in prefix.iter() {
            let Some(next) = node.lookup(seg) else {
                return String::from("{}");
            };
            node = next;
        }
        let mut out = String::new();
        node.json(&mut out);
        out
    }

    /// The initial event of an external gRPC subscription: the
    /// current running config under the subscriber's path, as SET
    /// changes (PATH format) or one JSON document (JSON format).
    /// Sent even when the subtree is empty so the client knows it is
    /// in sync.
    fn config_snapshot(&self, sub: &ConfigSubscriber) -> config_pb::ConfigEvent {
        match sub.format {
            config_pb::Format::Path => config_pb::ConfigEvent {
                snapshot: true,
                changes: self.running_changes(&sub.path),
                json: String::new(),
            },
            config_pb::Format::Json => config_pb::ConfigEvent {
                snapshot: true,
                changes: Vec::new(),
                json: self.subtree_json(&sub.path),
            },
        }
    }

    /// Render the running config under `prefix` as SET changes — the
    /// PATH-format snapshot. Reuses the same `list()` rendering and
    /// `paths()` parse that `commit_config`'s diff dispatch uses, so
    /// snapshot and delta lines are segmented identically.
    fn running_changes(&self, prefix: &[String]) -> Vec<config_pb::Change> {
        let mut lines = String::new();
        self.store.running.borrow().list(&mut lines);
        let mut changes = Vec::new();
        for line in lines.lines() {
            let Some(paths) = self.paths(line.to_string()) else {
                continue;
            };
            let path: Vec<String> = paths.iter().map(|p| p.name.clone()).collect();
            if path_has_prefix(&path, prefix) {
                changes.push(config_pb::Change {
                    op: config_pb::Op::Set as i32,
                    path,
                });
            }
        }
        changes
    }

    /// Deliver one commit's changes to the external gRPC subscribers:
    /// post-commit (like the JSON batches), one event per touched
    /// subscription — an untouched subscription gets nothing. A
    /// subscriber whose channel is closed or full is dropped.
    fn dispatch_config_subscribers(&self, changes: &[config_pb::Change]) {
        self.config_subscribers.borrow_mut().retain(|sub| {
            let event = match sub.format {
                config_pb::Format::Path => {
                    let matched: Vec<config_pb::Change> = changes
                        .iter()
                        .filter(|c| path_has_prefix(&c.path, &sub.path))
                        .cloned()
                        .collect();
                    if matched.is_empty() {
                        return true;
                    }
                    config_pb::ConfigEvent {
                        snapshot: false,
                        changes: matched,
                        json: String::new(),
                    }
                }
                config_pb::Format::Json => {
                    if !changes.iter().any(|c| path_has_prefix(&c.path, &sub.path)) {
                        return true;
                    }
                    config_pb::ConfigEvent {
                        snapshot: false,
                        changes: Vec::new(),
                        json: self.subtree_json(&sub.path),
                    }
                }
            };
            sub.tx.try_send(event).is_ok()
        });
    }

    /// Every line among `lines` (config lines without `set`) whose
    /// leaf value fails its [`check::value_check`], as commit errors. A
    /// failed [`check::startup_tolerant_check`] is one too, except in the
    /// `startup` config, where it is only logged.
    fn value_errors(&self, lines: impl Iterator<Item = String>, startup: bool) -> Vec<String> {
        let mut errors = Vec::new();
        for line in lines {
            let Some(paths) = self.paths(line.clone()) else {
                continue;
            };
            let (path, args) = path_from_command(&paths);
            let Some(value) = args.0.back() else {
                continue;
            };
            if let Some(check) = check::value_check(&path)
                && let Err(e) = check(value)
            {
                errors.push(format!("'{line}': {e}"));
            }
            if let Some(check) = check::startup_tolerant_check(&path)
                && let Err(e) = check(value)
            {
                if startup {
                    tracing::warn!("startup config: '{line}': {e}");
                } else {
                    errors.push(format!("'{line}': {e}"));
                }
            }
            let keys: Vec<&str> = args.0.iter().map(String::as_str).collect();
            if let Err(e) = check::reserved_vrf(&path, &keys) {
                if startup {
                    tracing::warn!("startup config: '{line}': {e}");
                } else {
                    errors.push(format!("'{line}': {e}"));
                }
            }
            if matches!(
                path.as_str(),
                "/router/bgp/vrf/afi-safi/ipv4/import-vrf"
                    | "/router/bgp/vrf/afi-safi/ipv6/import-vrf"
            ) && let [destination, source] = keys.as_slice()
                && destination == source
            {
                errors.push(format!("'{line}': a VRF cannot import itself"));
            }
            if let Err(e) = check::rpki_static(&path, &keys) {
                errors.push(format!("'{line}': {e}"));
            }
        }
        errors
    }

    /// True when config line `line` sets one value of a leaf-list the
    /// schema marks `ordered-by user`.
    fn ordered_leaf_list_value(&self, line: &str) -> bool {
        self.paths(line.to_string())
            .as_deref()
            .and_then(<[CommandPath]>::last)
            .is_some_and(|value| {
                value.ordered_by_user
                    && super::configs::ymatch_enum(value.ymatch)
                        == super::vty::YangMatch::LeafListMatched
            })
    }

    pub(super) fn paths(&self, input: String) -> Option<Vec<CommandPath>> {
        let mode = self.modes.get("configure")?;
        let state = State::new();

        let mut entry: Option<Rc<Entry>> = None;
        for e in mode.entry.dir.borrow().iter() {
            if e.name == "set" {
                entry = Some(e.clone());
            }
        }
        let entry = entry?;

        let (code, _comps, state) = parse(&input, entry, None, state);
        if code == ExecCode::Success {
            Some(state.paths)
        } else {
            None
        }
    }

    /// The leaves among config `text`'s lines that a label check reads
    /// (`config::label_check`), as callback paths and arguments. Lines
    /// that cannot carry one are not parsed.
    fn label_leaves(&self, text: &str) -> Vec<label_check::Leaf> {
        const LABEL_LINES: [&str; 6] = [
            "segment-routing block ",
            " mpls label ",
            "mpls label-range ",
            "adjacency-sid",
            "prefix-sid",
            "area-sid",
        ];
        text.lines()
            .filter(|line| LABEL_LINES.iter().any(|needle| line.contains(needle)))
            .filter_map(|line| self.paths(line.to_string()))
            .map(|paths| {
                let (path, args) = path_from_command(&paths);
                (path, args.0.into_iter().collect())
            })
            .collect()
    }

    /// The lines among config `text` that `wanted` picks, as callback
    /// paths and arguments: what a whole-config check of `config::check`
    /// reads. Only the picked lines are parsed.
    fn checked_lines(&self, text: &str, wanted: fn(&str) -> bool) -> Vec<(String, Vec<String>)> {
        text.lines()
            .filter(|line| wanted(line))
            .filter_map(|line| self.paths(line.to_string()))
            .map(|paths| {
                let (path, args) = path_from_command(&paths);
                (path, args.0.into_iter().collect())
            })
            .collect()
    }

    /// The leaves among config `text`'s lines the E-Tree backend check reads
    /// (`check::etree_backend`), as callback paths and arguments.
    fn etree_backend_leaves(&self, text: &str) -> Vec<(String, Vec<String>)> {
        self.checked_lines(text, check::etree_backend_line)
    }

    /// The interface IPv4 address entries among config `text`'s lines
    /// (`check::address_dhcp_exclusive`), as callback paths and arguments.
    fn ipv4_address_entries(&self, text: &str) -> Vec<(String, Vec<String>)> {
        self.checked_lines(text, check::ipv4_address_line)
    }

    /// The DHCPv6 client's mode among config `text`'s lines
    /// (`check::dhcpv6_parameters_only_exclusive`), as callback paths and
    /// arguments.
    fn dhcpv6_mode_entries(&self, text: &str) -> Vec<(String, Vec<String>)> {
        self.checked_lines(text, check::dhcpv6_mode_line)
    }

    /// The delegations among config `text`'s lines, with their
    /// interfaces (`check::dhcpv6_pd_interfaces`), as callback paths and
    /// arguments.
    fn dhcpv6_pd_entries(&self, text: &str) -> Vec<(String, Vec<String>)> {
        self.checked_lines(text, check::dhcpv6_pd_line)
    }

    /// The `maximum-prefix` leaves among config `text`'s lines
    /// (`check::maximum_prefix`), as callback paths and arguments.
    fn maximum_prefix_entries(&self, text: &str) -> Vec<(String, Vec<String>)> {
        self.checked_lines(text, check::maximum_prefix_line)
    }

    /// The configured SRv6 functions of the BGP VRFs among config
    /// `text`'s lines (`check::vrf_srv6_function`), as callback paths and
    /// arguments.
    fn vrf_srv6_function_entries(&self, text: &str) -> Vec<(String, Vec<String>)> {
        self.checked_lines(text, check::vrf_srv6_function_line)
    }

    /// The discard keywords of the static routes among config `text`'s
    /// lines (`check::static_discard_exclusive`), as callback paths and
    /// arguments.
    fn static_discard_entries(&self, text: &str) -> Vec<(String, Vec<String>)> {
        self.checked_lines(text, check::static_discard_line)
    }

    /// Commit the candidate. Refuses it, dispatching nothing, when it
    /// fails validation: mandatory nodes, the leaf value checks, or a label
    /// check it would newly break.
    pub fn commit_config(&self) -> anyhow::Result<()> {
        self.commit(false, false)
    }

    /// Commit the startup config. As [`Self::commit_config`], except that a
    /// label check failure is only logged: refusing the file would leave
    /// the router unconfigured, and a config an earlier release accepted
    /// can fail a check added since. Each IGP then handles the label as it
    /// can (an Adjacency-SID outside the SRLB is advertised unclaimed, a
    /// second configured one on a label is not advertised).
    ///
    /// `from_file` says whether the candidate took lines of the config
    /// file. It is what the commit history marks the commit with, and
    /// is not `startup`: a file that is missing, or sets nothing, is
    /// committed this way too.
    fn commit_startup_config(&self, from_file: bool) -> anyhow::Result<()> {
        self.commit(true, from_file)
    }

    fn commit(&self, startup: bool, from_file: bool) -> anyhow::Result<()> {
        self.commit_as(startup, from_file, SonicChange::Refused, false)
    }

    /// Whether the commit of a candidate whose change of `sonic` is
    /// about to be written to CONFIG_DB would be made: every refusal of
    /// it, with nothing dispatched, reserved or logged. Asked before the
    /// writer is, so that CONFIG_DB is not changed for a candidate that
    /// is then refused here ([`Self::config_db_write_for`]).
    fn commit_check(&self) -> anyhow::Result<()> {
        self.commit_as(false, false, SonicChange::Written, true)
    }

    /// Commit the candidate, or with `check_only` say whether it would
    /// be committed. `sonic` is how the commit stands to the copy of
    /// CONFIG_DB: said by the caller with each commit, since it is the
    /// one who knows whether CONFIG_DB has the change.
    fn commit_as(
        &self,
        startup: bool,
        from_file: bool,
        sonic: SonicChange,
        check_only: bool,
    ) -> anyhow::Result<()> {
        let mut errors = Vec::<String>::new();
        self.store.candidate.borrow().validate(&mut errors);
        if self.sonic_mirrored() {
            // CONFIG_DB is what it is. A row the model calls incomplete
            // is still a row of the device's configuration, and is
            // copied: said when it is ([`Self::import_config_db`]), and
            // no reason to refuse a commit, which either leaves `sonic`
            // alone or has its change of it checked by SONiC's updater
            // when that writes it.
            errors.retain(|error| !error.starts_with("'sonic "));
        }
        if !errors.is_empty() {
            let errors = errors.join("\n");
            return Err(anyhow::anyhow!(errors));
        }
        let (running, candidate) = self.renderings();

        let text_diff = TextDiff::from_lines(&running, &candidate);
        let mut binding = text_diff.unified_diff();
        let mut diff = binding.context_radius(65535).to_string();
        let diff = trim_first_line(&mut diff);
        // The diff says which lines changed, not where. A leaf-list whose
        // order is its meaning is resent from the first position that
        // differs, or its callback would not end up with the list as
        // configured (see `config::ordered`).
        let diff = super::ordered::resend_ordered_leaf_lists(&diff, |line| {
            self.ordered_leaf_list_value(line)
        });

        // `sonic` is a copy of CONFIG_DB. It is edited in the candidate
        // like anything else, and what the edits come to is a change of
        // CONFIG_DB (`compare config-db`), made there: a commit takes
        // one here only when it has had it written.
        if sonic == SonicChange::Refused
            && self.sonic_mirrored()
            && diff
                .lines()
                .any(|l| l.starts_with("+sonic ") || l.starts_with("-sonic "))
        {
            return Err(anyhow::anyhow!(SONIC_IS_A_COPY.trim_end().to_string()));
        }

        let remove_first_char = |s: &str| -> String { s.chars().skip(1).collect() };

        // Values the schema cannot constrain, on the lines this commit
        // sets — before anything is dispatched, since a protocol's
        // callback cannot reject one (see `config::check`).
        let errors = self.value_errors(
            diff.lines()
                .filter_map(|l| l.strip_prefix('+'))
                .map(str::to_string),
            startup,
        );
        if !errors.is_empty() {
            return Err(anyhow::anyhow!(errors.join("\n")));
        }

        // EVPN E-Tree: a leaf AC needs the cradle data plane, which is a
        // property of the whole candidate rather than of one line. A
        // startup config is only warned about, as for the label checks
        // below: refusing it would leave the router unconfigured.
        let etree = check::etree_backend(&self.etree_backend_leaves(&candidate));
        if !etree.is_empty() {
            if !startup {
                return Err(anyhow::anyhow!(etree.join("\n")));
            }
            for error in &etree {
                tracing::warn!("startup config: {error}");
            }
        }

        // `interface <name> ipv4 address dhcp` excludes a static address
        // on the same interface: the `must` on that list in config.yang,
        // which is a property of the interface's whole list. A startup
        // config is only warned about, for the same reason; both are
        // then applied, the lease beside the configured addresses.
        let addresses = check::address_dhcp_exclusive(&self.ipv4_address_entries(&candidate));
        if !addresses.is_empty() {
            if !startup {
                return Err(anyhow::anyhow!(addresses.join("\n")));
            }
            for error in &addresses {
                tracing::warn!("startup config: {error}");
            }
        }

        // `ipv6 dhcpv6-options parameters-only` asks for no address, so
        // it excludes `ipv6 address dhcpv6` on the same interface. A
        // startup config is only warned about, as above; the client then
        // asks for the address.
        let modes = check::dhcpv6_parameters_only_exclusive(&self.dhcpv6_mode_entries(&candidate));
        if !modes.is_empty() {
            if !startup {
                return Err(anyhow::anyhow!(modes.join("\n")));
            }
            for error in &modes {
                tracing::warn!("startup config: {error}");
            }
        }

        // `dhcpv6-options pd <id> interface`: not the interface the
        // prefix is delegated on, and one /64 for each. A startup config
        // is only warned about, as above; the client then leaves the
        // first alone, and numbers the others as they are configured.
        // What is only told (an `sla-id` beyond the length asked for) is
        // told when the commit brings it, not with every later one.
        let pd = check::dhcpv6_pd_interfaces(&self.dhcpv6_pd_entries(&candidate));
        if !pd.errors.is_empty() {
            if !startup {
                return Err(anyhow::anyhow!(pd.errors.join("\n")));
            }
            for error in &pd.errors {
                tracing::warn!("startup config: {error}");
            }
        }
        if !pd.warnings.is_empty() && !check_only {
            let before = check::dhcpv6_pd_interfaces(&self.dhcpv6_pd_entries(&running));
            for warning in &pd.warnings {
                if !before.warnings.contains(warning) {
                    tracing::warn!("{warning}");
                }
            }
        }

        // BGP `maximum-prefix`: a block that would silently leave the peer
        // without the limit it asks for. Warned about at startup, as above.
        let max_prefix = check::maximum_prefix(&self.maximum_prefix_entries(&candidate));
        if !max_prefix.is_empty() {
            if !startup {
                return Err(anyhow::anyhow!(max_prefix.join("\n")));
            }
            for error in &max_prefix {
                tracing::warn!("startup config: {error}");
            }
        }

        // Two BGP VRFs with one SRv6 function would share a SID. Warned
        // about at startup, as above: one of them then has no SID.
        let functions = check::vrf_srv6_function(&self.vrf_srv6_function_entries(&candidate));
        if !functions.is_empty() {
            if !startup {
                return Err(anyhow::anyhow!(functions.join("\n")));
            }
            for error in &functions {
                tracing::warn!("startup config: {error}");
            }
        }

        // Two BGP VRFs with one RD would replace each other's routes. A
        // startup config is only warned about, as above.
        let duplicates = check::vrf_rd(&self.checked_lines(&candidate, check::vrf_rd_line));
        if !duplicates.is_empty() {
            if !startup {
                return Err(anyhow::anyhow!(duplicates.join("\n")));
            }
            for error in &duplicates {
                tracing::warn!("startup config: {error}");
            }
        }

        // RPKI caches: a name the list cannot take, more caches than
        // there is room for, an Expire interval that is not above the
        // other two. A startup config is only warned about, as above:
        // the task then runs the cache with intervals it can use.
        let caches = check::rpki_cache(&self.checked_lines(&candidate, check::rpki_cache_line));
        if !caches.is_empty() {
            if !startup {
                return Err(anyhow::anyhow!(caches.join("\n")));
            }
            for error in &caches {
                tracing::warn!("startup config: {error}");
            }
        }

        // The lifetime of a key: an end needs a start, and is after it. A
        // startup config is only warned about, as above.
        let lifetimes =
            check::key_lifetime(&self.checked_lines(&candidate, check::key_lifetime_line));
        if !lifetimes.is_empty() {
            if !startup {
                return Err(anyhow::anyhow!(lifetimes.join("\n")));
            }
            for error in &lifetimes {
                tracing::warn!("startup config: {error}");
            }
        }

        // ASPA records: a customer AS that is AS 0, has no provider, is
        // its own provider, or has provider 0 beside another. A startup
        // config is only warned about, as above: the task leaves such a
        // record out.
        let aspas = check::rpki_aspa(&self.checked_lines(&candidate, check::rpki_aspa_line));
        if !aspas.is_empty() {
            if !startup {
                return Err(anyhow::anyhow!(aspas.join("\n")));
            }
            for error in &aspas {
                tracing::warn!("startup config: {error}");
            }
        }

        // A static route is a blackhole or an unreachable route, not
        // both. A startup config is only warned about, as above; the
        // route is then the one that says nothing. Only a config with
        // an unreachable route can have the pair: one without (however
        // many blackhole routes it has) is not parsed for it.
        let discards = if candidate.contains(" nexthop unreachable") {
            check::static_discard_exclusive(&self.static_discard_entries(&candidate))
        } else {
            Vec::new()
        };
        if !discards.is_empty() {
            if !startup {
                return Err(anyhow::anyhow!(discards.join("\n")));
            }
            for error in &discards {
                tracing::warn!("startup config: {error}; the route is a blackhole");
            }
        }

        // MPLS labels: a violation this commit would introduce, against
        // the label blocks handed out now (`config::label_check`). The
        // label space stays locked from that check until the commit's own
        // dynamic range and segment-routing blocks are in it, so no block
        // is handed out in between. The RIB would apply them only after
        // the commit, while a block request (BGP sends one as it starts)
        // reaches it on another channel, and could be served first: from
        // the old range, or over a new SR block.
        let candidate_leaves = self.label_leaves(&candidate);
        let running_leaves = self.label_leaves(&running);
        let mut space = self.label_space.lock();
        let violations =
            label_check::new_violations(&candidate_leaves, &running_leaves, &space.held_blocks());
        if !violations.is_empty() {
            if !startup {
                return Err(anyhow::anyhow!(violations.join("\n")));
            }
            for violation in &violations {
                tracing::warn!("startup config: {violation}");
            }
        }
        // Everything that refuses a commit is above this line, and
        // nothing above it changes anything.
        if check_only {
            return Ok(());
        }
        space.add_reserved(label_check::sr_blocks(&candidate_leaves));
        let (first, last) = label_check::dynamic_range(&candidate_leaves);
        if first > last {
            // Only a startup config gets here: a commit refuses it.
            tracing::error!(
                first,
                last,
                "mpls: dynamic label range is empty; not applied"
            );
        } else if space.dynamic_range() != (first, last) {
            // A block already outside the new range stays until released.
            for (block, proto) in space.set_dynamic(first, last) {
                tracing::info!(
                    start = block.start,
                    last = block.end - 1,
                    proto,
                    "mpls: label block outside the dynamic range stays until released"
                );
            }
            tracing::info!(first, last, "mpls: dynamic label range");
        }
        drop(space);

        let mut ospf = false;
        let mut ospfv3 = false;
        let mut isis = false;
        let mut bgp = false;
        let mut bfd = false;
        let mut stamp = false;
        let mut nd = false;
        let mut cradle = false;
        let mut pim = false;
        let mut dhcpc = false;
        for (proto, tx) in self.cm_clients.borrow().iter() {
            tx.send(ConfigRequest::new(Vec::new(), ConfigOp::CommitStart))
                .unwrap();
            if proto == "ospf" {
                ospf = true;
            }
            if proto == "isis" {
                isis = true;
            }
            if proto == "bgp" {
                bgp = true;
            }
            if proto == "bfd" {
                bfd = true;
            }
            if proto == "stamp" {
                stamp = true;
            }
            if proto == "nd" {
                nd = true;
            }
            if proto == "cradle" {
                cradle = true;
            }
            if proto == "pim" {
                pim = true;
            }
            if proto == "dhcpc" {
                dhcpc = true;
            }
        }
        // Same by-value capture problem for the IS-IS→BGP BGP-LS producer
        // channel: `spawn_isis` captures `bgp_tx` by value, so if this
        // commit will set `router bgp` we must spawn BGP before IS-IS even
        // if `router isis` appears first in the diff.
        let mut will_set_bgp = false;
        for line in diff.lines() {
            let Some(first_char) = line.chars().next() else {
                continue;
            };
            if first_char != '+' {
                continue;
            }
            let line = remove_first_char(line);
            if line.starts_with("router bgp") {
                will_set_bgp = true;
                break;
            }
        }

        for line in diff.lines() {
            let first_char = line.chars().next().unwrap();
            let op = match first_char {
                '+' => ConfigOp::Set,
                '-' => ConfigOp::Delete,
                _ => continue,
            };
            let line = remove_first_char(line);
            let paths = self.paths(line.clone());
            if paths.is_none() {
                continue;
            }
            // `router ospfv3` must be matched before `router ospf`:
            // the latter's prefix-match would otherwise swallow it
            // and spawn an OSPFv2 instance for a v3 config block.
            if !ospfv3 && op == ConfigOp::Set && line.starts_with("router ospfv3") {
                ospfv3 = true;
                // OSPF captures `bfd_client_tx` by value at spawn, so
                // bring BFD up first (see the IS-IS arm below for the
                // full rationale).
                if !bfd {
                    bfd = true;
                    spawn_bfd(self);
                }
                spawn_ospfv3(self);
            }
            if !ospf
                && op == ConfigOp::Set
                && line.starts_with("router ospf")
                && !line.starts_with("router ospfv3")
            {
                ospf = true;
                if !bfd {
                    bfd = true;
                    spawn_bfd(self);
                }
                // OSPF captures `stamp_client_tx` by value at spawn,
                // same contract as `bfd_client_tx` — bring STAMP up
                // first so `te-metric measurement` works regardless of
                // commit order. (The ospfv3 arm doesn't: OSPFv3 has no
                // measurement YANG yet.)
                if !stamp {
                    stamp = true;
                    spawn_stamp(self);
                }
                spawn_ospf(self);
            }
            if !isis && op == ConfigOp::Set && line.starts_with("router isis") {
                isis = true;
                // Bring BFD up before IS-IS unconditionally: `spawn_isis`
                // captures `bfd_client_tx` by value, so IS-IS would get a
                // stale `None` handle if BFD spawned later (a different
                // commit, or below `router isis` in this one). Spawning it
                // eagerly here means `isis bfd` works regardless of order
                // and without a top-level `bfd { … }` block. Idempotent —
                // the `bfd` flag is seeded from already-running protocols.
                if !bfd {
                    bfd = true;
                    spawn_bfd(self);
                }
                // Same by-value capture for `stamp_client_tx` (see the
                // `router ospf` arm above).
                if !stamp {
                    stamp = true;
                    spawn_stamp(self);
                }
                // Pre-spawn BGP if this commit will set it, so IS-IS
                // captures a live `bgp_tx` for the BGP-LS producer (the
                // sender is captured by value at `spawn_isis` time).
                if !bgp && will_set_bgp {
                    bgp = true;
                    if !nd {
                        nd = true;
                        spawn_nd(self);
                    }
                    spawn_bgp(self);
                }
                spawn_isis(self);
            }
            if !bgp && op == ConfigOp::Set && line.starts_with("router bgp") {
                bgp = true;
                // `spawn_bgp` captures `bfd_client_tx` *and*
                // `nd_client_tx` by value, so both must be live first.
                // ND is eager (BGP unnumbered may want it regardless of
                // explicit RA config); BFD is now eager too so a later
                // `neighbor X bfd` works without a top-level `bfd { … }`
                // block and regardless of commit order.
                if !nd {
                    nd = true;
                    spawn_nd(self);
                }
                if !bfd {
                    bfd = true;
                    spawn_bfd(self);
                }
                spawn_bgp(self);
            }
            if !pim && op == ConfigOp::Set && line.starts_with("router pim") {
                pim = true;
                spawn_pim(self);
            }
            // BFD has no top-level `bfd { … }` block: it is spawned eagerly by
            // the OSPF / IS-IS / BGP arms above (those protocols capture
            // `bfd_client_tx` by value, so BFD must be up before them).
            // ND has no top-level `router nd` block — it's configured
            // per-interface (`interface X ipv6 router-advertisements
            // …`). Spawn on the first set line that mentions the
            // subtree; ND's own callbacks then dispatch the leaves.
            if !nd && op == ConfigOp::Set && line.contains("ipv6 router-advertisements") {
                nd = true;
                spawn_nd(self);
            }
            // The RA host lives in ND too (`interface X ipv6 address
            // autoconf`, `interface X ipv6 ra-options …`). The options
            // count, as for the DHCP client below: committed ahead of
            // `autoconf`, they would never reach a task spawned later.
            // `address dhcpv6` runs the RA host as well, for the default
            // route and the on-link prefixes its lease needs, and so does
            // `dhcpv6-options pd`, for the default route.
            if !nd
                && op == ConfigOp::Set
                && line.starts_with("interface ")
                && (line.contains(" ipv6 address autoconf")
                    || line.contains(" ipv6 address dhcpv6")
                    || line.contains(" ipv6 dhcpv6-options pd ")
                    || line.contains(" ipv6 ra-options "))
            {
                nd = true;
                spawn_nd(self);
            }
            // The DHCP client is configured per interface too (`interface
            // X ipv4 address dhcp`, `interface X ipv4 dhcp-options …`, and
            // for DHCPv6 `interface X ipv6 address dhcpv6`, `interface X
            // ipv6 dhcpv6-options …`): spawn on the first line of any, so
            // options committed ahead of the address line are not lost on
            // a task spawned later.
            if !dhcpc
                && op == ConfigOp::Set
                && line.starts_with("interface ")
                && (line.contains(" ipv4 address dhcp")
                    || line.contains(" ipv4 dhcp-options ")
                    || line.contains(" ipv6 address dhcpv6")
                    || line.contains(" ipv6 dhcpv6-options "))
            {
                dhcpc = true;
                spawn_dhcpc(self);
            }
            // The cradle engine supervisor consumes `system ebpf` (its own
            // knob), `system cradle grpc-endpoint` (shared with the FIB
            // tee, which stays in the RIB task), and the per-interface
            // `ebpf` port-membership leaves — spawn on the first line
            // under any of the three so it sees this commit's leaves.
            if !cradle
                && op == ConfigOp::Set
                && (line.starts_with("system ebpf")
                    || line.starts_with("system cradle")
                    || (line.starts_with("interface ") && line.contains(" ebpf ")))
            {
                cradle = true;
                spawn_cradle(self);
            }
            // Handle logging configuration changes
            if op == ConfigOp::Set && line.starts_with("logging output") {
                self.handle_logging_config(&line);
            }
            // The config subsystem's own trace toggles are applied here,
            // synchronously, not in a subscriber task: `load_config`
            // consults them the moment this commit returns, so a channel
            // dispatch would race the very startup summary they gate.
            // The RIB / FIB categories still travel the normal subscriber
            // path; this dispatch ignores their lines.
            if line.starts_with("system tracing") {
                super::tracing::config_dispatch(&line, op);
            }
        }
        // This commit's changes in gRPC-subscriber form, accumulated
        // here (pre-commit, in diff order) and delivered after
        // `store.commit()` by `dispatch_config_subscribers`.
        let mut subscriber_changes: Vec<config_pb::Change> = Vec::new();
        for line in diff.lines() {
            if !line.is_empty() {
                let first_char = line.chars().next().unwrap();
                let op = match first_char {
                    '+' => ConfigOp::Set,
                    '-' => ConfigOp::Delete,
                    _ => continue,
                };
                let line = remove_first_char(line);
                let paths = self.paths(line.clone());
                if paths.is_none() {
                    continue;
                }
                let paths = paths.unwrap();
                subscriber_changes.push(config_pb::Change {
                    op: match op {
                        ConfigOp::Set => config_pb::Op::Set as i32,
                        _ => config_pb::Op::Delete as i32,
                    },
                    path: paths.iter().map(|p| p.name.clone()).collect(),
                });
                for tx in self.cm_clients.borrow().values() {
                    tx.send(ConfigRequest::new(paths.clone(), op)).unwrap();
                }
            }
        }
        for tx in self.cm_clients.borrow().values() {
            tx.send(ConfigRequest::new(Vec::new(), ConfigOp::CommitEnd))
                .unwrap();
        }

        // Tear down protocol tasks whose `router <proto>` config has
        // disappeared from the candidate. Top-level config lines have
        // no leading whitespace, so a starts_with prefix scan is
        // sufficient. `protocol_tasks` gates the check so we don't
        // try to despawn a proto that was never running.
        let proto_in_candidate = |proto: &str| {
            let needle = format!("router {}", proto);
            candidate.lines().any(|l| l.starts_with(&needle))
        };
        if self.protocol_tasks.borrow().contains_key("bgp") && !proto_in_candidate("bgp") {
            despawn_bgp(self);
        }
        // `router ospf` vs `router ospfv3`: the prefix-match in
        // `proto_in_candidate` would match v2 against a v3-only
        // config, so look up v3 first with its full needle.
        if self.protocol_tasks.borrow().contains_key("ospfv3") && !proto_in_candidate("ospfv3") {
            despawn_ospfv3(self);
        }
        if self.protocol_tasks.borrow().contains_key("ospf")
            && !candidate
                .lines()
                .any(|l| l.starts_with("router ospf") && !l.starts_with("router ospfv3"))
        {
            despawn_ospf(self);
        }
        if self.protocol_tasks.borrow().contains_key("isis") && !proto_in_candidate("isis") {
            despawn_isis(self);
        }
        if self.protocol_tasks.borrow().contains_key("pim") && !proto_in_candidate("pim") {
            despawn_pim(self);
        }
        // BFD has no top-level block of its own; it is spawned eagerly by its
        // consumers (BGP / IS-IS / OSPF) and must outlive any individual one as
        // long as a consumer remains — otherwise that consumer's captured
        // `bfd_client_tx` handle would dangle. Tear it down only when the last
        // consumer is gone.
        if self.protocol_tasks.borrow().contains_key("bfd")
            && !proto_in_candidate("bgp")
            && !proto_in_candidate("isis")
            // `proto_in_candidate("ospf")` prefix-matches `router ospfv3`
            // too, so this one check covers both OSPF versions.
            && !proto_in_candidate("ospf")
        {
            despawn_bfd(self);
        }
        // STAMP follows the same eager-consumer lifecycle as BFD, with
        // OSPF / IS-IS as its only consumers. The ospf prefix check
        // also matching `router ospfv3` is conservative but harmless —
        // an idle instance is one bound socket.
        if self.protocol_tasks.borrow().contains_key("stamp")
            && !proto_in_candidate("isis")
            && !proto_in_candidate("ospf")
        {
            despawn_stamp(self);
        }

        self.store.commit();
        // The candidate's lines are the running config's now. A commit
        // that changed none is not one to roll back to, and that is what
        // keeps the configuration a daemon starts with nothing in out of
        // the history.
        if running != candidate {
            self.history.record(candidate, from_file);
        }

        // External gRPC subscribers — post-commit, so a reader that
        // fetches state on an event sees the committed tree (the JSON
        // form delivers the freshly-committed subtree itself).
        self.dispatch_config_subscribers(&subscriber_changes);
        Ok(())
    }

    fn load_mode(&self, yang: &mut YangStore, mode: &str) -> anyhow::Result<Rc<Entry>> {
        yang.read_with_resolve(mode)?;
        yang.identity_resolve();
        let module = yang.find_module(mode).unwrap();
        Ok(to_entry(yang, module))
    }

    /// Sniff the format of a raw config document and convert it into a
    /// flat list of `set`/`delete` command strings. Shared by the
    /// startup/`load` path ([`Self::load_config`]) and the
    /// `vtyctl apply` (`Message::Deploy`) path so a config — whether on
    /// disk or streamed in — may be CLI brace, JSON, YAML, or
    /// `set`/`delete` form.
    ///
    /// On success returns the detected format plus the commands. A
    /// document key that doesn't exist in the schema used to be dropped
    /// silently, applying a PARTIAL config with a clean "applied" reply
    /// (e.g. a misspelled policy match leaf that left the policy
    /// permit-all). Reject the document instead, returning the offending
    /// keys as `Err`, so the operator sees exactly which keys the schema
    /// refused.
    fn config_to_commands(
        &self,
        config: &str,
    ) -> Result<(ConfigFormat, Vec<String>), Vec<DocError>> {
        let entry = self.set_entry().unwrap();

        let format_type = config_format_type(config);
        let (cmds, doc_errors) = match format_type {
            ConfigFormat::Cli => (load_config_file(config.to_string()), Vec::new()),
            ConfigFormat::Json => json_read(entry, config),
            ConfigFormat::Yaml => yaml_read(entry, config),
            ConfigFormat::SetDelete => (set_delete_commands(config), Vec::new()),
        };
        if !doc_errors.is_empty() {
            return Err(doc_errors);
        }
        Ok((format_type, cmds))
    }

    /// The `set` subtree of configure mode: the schema a config
    /// document is walked against, as the daemon resolved it (features,
    /// augments and, with `--feature sonic`, SONiC's tables included).
    pub(crate) fn set_entry(&self) -> Option<Rc<Entry>> {
        let mode = self.modes.get("configure")?;
        mode.entry
            .dir
            .borrow()
            .iter()
            .find(|e| e.name == "set")
            .cloned()
    }

    /// Everything that would keep the config document `text` from
    /// being taken by a commit, with nothing dispatched: the keys the
    /// schema does not know, the lines it refuses, and then what the
    /// commit itself would refuse ([`Self::commit_as`]). Unlike a startup
    /// load, nothing is let through with only a warning, or, in the block
    /// format, without one. A line that is neither a `set` nor a `delete`
    /// is a problem, and is not run. This is
    /// `zebra-rs --check-config`. The document is checked against the
    /// running config: whatever the candidate held before is discarded,
    /// and the candidate is left holding the document's lines.
    pub(crate) fn check_document(&self, text: &str) -> Vec<CheckProblem> {
        self.store.discard();
        if first_meaningful_line(text).is_none() {
            return Vec::new();
        }
        if config_format_type(text) == ConfigFormat::Cli {
            let problems = self.block_format_problems(text);
            if !problems.is_empty() {
                return problems;
            }
        }
        let cmds = match self.config_to_commands(text) {
            Ok((_, cmds)) => cmds,
            Err(errors) => {
                return errors
                    .into_iter()
                    .map(|e| CheckProblem {
                        line: e.line,
                        command: None,
                        message: e.message,
                    })
                    .collect();
            }
        };
        let Some(mode) = self.modes.get("configure") else {
            return vec![CheckProblem {
                line: None,
                command: None,
                message: "configure mode unavailable".to_string(),
            }];
        };
        let mut problems = Vec::new();
        for cmd in cmds {
            let message = match self.execute_edit(mode, &cmd) {
                Some(ExecCode::Show) => continue,
                Some(_) => format!("rejected by the schema: {cmd}"),
                None => format!("only `set` and `delete` can be checked: {cmd}"),
            };
            problems.push(CheckProblem {
                line: None,
                command: Some(cmd),
                message,
            });
        }
        // A commit check of a partly taken document would say more about
        // the lines left out than about the config.
        if !problems.is_empty() {
            return problems;
        }
        // `sonic` is refused as the startup load and an apply refuse it:
        // here no writer has taken the change to CONFIG_DB.
        if let Err(e) = self.commit_as(false, false, SonicChange::Refused, true) {
            problems.extend(e.to_string().lines().map(|message| CheckProblem {
                line: None,
                command: None,
                message: message.to_string(),
            }));
        }
        problems
    }

    /// What the loader of the block format would skip in `text` without
    /// a word: what does not read as the format, and the blocks that come
    /// to no `set` line, where they name something the schema does not
    /// know or something that would have been set.
    fn block_format_problems(&self, text: &str) -> Vec<CheckProblem> {
        let file = super::files::read_config_file(text);
        let mut problems: Vec<CheckProblem> = file
            .errors
            .into_iter()
            .map(|e| CheckProblem {
                line: e.line,
                command: None,
                message: e.message,
            })
            .collect();
        let Some(mode) = self.modes.get("configure") else {
            return problems;
        };
        for (line, cmd) in file.empty_blocks {
            let candidate = self.store.candidate.borrow().clone();
            let (code, _, _) = parse(&cmd, mode.entry.clone(), Some(candidate), State::new());
            let message = match code {
                // A container, which is nothing without its content.
                ExecCode::Incomplete => continue,
                ExecCode::Success => {
                    let name = cmd.trim_start_matches("set ");
                    format!("an empty block sets nothing: write `{name};`")
                }
                _ => format!("rejected by the schema: {cmd}"),
            };
            problems.push(CheckProblem {
                line: Some(line),
                command: Some(cmd),
                message,
            });
        }
        problems
    }

    pub fn load_config(&self) {
        // The startup load used to be completely silent: an unreadable
        // file, a shadowed path (`~/.zebra-rs/zebra-rs.conf` wins over
        // /etc when both exist), and per-command rejections were all
        // swallowed, so a daemon that came up unconfigured gave the
        // operator nothing to go on. Log every failure outcome, with the
        // resolved path. The success summary is deferred to the bottom of
        // the function and gated on `system tracing config startup`: the
        // commit below is what applies that toggle, so logging any earlier
        // would miss a toggle carried in this very file.
        let mut summary = None;
        match std::fs::read_to_string(&self.config_path) {
            // An empty (or comment/whitespace-only) config file carries no
            // commands. Skip the format parsers entirely so the YAML
            // default doesn't parse `""` into a spurious command — and,
            // just as important, doesn't get *recorded*: the shipped
            // `zebra-rs.conf` conffile is comment-only, and running it
            // through the sniffer stamped `config_format` as YAML, so the
            // first `save` on a default install came out YAML instead of
            // the CLI default. (Done here, not in `config_to_commands`;
            // the `vtyctl apply` path has its own test for a document
            // with nothing in it, in `deploy`.)
            Ok(output) if first_meaningful_line(&output).is_none() => {
                // Unconditional, unlike the applied summary: the trace
                // toggle rides in the config file, so a boot that lands
                // here (or in the missing-file arm below) had nothing
                // that could have enabled it.
                tracing::info!(
                    "startup config {} carries no commands; starting unconfigured",
                    self.config_path.display()
                );
            }
            Ok(output) => match self.config_to_commands(&output) {
                Ok((format, cmds)) => {
                    // Remember what we just parsed so `save` writes the
                    // file back in its own format. Recorded before the
                    // commands are replayed: a line the schema rejects
                    // says nothing about the document's serialization.
                    *self.config_format.borrow_mut() = format;
                    let mut rejected = Vec::new();
                    let Some(mode) = self.modes.get("configure") else {
                        tracing::error!(
                            "startup config {}: configure mode unavailable; nothing applied",
                            self.config_path.display()
                        );
                        return;
                    };
                    for cmd in cmds.iter() {
                        // `execute` answers a successful set/delete
                        // with `Show` (same contract the Deploy
                        // handler checks); anything else means the
                        // command was refused.
                        let (code, _output, _paths) = self.execute(mode, cmd);
                        if code != ExecCode::Show {
                            rejected.push(cmd.clone());
                        }
                    }
                    if !rejected.is_empty() {
                        tracing::error!(
                            "{}",
                            render_rejected_commands(&self.config_path, &rejected)
                        );
                    }
                    summary = Some((format, cmds.len() - rejected.len(), cmds.len()));
                }
                Err(doc_errors) => {
                    tracing::error!("{}", render_config_errors(&self.config_path, &doc_errors));
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // A missing file is the normal first boot — worth a
                // note (it also exposes which path was resolved), not
                // an error.
                tracing::info!(
                    "no startup config at {}; starting unconfigured",
                    self.config_path.display()
                );
            }
            Err(e) => {
                tracing::error!(
                    "startup config {} unreadable: {}",
                    self.config_path.display(),
                    e
                );
            }
        }
        // Whether the file gave the candidate anything. With no file,
        // or with none of its lines taken, what is committed is what the
        // candidate already held: a session's edits, on `load`.
        let from_file = summary.as_ref().is_some_and(|(_, applied, _)| *applied > 0);
        // A validation failure (mandatory / `ext:non-empty`, or a leaf
        // value failing `config::check`) rejects the whole startup commit —
        // nothing is dispatched. Log it loudly so a config file the
        // operator hand-edited into an invalid state (e.g. a bare
        // `router isis afi-safi ipv4`) is diagnosable, rather than the
        // daemon silently coming up with no config.
        if let Err(e) = self.commit_startup_config(from_file) {
            tracing::error!(
                "startup config {} rejected by commit validation: {}",
                self.config_path.display(),
                e
            );
            // The file's lines stay in the candidate, for a session to
            // complete and commit, or an apply to: see `deploy`.
            self.store.refused_load.set(true);
        }
        // Gated after the commit so `system tracing config startup` set in
        // this very startup file counts (commit_config applied it above).
        if let Some((format, applied, total)) = summary
            && super::tracing::startup()
        {
            tracing::info!(
                "startup config {} ({:?} format): applied {} of {} commands",
                self.config_path.display(),
                format,
                applied,
                total
            );
        }
    }

    /// Write the running config to [`Self::config_path`] — the file
    /// named by `--config-file`, or the resolved default when the flag
    /// is absent. Returns the path written on success.
    ///
    /// Two properties the previous one-liner lacked:
    ///
    /// * **No panic.** `save` is an operator command, and the write can
    ///   fail for ordinary reasons — a read-only filesystem, a missing
    ///   parent directory, a `--config-file` the daemon's uid can't
    ///   write. The old `expect` took the whole daemon down (and the
    ///   config-loop panic cascaded into the vty server's
    ///   `rx.await.unwrap()`), so a mistyped path cost the operator the
    ///   router. The error now travels back to the caller as command
    ///   output instead.
    /// * **Atomic replace.** Serialize into a sibling temp file and
    ///   `rename` it into place, so a failure part-way through (ENOSPC,
    ///   a crash) leaves the previous config intact rather than a
    ///   truncated file the next boot would half-load. The temp file
    ///   must be a sibling: `rename(2)` is only atomic within one
    ///   filesystem.
    ///
    /// Replacing rather than rewriting in place means the save needs
    /// write permission on the *directory*, and the config file comes
    /// back owned by the daemon's uid — visible only when the daemon
    /// doesn't already own the file it saves. The file's mode is carried
    /// over explicitly (below) so that part of the in-place behavior is
    /// preserved.
    ///
    /// The serialization is [`Self::config_format`] — the format the
    /// file was loaded in — so the round trip preserves the operator's
    /// choice instead of rewriting every config file as CLI. The bare
    /// `save` command lands here; `save { cli | formal | json | yaml }`
    /// goes through [`Self::save_config_as`] to convert the file.
    pub fn save_config(&self) -> std::io::Result<&Path> {
        // Copy the format out before the call: `save_config_as` takes
        // `config_format` mutably on success, and a live `Ref` held
        // across the call would make that a `BorrowMutError` panic.
        let format = *self.config_format.borrow();
        self.save_config_as(format)
    }

    /// Write the running config in `format`, and on success adopt it as
    /// [`Self::config_format`] so later bare `save`s keep the operator's
    /// new choice. Adopted only on success: while the write is failing
    /// the file on disk is still in its old format, and the remembered
    /// format is supposed to describe that file.
    pub fn save_config_as(&self, format: ConfigFormat) -> std::io::Result<&Path> {
        let output = self.serialize_running(format);

        let mut tmp = self.config_path.clone().into_os_string();
        tmp.push(".tmp");
        let tmp = PathBuf::from(tmp);

        let write = std::fs::write(&tmp, output).and_then(|()| {
            // `fs::write` on the existing file used to keep its mode;
            // a fresh temp file gets 0666 & !umask instead, which would
            // silently widen a config the operator had locked down. Carry
            // the current mode over before the rename. A missing target
            // (first save) just keeps the default.
            if let Ok(meta) = std::fs::metadata(&self.config_path) {
                std::fs::set_permissions(&tmp, meta.permissions())?;
            }
            std::fs::rename(&tmp, &self.config_path)
        });

        match write {
            Ok(()) => {
                *self.config_format.borrow_mut() = format;
                Ok(&self.config_path)
            }
            Err(e) => {
                // Don't leave the half-written sibling behind for the
                // operator to trip over on the next `ls`.
                let _ = std::fs::remove_file(&tmp);
                Err(e)
            }
        }
    }

    /// Render the running config in `format`, as a document
    /// [`Self::load_config`] can read back — the four serializations are
    /// exactly the four `config_format_type` sniffs. `SetDelete` uses
    /// `Config::formal` (the `set`-prefixed spelling `show
    /// running-config formal` also prints), not the bare `Config::list`:
    /// a file of bare command bodies sniffs as YAML — no `{`, no
    /// trailing `;`, no `set` — and would be unreadable on the next
    /// boot.
    fn serialize_running(&self, format: ConfigFormat) -> String {
        let running = self.store.running.borrow().clone();
        // A copy of CONFIG_DB is not this daemon's to save: SONiC keeps
        // it (`config save`), and it is copied in again at start.
        let running = if self.sonic_mirrored() && running.lookup(&"sonic".to_string()).is_some() {
            let without = carbon_copy(&running, None);
            without.configs.borrow_mut().retain(|c| c.name != "sonic");
            without
        } else {
            running
        };
        let mut output = String::new();
        match format {
            ConfigFormat::Cli => running.format(&mut output),
            ConfigFormat::Yaml => running.yaml(&mut output),
            ConfigFormat::Json => {
                let mut compact = String::new();
                running.json(&mut compact);
                output = prettify_json(compact);
            }
            ConfigFormat::SetDelete => running.formal(&mut output),
        }
        output
    }

    /// The configuration of commit `n` of the history, as a tree of its
    /// own for the caller to keep or to read.
    ///
    /// Commit 0 is the running config, and is copied from it. That holds
    /// with nothing in the history too, where the running config is the
    /// empty one the daemon started with: `rollback 0` is `discard`
    /// whatever was committed.
    ///
    /// An earlier commit is built from the lines the history keeps: each
    /// is read against the schema and set on a new root, as a commit
    /// reads the lines it dispatches ([`Self::paths`]). Nothing a session
    /// holds is touched for it. It was built on the session's candidate,
    /// set aside meanwhile, with each line run as a typed command; that
    /// matched every word against the tree built so far, which on a
    /// configuration of thousands of lines took the config task seconds.
    /// The lines are read where they are kept, not copied.
    pub fn history_tree(&self, n: usize) -> Result<Rc<Config>, String> {
        if n == 0 {
            return Ok(carbon_copy(&self.store.running.borrow(), None));
        }
        let root = Rc::new(Config::new("".to_string(), None));
        // The copy of CONFIG_DB is no part of a commit to go back to:
        // an earlier commit is the configuration made here as it was
        // then, with `sonic` as CONFIG_DB has it now.
        let mirror = self.sonic_mirrored();
        let built = self.history.with_config(n, |config| {
            let then = config
                .lines()
                .filter(|line| !(mirror && (*line == "sonic" || line.starts_with("sonic "))));
            for line in then {
                match self.paths(line.to_string()) {
                    Some(paths) => set(paths, root.clone()),
                    // The line was committed by this process, under this
                    // schema.
                    None => return Err(format!("% Commit {n} cannot be loaded: {line}\n")),
                }
            }
            Ok(())
        });
        match built {
            Some(Ok(())) => {
                if mirror {
                    let name = "sonic".to_string();
                    let sonic = self.store.running.borrow().lookup(&name);
                    super::configs::replace_child(&root, &name, sonic.as_ref());
                }
                Ok(root)
            }
            Some(Err(refused)) => Err(refused),
            None => Err(match self.history.len() {
                0 => format!("% No commit {n}: nothing has been committed\n"),
                1 => format!("% No commit {n}: only commit 0 is kept\n"),
                len => format!("% No commit {n}: commits 0 to {} are kept\n", len - 1),
            }),
        }
    }

    pub fn clear(&self, paths: &[CommandPath]) {
        for tx in self.cm_clients.borrow().values() {
            tx.send(ConfigRequest::new(paths.to_vec(), ConfigOp::Clear))
                .unwrap();
        }
    }

    /// Run `input` as [`Self::execute`] does if it is a `set` or a
    /// `delete`. `None` is any other command, which is not run.
    fn execute_edit(&self, mode: &Mode, input: &str) -> Option<ExecCode> {
        let candidate = self.store.candidate.borrow().clone();
        let (code, _comps, state) = parse(
            &moved::delete_command(input),
            mode.entry.clone(),
            Some(candidate.clone()),
            State::new(),
        );
        if code != ExecCode::Success {
            return Some(code);
        }
        // The first word, as the parser completed it: `del` is one too.
        match state.paths.first().map(|p| p.name.as_str()) {
            Some("set" | "delete") => edit_candidate(&state, candidate),
            _ => None,
        }
    }

    pub fn execute(&self, mode: &Mode, input: &str) -> (ExecCode, String, Vec<CommandPath>) {
        let state = State::new();

        let candidate = self.store.candidate.borrow().clone();
        let (code, _comps, state) = parse(
            &moved::delete_command(input),
            mode.entry.clone(),
            Some(candidate.clone()),
            state,
        );

        if code != ExecCode::Success {
            return (code, String::new(), state.paths);
        }

        if let Some(code) = edit_candidate(&state, candidate) {
            return (code, String::new(), state.paths);
        }

        // Handle "clear"
        if state.clear {
            self.clear(&state.paths);
            return (ExecCode::Show, String::new(), state.paths);
        }

        // `monitor …` runs on its own stream (the Monitor RPC), not as a
        // show: the client takes the paths and asks for it.
        let paths = path_try_trim("run", state.paths.clone());
        if paths.first().is_some_and(|p| p.name == "monitor") {
            return (ExecCode::Monitor, String::new(), paths);
        }

        // Lookup command.
        let path = paths_str(&state.paths);
        if let Some(f) = mode.fmap.get(&path) {
            let (code, input) = f(self);
            return (code, input, state.paths);
        }
        // A command that carries values is installed under its path
        // without them, and its handler is given them.
        if !mode.amap.is_empty() {
            let (path, args) = path_from_command(&state.paths);
            if let Some(f) = mode.amap.get(&path) {
                let (code, output) = f(self, args);
                return (code, output, state.paths);
            }
        }

        // Handle "show"
        if state.show && state.paths.len() > 1 {
            let paths = path_try_trim("run", state.paths.clone());
            (ExecCode::RedirectShow, input.to_string(), paths)
        } else {
            (code, String::new(), state.paths)
        }
    }

    pub async fn comps_dynamic(&self, dynamic: String) -> Vec<String> {
        // Parse dynamic.
        let dynamics: Vec<&str> = dynamic.as_str().split(':').collect();

        if dynamics.len() != 2 {
            return Vec::new();
        }
        let Some(proto) = dynamics.first() else {
            return Vec::new();
        };
        // The one completion the manager answers itself: the revisions
        // of the commits kept, for `rollback revision`.
        if dynamic == "config:revision" {
            return self.history.revisions();
        }
        // The second half names which completion the protocol should
        // answer (`interface`, `vrf`, `neighbor`, …). Carry it as a
        // single synthetic path segment so the handler can dispatch —
        // `ConfigOp::Completion` otherwise has no payload.
        let handler = dynamics[1];
        // Clone the channel out of the RefCell borrow so the Ref is dropped
        // before we await — otherwise clippy::await_holding_refcell_ref flags
        // a potential deadlock if the borrowed value is touched elsewhere.
        let tx = self.cm_clients.borrow().get(&proto.to_string()).cloned();
        if let Some(tx) = tx {
            let (comp_tx, comp_rx) = oneshot::channel();
            let req = ConfigRequest {
                paths: vec![CommandPath {
                    name: handler.to_string(),
                    ..Default::default()
                }],
                op: ConfigOp::Completion,
                resp: Some(comp_tx),
            };
            let _ = tx.send(req);
            comp_rx.await.unwrap_or_default()
        } else {
            Vec::new()
        }
    }

    pub async fn completion(
        &self,
        mode: &Mode,
        input: &str,
        interactive: bool,
    ) -> (ExecCode, Vec<Completion>) {
        let mut state = State::new();
        if interactive {
            let mut dynamics = HashSet::new();
            collect_dynamics(&mode.entry, &mut dynamics);
            for dynamic in dynamics {
                let comps = self.comps_dynamic(dynamic.clone()).await;
                state.dynamic.insert(dynamic, comps);
            }
        }
        let (code, comps, _state) = parse(
            input,
            mode.entry.clone(),
            Some(self.store.candidate.borrow().clone()),
            state,
        );
        (code, comps)
    }

    /// The running-config `system hostname` value, or `None` when
    /// unconfigured. Every Execute reply carries this so the vty
    /// shell's prompt tracks the configured name (see
    /// `ExecuteResponse::hostname`).
    pub(super) fn running_hostname(&self) -> Option<String> {
        hostname_from_config(&self.store.running.borrow())
    }

    /// The running config and the candidate as a commit diffs them: one
    /// line for each thing set, [`Config::list`]. A commit dispatches
    /// the lines that differ, so these two are also what says whether
    /// there is anything to commit ([`Self::has_uncommitted`]).
    fn renderings(&self) -> (String, String) {
        let (mut running, mut candidate) = (String::new(), String::new());
        self.store.running.borrow().list(&mut running);
        self.store.candidate.borrow().list(&mut candidate);
        (running, candidate)
    }

    /// Whether the candidate holds edits that are not committed: whether
    /// a commit would dispatch anything.
    ///
    /// Every apply asks, nearly always of a candidate that is the
    /// running config's own copy. That much is seen without rendering
    /// either tree ([`Config::same_as`]); only trees that differ are
    /// rendered, and the renderings decide.
    fn has_uncommitted(&self) -> bool {
        if self
            .store
            .running
            .borrow()
            .same_as(&self.store.candidate.borrow())
        {
            return false;
        }
        let (running, candidate) = self.renderings();
        running != candidate
    }

    /// Apply a streamed-in config document (`vtyctl apply`): run its
    /// lines and commit them, all or none.
    ///
    /// An apply commits **only its own lines**. There is one candidate,
    /// and configure-mode sessions edit it in place, so applying onto it
    /// committed whatever an operator had typed and not yet committed —
    /// and, when the apply was refused, the `discard` that cleaned up
    /// after it threw those edits away. Either is wrong for a writer the
    /// operator did not start: a config daemon applying its own batch
    /// (bgpcfgd on SONiC does, whenever CONFIG_DB changes) published a
    /// half-typed change.
    ///
    /// So when the candidate holds uncommitted edits it is set aside and
    /// the document is applied to a copy of the running config. That
    /// copy is what is committed. The edits are then put back as an edit
    /// of the *new* running config: what the commit changed in the
    /// running config is changed in them too ([`super::rebase`], which
    /// also says what becomes of an edit the commit meets). Put back as
    /// they were, the operator's next `commit` would diff a stale
    /// candidate against the running config and undo the apply. The
    /// same is done when the apply is refused: its own `commit` line may
    /// have changed the running config before the line that was refused.
    ///
    /// The document is run once, on the apply's own candidate. A line of
    /// it that is not a `set` or a `delete` (`commit`, `discard`,
    /// `clear …`) acts there and on the running config, never on the
    /// edits.
    ///
    /// A whole-config document (CLI brace, JSON, YAML) replaces the
    /// configuration, so nothing of an edit can be kept next to it: the
    /// candidate becomes the new running config. It replaces the
    /// configuration made here: the copy of CONFIG_DB under `sonic`
    /// stays as it is running, as it does over a `rollback`
    /// ([`Self::history_tree`]).
    ///
    /// One candidate that differs from the running config is not an
    /// edit: a startup config whose commit was refused
    /// ([`ConfigStore::refused_load`]). Nobody typed it, so it is not
    /// set aside. The document runs on it as on any candidate, and so
    /// either completes it and brings the startup config up, or is
    /// refused with it, which drops it.
    fn deploy(&self, config: &str) -> DeployResponse {
        let mode = self.modes.get("configure").unwrap();

        // A document with no line in it applies nothing. Its format
        // cannot be told, and read as the YAML it would default to, it
        // is a whole config with nothing in it: every line of the
        // running config would be deleted.
        if first_meaningful_line(config).is_none() {
            return DeployResponse {
                apply_code: ApplyCode::Applied,
                exec_code: ExecCode::Success,
                cmd: String::new(),
            };
        }

        // CONFIG_DB, to be copied into the `sonic` subtree. Without the
        // subtree the document is read as any other, and refused as one.
        if self.sonic_mirrored() {
            // The document that was copied last, again: the subtree is
            // what it came to, and it is not read a second time.
            let seen = document_mark(config);
            if self.config_db_seen.get() == Some(seen) {
                return DeployResponse {
                    apply_code: ApplyCode::Applied,
                    exec_code: ExecCode::Success,
                    cmd: String::new(),
                };
            }
            if let Some(tables) = super::configdb::document(config) {
                let reply = self.import_config_db(&tables);
                if reply.apply_code == ApplyCode::Applied {
                    self.config_db_seen.set(Some(seen));
                }
                return reply;
            }
        }

        let (format_type, cmds) = match self.config_to_commands(config) {
            Ok(parsed) => parsed,
            Err(doc_errors) => {
                // No filename here (the config was streamed in via
                // `vtyctl apply`), so each error carries its own
                // `line N:` prefix when the format preserved it.
                return DeployResponse {
                    apply_code: ApplyCode::ParseError,
                    exec_code: ExecCode::Nomatch,
                    cmd: doc_errors
                        .iter()
                        .map(DocError::to_string)
                        .collect::<Vec<_>>()
                        .join("; "),
                };
            }
        };

        // The interactive sessions' edits, set aside for the duration
        // with the running config they are an edit of. `None` when there
        // are none, which is every apply on a box nobody is configuring
        // by hand: it then runs on the candidate as it always did, with
        // no copy and nothing to put back.
        let edits = self.set_aside_edits();
        // The apply's own candidate. For `set`/`delete` lines it is the
        // running config, which they change: a copy of it when the
        // candidate holds the edits, and with no edits the candidate as
        // it is. A whole-config document starts from nothing.
        if format_type != ConfigFormat::SetDelete {
            self.store.candidate_clear();
            // Nothing but the copy of CONFIG_DB, which is no part of a
            // document: `save` leaves it out, so a document that is all
            // of the configuration made here does not have it. Started
            // from nothing, every such document would be a commit that
            // deletes `sonic`, and be refused for it.
            self.sonic_carried_over();
        } else if edits.is_some() {
            self.store.discard();
        }
        // Leave the candidate with what the apply found in it: the
        // edits, on the running config as it is now, or with no edits
        // the running config.
        let put_back = |edits| self.put_back(edits);

        for cmd in cmds.iter() {
            let (code, _output, _paths) = self.execute(mode, cmd);
            if code != ExecCode::Show {
                put_back(edits);
                return DeployResponse {
                    apply_code: ApplyCode::ParseError,
                    exec_code: code,
                    cmd: cmd.clone(),
                };
            }
        }
        // Commit validation (mandatory / `ext:non-empty`, the
        // `config::check` leaf values, and the `config::label_check`
        // MPLS label checks) runs inside `commit_config` and returns
        // Err *before* any dispatch. Surface it instead of swallowing
        // it, and drop the rejected lines so they don't linger into the
        // next apply.
        if let Err(e) = self.commit_config() {
            put_back(edits);
            return DeployResponse {
                apply_code: ApplyCode::MissingMandatory,
                exec_code: ExecCode::Success,
                cmd: e.to_string(),
            };
        }

        // The candidate is what was committed. The edits go back on it
        // after `set`/`delete` lines; a whole-config document replaced
        // the configuration and them with it.
        if format_type == ConfigFormat::SetDelete && edits.is_some() {
            put_back(edits);
        }

        DeployResponse {
            apply_code: ApplyCode::Applied,
            exec_code: ExecCode::Success,
            cmd: String::new(),
        }
    }

    /// Give the candidate the `sonic` subtree as it is running, on a
    /// daemon where that subtree is a copy of CONFIG_DB: for a candidate
    /// built from something that does not have the copy, and is not
    /// meant to change it.
    fn sonic_carried_over(&self) {
        if !self.sonic_mirrored() {
            return;
        }
        let name = "sonic".to_string();
        let sonic = self.store.running.borrow().lookup(&name);
        super::configs::replace_child(&self.store.candidate.borrow(), &name, sonic.as_ref());
    }

    /// What the candidate's `sonic` subtree changes in CONFIG_DB: a JSON
    /// Patch on `config_db.json` from the tables the running subtree
    /// stands for to those the candidate's does (`config::configdb`).
    ///
    /// `Err` is why there is no such patch, for the operator: CONFIG_DB
    /// has not been copied here yet, or the candidate changes something
    /// under `sonic` that CONFIG_DB has no form for. Applied, a patch
    /// made all the same would do something else than the candidate
    /// says.
    pub fn config_db_patch(&self) -> Result<Vec<serde_json::Value>, String> {
        let mode = self.modes.get("configure").expect("configure mode");
        let Some(schema) = super::sonic::grafted(&mode.entry) else {
            return Err(
                "% No SONiC models are loaded (start with `--feature sonic`)\n".to_string(),
            );
        };
        let left_out = self.config_db_left_out.borrow();
        let Some(left_out) = left_out.as_ref() else {
            return Err(CONFIG_DB_NOT_COPIED.to_string());
        };
        let name = "sonic".to_string();
        let export =
            |config: &Rc<Config>| super::configdb::export(&schema, config.lookup(&name).as_ref());
        let running = export(&self.store.running.borrow());
        let candidate = export(&self.store.candidate.borrow());

        // What the tables do not say is not in a patch of them. The copy
        // of CONFIG_DB has none of it, so any of it is a pending edit.
        let unplaced = |lines: &[String], other: &[String], verb: &str| -> Vec<String> {
            lines
                .iter()
                .filter(|line| !other.contains(line))
                .map(|line| format!("%   {verb} {line}\n"))
                .collect()
        };
        let mut changed = unplaced(&candidate.unplaced, &running.unplaced, "set");
        changed.extend(unplaced(&running.unplaced, &candidate.unplaced, "delete"));
        if !changed.is_empty() {
            return Err(format!(
                "% CONFIG_DB has no form for what these lines say, so it cannot be changed \
                 to it:\n{}% Complete or `delete` them\n",
                changed.concat()
            ));
        }
        Ok(super::configdb::patch(
            &running.tables,
            &candidate.tables,
            left_out,
        ))
    }

    /// Note what the running `sonic` subtree does not have of
    /// `config_db`, the tables just copied: a patch is made knowing it
    /// ([`Self::config_db_patch`]).
    ///
    /// A commit that writes CONFIG_DB does not change the note. It can
    /// give the subtree a row that is noted here (a row with a fixed
    /// key, of which the copy could read no field), and the note is then
    /// one row too careful until the next copy: the table is not removed
    /// with what the subtree takes for its last row.
    fn config_db_copied(
        &self,
        schema: &Rc<Entry>,
        config_db: &serde_json::Map<String, serde_json::Value>,
    ) {
        let sonic = self.store.running.borrow().lookup(&"sonic".to_string());
        let mirrored = super::configdb::export(schema, sonic.as_ref());
        self.config_db_left_out
            .replace(Some(super::configdb::left_out(config_db, &mirrored.tables)));
    }

    /// Whether this daemon has a `sonic` subtree that is a copy of
    /// CONFIG_DB ([`Self::sonic_mirror`]). Everything that treats
    /// `sonic` differently from the rest of the configuration asks this
    /// first, so that without the subtree the daemon does exactly what
    /// it did before there was one.
    fn sonic_mirrored(&self) -> bool {
        self.sonic_mirror.get()
    }

    /// What this command needs written to CONFIG_DB before it runs: the
    /// patch, when it is a `commit` typed in a session and the candidate
    /// changes `sonic`.
    ///
    /// CONFIG_DB is not changed for a commit that will not be made, so
    /// everything that refuses the commit refuses it here, before the
    /// writer is asked: that there is no patch of the change
    /// ([`Self::config_db_patch`]), and every check of
    /// [`Self::commit_config`] itself, on the candidate as it will be
    /// committed.
    ///
    /// While a commit waits for the writer, a line that would change the
    /// candidate is refused as well. The commit is made of the candidate
    /// when the writer has answered, with `sonic` open to it because
    /// CONFIG_DB has the change: an edit of `sonic` typed meanwhile
    /// would be running here and never be in CONFIG_DB. A copy of
    /// CONFIG_DB and an apply are not held. They set the candidate aside
    /// and put it back as an edit of what they committed
    /// ([`Self::put_back`]), and neither commits a change of `sonic`
    /// that is not CONFIG_DB's.
    fn config_db_write_for(&self, mode_name: &str, input: &str) -> ConfigDbWrite {
        if mode_name != "configure" || !self.sonic_mirrored() {
            return ConfigDbWrite::No;
        }
        let Some(mode) = self.modes.get(mode_name) else {
            return ConfigDbWrite::No;
        };
        // Read as `execute` reads it, against the candidate: a `delete`
        // is matched with what is configured, and read against nothing
        // it is no command at all.
        let candidate = self.store.candidate.borrow().clone();
        let (code, _comps, state) = parse(input, mode.entry.clone(), Some(candidate), State::new());
        if code != ExecCode::Success {
            return ConfigDbWrite::No;
        }
        let first = state.paths.first().map(|path| path.name.as_str());
        if self.config_db_writing.get() {
            return match first {
                Some("commit") => ConfigDbWrite::Refused(COMMIT_IS_WAITING.to_string()),
                Some(word) if CANDIDATE_READERS.contains(&word) => ConfigDbWrite::No,
                _ => ConfigDbWrite::Refused(CANDIDATE_IS_HELD.to_string()),
            };
        }
        if paths_str(&state.paths) != "/commit" {
            return ConfigDbWrite::No;
        }
        // Nothing of `sonic` is pending, as nearly always: seen without
        // rendering either subtree.
        let name = "sonic".to_string();
        let running = self.store.running.borrow().lookup(&name);
        let candidate = self.store.candidate.borrow().lookup(&name);
        let pending = match (&running, &candidate) {
            (None, None) => false,
            (Some(running), Some(candidate)) => !running.same_as(candidate),
            _ => true,
        };
        if !pending {
            return ConfigDbWrite::No;
        }
        let patch = match self.config_db_patch() {
            Ok(patch) if patch.is_empty() => return ConfigDbWrite::No,
            Ok(patch) => patch,
            Err(why) => return ConfigDbWrite::Refused(why),
        };
        // The commit as it is made when the writer has answered.
        if let Err(why) = self.commit_check() {
            return ConfigDbWrite::Refused(why.to_string());
        }
        match serde_json::to_string(&patch) {
            Ok(patch) => ConfigDbWrite::Patch(patch),
            Err(why) => ConfigDbWrite::Refused(format!("% {why}\n")),
        }
    }

    /// Make the commit the writer of CONFIG_DB has answered for. It is
    /// of whatever is pending now: the change of `sonic`, if the copy of
    /// CONFIG_DB has not brought it already, and the rest. No session
    /// has edited the candidate since the patch was made
    /// ([`Self::config_db_write_for`]).
    ///
    /// The checks of the commit passed before the writer was asked. One
    /// can still fail now, when another writer has committed meanwhile
    /// what this commit cannot be beside. CONFIG_DB has the change by
    /// then, and the refusal says so.
    ///
    /// `Err` is what `commit` prints when it is not made, as its handler
    /// has it; made, it prints nothing.
    fn commit_written(&self) -> Result<(), String> {
        let made = self
            .commit_as(false, false, SonicChange::Written, false)
            .map_err(|why| refused_after_config_db(&why.to_string()));
        if made.is_ok() {
            // The subtree is what was written now, not what the last
            // document copied came to.
            self.config_db_seen.set(None);
        }
        made
    }

    /// The interactive sessions' uncommitted edits, with the running
    /// config they are an edit of, for a commit that is not theirs to
    /// be made without them. `None` when there are none.
    pub(super) fn set_aside_edits(&self) -> Option<(Rc<Config>, Rc<Config>)> {
        (!self.store.refused_load.get() && self.has_uncommitted()).then(|| {
            (
                self.store.candidate.borrow().clone(),
                self.store.running.borrow().clone(),
            )
        })
    }

    /// Leave the candidate with what [`Self::set_aside_edits`] found in
    /// it: the edits, on the running config as it is now, or with no
    /// edits the running config.
    pub(super) fn put_back(&self, edits: Option<(Rc<Config>, Rc<Config>)>) {
        match edits {
            Some((edits, base)) => {
                let running = self.store.running.borrow().clone();
                // The same tree: nothing was committed.
                if !Rc::ptr_eq(&base, &running) {
                    super::rebase::rebase(&base, &running, &edits, |line| {
                        self.paths(line.to_string())
                    });
                }
                self.store.candidate.replace(edits);
            }
            None => self.store.discard(),
        }
    }

    /// Make the `sonic` subtree a copy of CONFIG_DB (`config::configdb`).
    ///
    /// The running subtree is replaced whole: what CONFIG_DB no longer
    /// has is gone from it. Nothing else of the configuration is
    /// touched. What of CONFIG_DB cannot be copied is logged and left
    /// out; the import is refused only on a device with no SONiC models.
    ///
    /// A copy is not a commit, and is not made as one. A commit is of
    /// the candidate and is held to everything a configuration made
    /// here is held to: made that way, a copy was refused whenever what
    /// is running would not be committed again (a startup config is let
    /// off checks that a commit is not), and the subtree was never
    /// filled. Nor is there anything to check or to apply: CONFIG_DB is
    /// what the device is configured with, and no task of this daemon
    /// reads `sonic`. So the subtree is put in the running config
    /// directly, the subscribers of the running configuration are told
    /// what changed in it, and the candidate follows: what it holds,
    /// uncommitted edits or a startup config that was refused
    /// ([`ConfigStore::refused_load`]), becomes an edit of the new
    /// running config, as over an apply ([`Self::put_back`]).
    pub(super) fn import_config_db(
        &self,
        tables: &serde_json::Map<String, serde_json::Value>,
    ) -> DeployResponse {
        let mode = self.modes.get("configure").unwrap();
        let Some(sonic) = super::sonic::grafted(&mode.entry) else {
            return DeployResponse {
                apply_code: ApplyCode::ParseError,
                exec_code: ExecCode::Nomatch,
                cmd: "CONFIG_DB: no SONiC models are loaded (start with `--feature sonic`)"
                    .to_string(),
            };
        };
        let translation = super::configdb::translate(&sonic, tables, |line| {
            self.paths(line.to_string()).is_some()
        });
        let mut problems = translation.problems;

        // The subtree CONFIG_DB translates to, built on a root of its
        // own: each line is read against the schema and set, as an
        // earlier commit is rebuilt (`Self::history_tree`). Run as typed
        // commands on the candidate, each line was also matched against
        // everything configured so far, and a copy of ten thousand lines
        // took the config task more than a second.
        let root = Rc::new(Config::new("".to_string(), None));
        for line in translation.lines.iter() {
            let body = line.strip_prefix("set ").unwrap_or(line);
            match self.paths(body.to_string()) {
                Some(paths) => set(paths, root.clone()),
                None => problems.push(format!("not taken by the model: {line}")),
            }
        }
        let name = "sonic".to_string();
        let copy = root.lookup(&name);
        let left_out = problems.len();
        // A row the model calls incomplete is copied all the same, and
        // said with what was not.
        root.validate(&mut problems);
        for problem in self.config_db_said_anew(problems) {
            tracing::warn!("config-db: {problem}");
        }
        let report = |changed: bool| {
            tracing::info!(
                tables = translation.tables,
                rows = translation.rows,
                lines = translation.lines.len(),
                left_out,
                unmodelled_tables = translation.unmodelled.len(),
                changed,
                "config-db: imported"
            );
        };
        let applied = DeployResponse {
            apply_code: ApplyCode::Applied,
            exec_code: ExecCode::Success,
            cmd: String::new(),
        };

        // What is running is that already: nothing to change, and no
        // need to render the two subtrees to find that out.
        let before = self.store.running.borrow().clone();
        let was = before.lookup(&name);
        let same = match (&was, &copy) {
            (None, None) => true,
            (Some(was), Some(copy)) => was.same_as(copy),
            _ => false,
        };
        if same {
            report(false);
            self.config_db_copied(&sonic, tables);
            return applied;
        }

        // What the candidate holds besides the running config, asked
        // while the two can still be told apart.
        let refused_load = self.store.refused_load.get();
        let edits = self
            .has_uncommitted()
            .then(|| (self.store.candidate.borrow().clone(), before.clone()));
        let changes = self.sonic_changes(was.as_ref(), copy.as_ref());

        // The running config with the subtree replaced: a tree of its
        // own, since the one that is running is what the candidate's
        // edits are an edit of until they are put back.
        let after = carbon_copy(&before, None);
        super::configs::replace_child(&after, &name, copy.as_ref());
        self.store.running.replace(after);
        match edits {
            // Left without the copy, the commit of what the candidate
            // holds would be one that deletes `sonic`. A startup config
            // that was refused is still one.
            Some(edits) => {
                self.put_back(Some(edits));
                self.store.refused_load.set(refused_load);
            }
            // Nothing but the running config: the same replacement.
            None => {
                let candidate = self.store.candidate.borrow().clone();
                super::configs::replace_child(&candidate, &name, copy.as_ref());
            }
        }
        self.dispatch_config_subscribers(&changes);
        report(true);
        self.config_db_copied(&sonic, tables);
        applied
    }

    /// Of what a copy of CONFIG_DB has to say (`said`), what the copy
    /// before it did not say: the same CONFIG_DB has the same faults at
    /// every copy, and a process that copies it on a timer would have
    /// them logged on a timer.
    fn config_db_said_anew(&self, said: Vec<String>) -> Vec<String> {
        let before = self.config_db_said.replace(said.clone());
        said.into_iter()
            .filter(|problem| !before.contains(problem))
            .collect()
    }

    /// What turns the subtree `was` into `is`, as the changes of a
    /// commit are told to the subscribers of the running configuration
    /// ([`Self::dispatch_config_subscribers`]): one for each line that
    /// differs. With no subscriber there is nobody to tell, and the
    /// subtrees are not rendered for it.
    fn sonic_changes(
        &self,
        was: Option<&Rc<Config>>,
        is: Option<&Rc<Config>>,
    ) -> Vec<config_pb::Change> {
        if self.config_subscribers.borrow().is_empty() {
            return Vec::new();
        }
        let lines = |subtree: Option<&Rc<Config>>| {
            let mut lines = String::new();
            if let Some(subtree) = subtree {
                subtree.list(&mut lines);
            }
            lines
        };
        let (was, is) = (lines(was), lines(is));
        let mut changes = Vec::new();
        for change in TextDiff::from_lines(&was, &is).iter_all_changes() {
            let op = match change.tag() {
                similar::ChangeTag::Delete => config_pb::Op::Delete,
                similar::ChangeTag::Insert => config_pb::Op::Set,
                similar::ChangeTag::Equal => continue,
            };
            if let Some(paths) = self.paths(change.value().trim_end().to_string()) {
                changes.push(config_pb::Change {
                    op: op as i32,
                    path: paths.iter().map(|p| p.name.clone()).collect(),
                });
            }
        }
        changes
    }

    pub async fn process_message(&mut self, m: Message) {
        match m {
            Message::Execute(req) => {
                let mut resp = ExecuteResponse::new();
                // A commit that changes `sonic` changes CONFIG_DB first,
                // through the writer on the device, and is made here
                // when that is done. It is parked meanwhile and this
                // task goes on with its queue: SONiC's updater itself
                // asks zebra-rs for its running config before it writes
                // anything, and would wait for a commit that waits for
                // it.
                match self.config_db_write_for(&req.mode, &req.input) {
                    ConfigDbWrite::No => {}
                    ConfigDbWrite::Refused(why) => {
                        resp.code = ExecCode::Show;
                        resp.output = why;
                        resp.hostname = self.running_hostname();
                        let _ = req.resp.send(resp);
                        return;
                    }
                    ConfigDbWrite::Patch(patch) => {
                        self.config_db_writing.set(true);
                        let hub = self.config_db_writer.clone();
                        let tx = self.tx.clone();
                        tokio::spawn(async move {
                            let outcome = hub.write(patch, CONFIG_DB_WRITE_TIMEOUT).await;
                            let _ = tx
                                .send(Message::ConfigDbWritten {
                                    request: req,
                                    outcome,
                                })
                                .await;
                        });
                        return;
                    }
                }
                match self.modes.get(&req.mode) {
                    Some(mode) => {
                        (resp.code, resp.output, resp.paths) = self.execute(mode, &req.input);
                    }
                    None => {
                        resp.code = ExecCode::Nomatch;
                    }
                }
                // Stamped after `execute` so a `commit` that changed
                // the hostname reports the just-promoted value.
                resp.hostname = self.running_hostname();
                let _ = req.resp.send(resp);
            }
            Message::ConfigDbWritten {
                request: req,
                outcome,
            } => {
                self.config_db_writing.set(false);
                let mut resp = ExecuteResponse::new();
                match (outcome, self.modes.get(&req.mode)) {
                    (Err(why), _) => {
                        resp.code = ExecCode::Show;
                        resp.output = config_db_refusal(&why);
                    }
                    // CONFIG_DB has the change, and the commit is made
                    // here. The line is `commit`, as it was when it was
                    // parked for the writer.
                    (Ok(()), Some(mode)) => {
                        resp.code = ExecCode::Show;
                        resp.output = self.commit_written().err().unwrap_or_default();
                        let candidate = self.store.candidate.borrow().clone();
                        let (_, _, state) = parse(
                            &req.input,
                            mode.entry.clone(),
                            Some(candidate),
                            State::new(),
                        );
                        resp.paths = state.paths;
                    }
                    (Ok(()), None) => resp.code = ExecCode::Nomatch,
                }
                resp.hostname = self.running_hostname();
                let _ = req.resp.send(resp);
            }
            Message::Completion(req) => {
                let mut resp = CompletionResponse::new();
                match self.modes.get(&req.mode) {
                    Some(mode) => {
                        (resp.code, resp.comps) =
                            self.completion(mode, &req.input, req.interactive).await;
                    }
                    None => {
                        resp.code = ExecCode::Nomatch;
                    }
                }
                let _ = req.resp.send(resp);
            }
            Message::Deploy(req) => {
                let resp = self.deploy(&req.config);
                let _ = req.resp.send(resp);
            }
            Message::DisplayTx(req) => {
                // `show task` is answered by the manager itself — it owns
                // the task registries (`protocol_tasks` plus the per-VRF
                // show channels), which no single daemon can see.
                if req.paths.iter().any(|p| p.name == "task") {
                    reply_static_show(req, self.show_task(), self.show_task_json());
                    return;
                }
                // `show version` is a build-time global owned by no
                // protocol daemon; the per-proto `show_proto` routing would
                // misfile it under `rib` (which has no handler), so the
                // manager answers it directly — honoring `-j` via the
                // second-phase `DisplayRequest.json`.
                if req.paths.iter().any(|p| p.name == "version") {
                    let v = crate::version::VersionInfo::current();
                    reply_static_show(req, v.format_version(), v.format_json());
                    return;
                }
                // `show commit history`: the history is the manager's. A
                // session has it from the exec-mode handler; this is what
                // `vtyctl show` and MCP get, `-j` included, and what
                // answers when there is no commit to list.
                if req
                    .paths
                    .iter()
                    .map(|p| p.name.as_str())
                    .collect::<Vec<_>>()
                    == ["show", "commit", "history"]
                {
                    reply_static_show(req, self.history.render(), self.history.render_json());
                    return;
                }
                // `show running-config [formal|json|yaml]` is owned by the
                // manager — the config store lives here, not in any
                // protocol daemon, so the per-proto routing below could
                // only produce the not-running fallback. Serving it here
                // gives `vtyctl show` (and MCP) the same view the
                // interactive vty shell gets from its exec-mode handler.
                if req.paths.iter().any(|p| p.name == "running-config") {
                    let running = || self.store.running.borrow();
                    let render_json = || {
                        let mut compact = String::new();
                        running().json(&mut compact);
                        super::commands::prettify_json(compact)
                    };
                    let text = if req.paths.iter().any(|p| p.name == "formal") {
                        let mut out = String::new();
                        running().formal(&mut out);
                        out
                    } else if req.paths.iter().any(|p| p.name == "yaml") {
                        let mut out = String::new();
                        running().yaml(&mut out);
                        out
                    } else if req.paths.iter().any(|p| p.name == "json") {
                        render_json()
                    } else {
                        let mut out = String::new();
                        running().format(&mut out);
                        out
                    };
                    let json = render_json();
                    reply_static_show(req, text, json);
                    return;
                }
                // `show candidate-config [formal|json|yaml]` — same story as
                // running-config above: the candidate store lives here, and
                // without this arm the request would fall through to the rib
                // task, which has no handler for it.
                if req.paths.iter().any(|p| p.name == "candidate-config") {
                    let candidate = || self.store.candidate.borrow();
                    let render_json = || {
                        let mut compact = String::new();
                        candidate().json(&mut compact);
                        super::commands::prettify_json(compact)
                    };
                    let text = if req.paths.iter().any(|p| p.name == "formal") {
                        let mut out = String::new();
                        candidate().formal(&mut out);
                        out
                    } else if req.paths.iter().any(|p| p.name == "yaml") {
                        let mut out = String::new();
                        candidate().yaml(&mut out);
                        out
                    } else if req.paths.iter().any(|p| p.name == "json") {
                        render_json()
                    } else {
                        let mut out = String::new();
                        candidate().format(&mut out);
                        out
                    };
                    let json = render_json();
                    reply_static_show(req, text, json);
                    return;
                }
                // Generic per-VRF instance redirect: `show <proto> vrf
                // <name> …` is rewritten to `show <proto> …` and routed
                // to the instance task's show channel when that instance
                // has registered one. If the name doesn't resolve to a
                // running instance, fall through to the global proto
                // channel with the original paths (which renders the
                // all-VRFs list / a not-running message).
                let mut paths_override = None;
                let mut tx_option = None;
                if let Some((vrf, rewritten)) = vrf_redirect_split(&req.paths) {
                    let key = format!("{}:vrf:{}", show_proto(&req.paths), vrf);
                    if let Some(tx) = self.show_vrf_clients.borrow().get(&key).cloned() {
                        tx_option = Some(tx);
                        paths_override = Some(rewritten);
                    }
                }
                if tx_option.is_none() {
                    tx_option = self
                        .show_clients
                        .borrow()
                        .get(show_proto(&req.paths))
                        .cloned();
                }

                if let Some(tx) = tx_option {
                    // Protocol is initialized, send the actual handler
                    let reply = DisplayTxResponse {
                        tx,
                        paths: paths_override,
                    };
                    let _ = req.resp.send(reply);
                } else {
                    // Protocol is not initialized, send a fallback handler that returns an error message
                    let (fallback_tx, fallback_rx) = mpsc::unbounded_channel();
                    let reply = DisplayTxResponse {
                        tx: fallback_tx,
                        paths: None,
                    };
                    let _ = req.resp.send(reply);

                    // Spawn a task to handle the fallback response
                    let paths = req.paths.clone();
                    tokio::spawn(async move {
                        let mut fallback_rx = fallback_rx;
                        if let Some(display_req) = fallback_rx.recv().await {
                            let error_msg =
                                format!("{} is not configured or running", show_proto_name(&paths));
                            let _ = display_req.resp.send(error_msg).await;
                        }
                    });
                }
            }
            Message::ClearTx(req) => {
                // Call clear on the config manager to broadcast to all cm_clients
                self.clear(&req.paths);
                let resp = ClearTxResponse {
                    result: 0,
                    output: String::new(),
                };
                let _ = req.resp.send(resp);
            }
            Message::SubscribeShowVrf { key, tx } => {
                self.show_vrf_clients.borrow_mut().insert(key, tx);
            }
            Message::UnsubscribeShowVrf { key } => {
                self.show_vrf_clients.borrow_mut().remove(&key);
            }
            Message::SubscribeShow { name, tx } => {
                self.show_clients.borrow_mut().insert(name, tx);
            }
            Message::UnsubscribeShow { name, tx } => {
                let mut clients = self.show_clients.borrow_mut();
                if let Some(current) = clients.get(&name)
                    && current.same_channel(&tx)
                {
                    clients.remove(&name);
                }
            }
            Message::ConfigSubscribe(req) => {
                let sub = ConfigSubscriber {
                    format: req.format,
                    path: req.path,
                    tx: req.tx,
                };
                // The snapshot goes into a fresh bounded channel, so
                // a failed send means the client is already gone —
                // don't register it.
                let snapshot = self.config_snapshot(&sub);
                if sub.tx.try_send(snapshot).is_ok() {
                    self.config_subscribers.borrow_mut().push(sub);
                }
            }
        }
    }

    /// Render `show task`: every spawned task with its protocol and VRF.
    /// Default-VRF tasks come from `protocol_tasks` (keyed by protocol);
    /// per-VRF tasks come from the `"<proto>:vrf:<name>"` keys that
    /// VRF-spawning daemons register via `SubscribeShowVrf`.
    /// `(protocol, vrf)` rows for `show task`: one per spawned protocol
    /// task plus one per registered `"<proto>:vrf:<name>"` show channel.
    /// Shared by the text and JSON renderers.
    fn task_rows(&self) -> Vec<(String, String)> {
        let mut rows: Vec<(String, String)> = self
            .protocol_tasks
            .borrow()
            .keys()
            .map(|proto| (proto.clone(), "default".to_string()))
            .collect();
        for key in self.show_vrf_clients.borrow().keys() {
            let parts: Vec<&str> = key.splitn(3, ':').collect();
            if parts.len() == 3 && parts[1] == "vrf" {
                rows.push((parts[0].to_string(), parts[2].to_string()));
            }
        }
        rows.sort();
        rows
    }

    fn show_task(&self) -> String {
        let mut buf = format!("{:<12}  {}\n", "Protocol", "VRF");
        for (proto, vrf) in self.task_rows() {
            buf.push_str(&format!("{proto:<12}  {vrf}\n"));
        }
        buf
    }

    fn show_task_json(&self) -> String {
        let tasks: Vec<_> = self
            .task_rows()
            .into_iter()
            .map(|(protocol, vrf)| serde_json::json!({ "protocol": protocol, "vrf": vrf }))
            .collect();
        serde_json::to_string_pretty(&tasks).unwrap_or_else(|e| format!("{{\"error\": \"{e}\"}}"))
    }

    fn handle_logging_config(&self, line: &str) {
        // Parse logging output configuration: "logging output stdout|syslog|file"
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 3 && parts[0] == "logging" && parts[1] == "output" {
            let output_type = parts[2];
            let _logging_output = match output_type {
                "stdout" => crate::rib::LoggingOutput::Stdout,
                "syslog" => crate::rib::LoggingOutput::Syslog,
                "file" => {
                    // For file output, we could extend to support custom paths
                    // For now, use default filename (implementation will find safe path)
                    crate::rib::LoggingOutput::File("zebra-rs.log".to_string())
                }
                _ => {
                    tracing::warn!("Unknown logging output type: {}", output_type);
                    return;
                }
            };

            // Note: Due to tracing-subscriber limitations, we can't reinitialize at runtime
            // This would require a restart to take effect — warn, so the
            // operator learns their committed change is not yet live.
            tracing::warn!(
                "Logging output configuration change detected: {} (restart required)",
                output_type
            );
        }
    }
}

/// Answer a manager-owned show command (`show task`, `show version`)
/// with a static `(text, json)` pair, picking the rendering from the
/// second-phase `DisplayRequest.json`. Mirrors the channel/spawn dance
/// the `DisplayTx` handler uses for protocol daemons, but the payload is
/// already computed so nothing is forwarded to a daemon.
fn reply_static_show(req: DisplayTxRequest, text: String, json: String) {
    let (tx, rx) = mpsc::unbounded_channel();
    let _ = req.resp.send(DisplayTxResponse { tx, paths: None });
    tokio::spawn(async move {
        let mut rx = rx;
        if let Some(display_req) = rx.recv().await {
            let output = if display_req.json { json } else { text };
            let _ = display_req.resp.send(output).await;
        }
    });
}

fn is_bgp(paths: &[CommandPath]) -> bool {
    paths.iter().any(|x| x.name == "bgp" || x.name == "evpn")
}

fn is_ospf(paths: &[CommandPath]) -> bool {
    paths.iter().any(|x| x.name == "ospf")
}

/// True for `show ospfv3 ...` paths, routed to the `"ospfv3"`
/// subscriber. The segment name is `ospfv3` (not `ospf`), so this
/// never overlaps [`is_ospf`]; it's still checked first in
/// [`show_proto`] to keep the most-specific-first ordering explicit.
fn is_ospfv3(paths: &[CommandPath]) -> bool {
    paths.iter().any(|x| x.name == "ospfv3")
}

fn is_isis(paths: &[CommandPath]) -> bool {
    paths.iter().any(|x| x.name == "isis")
}

fn is_bfd(paths: &[CommandPath]) -> bool {
    paths.iter().any(|x| x.name == "bfd")
}

fn is_stamp(paths: &[CommandPath]) -> bool {
    paths.iter().any(|x| x.name == "stamp")
}

fn is_nd(paths: &[CommandPath]) -> bool {
    paths.iter().any(|x| x.name == "nd")
}

/// `show ebpf` — the cradle engine supervisor's status command.
fn is_ebpf(paths: &[CommandPath]) -> bool {
    paths.iter().any(|x| x.name == "ebpf")
}

/// `show firewall …` — served by the system/firewall task (insomnia-gated
/// grammar; the task always runs, so no not-running fallback in
/// practice).
fn is_firewall(paths: &[CommandPath]) -> bool {
    paths.iter().any(|x| x.name == "firewall")
}

/// `show vpn ...` — the whole VPN show tree (only IPsec today) is
/// served by the IPsec task (insomnia-gated exec grammar; the task always
/// runs, so no not-running fallback in practice).
fn is_vpn(paths: &[CommandPath]) -> bool {
    paths.iter().any(|x| x.name == "vpn")
}

/// `show vrrp …` — served by the external insomnia daemon, which
/// registers the `"vrrp"` show provider (zebra.show.v1); insomnia-gated
/// exec grammar. With no provider connected the not-running fallback
/// answers.
fn is_vrrp(paths: &[CommandPath]) -> bool {
    paths.iter().any(|x| x.name == "vrrp")
}

/// `show dhcp[v6] client …` and `renew|release dhcp[v6] interface
/// <name>` — the DHCP client task in this process (`dhcpc`). Checked
/// before [`is_dhcp`], which hands every other `show dhcp[v6] …` to
/// insomnia.
fn is_dhcp_client(paths: &[CommandPath]) -> bool {
    let name = |i: usize| paths.get(i).map(|p| p.name.as_str());
    let family = matches!(name(1), Some("dhcp" | "dhcpv6"));
    match name(0) {
        Some("show") => family && name(2) == Some("client"),
        Some("renew" | "release") => family,
        _ => false,
    }
}

/// `show dhcp server|relay …` and `show dhcpv6 server|relay …` — served
/// by the external insomnia daemon, which registers the `"dhcp"` show provider
/// (zebra.show.v1); insomnia-gated exec grammar. With no provider
/// connected the not-running fallback answers.
fn is_dhcp(paths: &[CommandPath]) -> bool {
    paths.iter().any(|x| x.name == "dhcp" || x.name == "dhcpv6")
}

/// `show process [<name>]` and `start|stop|restart process <name>` —
/// the daemons the external insomnia daemon manages, served by its
/// `"process"` show provider (zebra.show.v1); insomnia-gated exec
/// grammar. With no provider connected the not-running fallback
/// answers.
fn is_process(paths: &[CommandPath]) -> bool {
    matches!(
        paths.first().map(|p| p.name.as_str()),
        Some("show" | "start" | "stop" | "restart")
    ) && paths.get(1).is_some_and(|p| p.name == "process")
}

/// `show rpki ...` — the validation database, one per daemon, served
/// by the RPKI task. Anchored on the root: `show bgp ... rpki ...` is
/// BGP's.
fn is_rpki(paths: &[CommandPath]) -> bool {
    paths.first().is_some_and(|p| p.name == "show")
        && paths.get(1).is_some_and(|p| p.name == "rpki")
}

/// `show pim ...`, `show igmp ...` and `show mroute` — all served by
/// the PIM task (IGMP membership tracking and the multicast routing
/// table live inside the PIM module).
fn is_pim(paths: &[CommandPath]) -> bool {
    paths
        .iter()
        .any(|x| x.name == "pim" || x.name == "igmp" || x.name == "mroute")
}

fn is_policy(paths: &[CommandPath]) -> bool {
    // Every policy-object root the policy module registers a show
    // handler for. Missing roots fall through to the `"rib"` fallback
    // in `show_proto`, which has no handler for them — so the command
    // silently returns empty (this dropped `as-path-set`, `key-chains`,
    // and both extended/large community sets before being listed here).
    paths.iter().any(|x| {
        matches!(
            x.name.as_str(),
            "prefix-set"
                | "community-set"
                | "ext-community-set"
                | "large-community-set"
                | "as-path-set"
                | "key-chains"
                | "policy"
        )
    })
}

/// Map a show command to the protocol name used as its `show_clients`
/// key (and the `<proto>` half of a `"<proto>:vrf:<name>"` instance
/// key). Mirrors the routing order in the `DisplayTx` handler — most
/// specific first (`ospfv3` before `ospf`).
/// Every show root a task other than the RIB serves: its path test,
/// the key its task registers its show channel under, and the name the
/// not-running reply gives it. Checked in order. The names used to sit
/// in a list of their own, which missed PIM and eBPF, so `show ebpf`
/// with no data plane read "Unknown protocol is not configured or
/// running".
type ShowProto = (fn(&[CommandPath]) -> bool, &'static str, &'static str);
const SHOW_PROTOS: &[ShowProto] = &[
    // First: a process name is a free-form key (`show process
    // kea-dhcp4@red`) and must not be taken for another protocol's node.
    (is_process, "process", "Process"),
    // Before the `any`-node tests below: nothing after `show rpki` is
    // theirs, whatever a key under it is called.
    (is_rpki, "rpki", "RPKI"),
    (is_bgp, "bgp", "BGP"),
    (is_ospfv3, "ospfv3", "OSPFv3"),
    (is_ospf, "ospf", "OSPF"),
    (is_isis, "isis", "ISIS"),
    (is_bfd, "bfd", "BFD"),
    (is_stamp, "stamp", "STAMP"),
    (is_pim, "pim", "PIM"),
    (is_nd, "nd", "ND"),
    (is_ebpf, "cradle", "eBPF data plane"),
    (is_firewall, "firewall", "Firewall"),
    (is_vpn, "ipsec", "IPsec"),
    (is_vrrp, "vrrp", "VRRP"),
    (is_dhcp_client, "dhcpc", "DHCP client"),
    (is_dhcp, "dhcp", "DHCP"),
    (is_policy, "policy", "Policy"),
];

fn show_proto_entry(paths: &[CommandPath]) -> Option<&'static ShowProto> {
    SHOW_PROTOS.iter().find(|(is, _, _)| is(paths))
}

fn show_proto(paths: &[CommandPath]) -> &'static str {
    show_proto_entry(paths).map_or("rib", |(_, key, _)| key)
}

fn show_proto_name(paths: &[CommandPath]) -> &'static str {
    show_proto_entry(paths).map_or("RIB", |(_, _, name)| name)
}

fn run_from_exec(exec: Rc<Entry>) -> Rc<Entry> {
    let mut run = Entry::new_dir("run".to_string());
    run.extension = HashMap::from([("ext:help".to_string(), "Run exec mode commands".to_string())]);
    for dir in exec.dir.borrow().iter() {
        run.dir.borrow_mut().push(dir.clone());
    }
    Rc::new(run)
}

/// Graft a top-level command container from exec mode (e.g. `show`,
/// `cli`) into configure mode so it can be typed directly at the
/// configure prompt — without the `run` prefix. Returns a clonable
/// handle, or `None` if exec mode has no such container.
fn top_from_exec(exec: &Rc<Entry>, name: &str) -> Option<Rc<Entry>> {
    for dir in exec.dir.borrow().iter() {
        if dir.name == name {
            return Some(dir.clone());
        }
    }
    None
}

pub async fn event_loop(mut config: ConfigManager) {
    config.load_config();
    loop {
        tokio::select! {
            Some(msg) = config.rx.recv() => {
                config.process_message(msg).await;
            }
        }
    }
}

fn collect_dynamics(entry: &Entry, set: &mut HashSet<String>) {
    if let Some(d) = entry.extension.get("ext:dynamic") {
        set.insert(d.clone());
    }
    for child in entry.dir.borrow().iter() {
        collect_dynamics(child, set);
    }
}

/// Render a startup config-load rejection into a single loggable
/// message. Each schema error is prefixed with `<file>:<line>:` (a
/// clickable location) when the format preserved a source line, or just
/// `<file>:` otherwise (e.g. the JSON front-end, which carries none).
fn render_config_errors(config_path: &Path, errors: &[DocError]) -> String {
    let detail = errors
        .iter()
        .map(|e| match e.line {
            Some(line) => format!("{}:{}: {}", config_path.display(), line, e.message),
            None => format!("{}: {}", config_path.display(), e.message),
        })
        .collect::<Vec<_>>()
        .join("\n  ");
    format!(
        "config file {} rejected by schema:\n  {}",
        config_path.display(),
        detail
    )
}

/// Render startup commands the parser refused into a single loggable
/// message. The Deploy path reports a rejected command back to
/// `vtyctl apply`; the startup path has no client to answer, so this
/// is its counterpart — without it a refused line simply vanished and
/// the daemon came up with a silently partial config. Free function so
/// the rendering is unit-testable without a full `ConfigManager`.
fn render_rejected_commands(config_path: &Path, cmds: &[String]) -> String {
    format!(
        "startup config {}: {} command(s) rejected:\n  {}",
        config_path.display(),
        cmds.len(),
        cmds.join("\n  ")
    )
}

/// Make the edit of a parsed `set` or `delete` in `candidate`. `None`
/// when the command is neither.
fn edit_candidate(state: &State, candidate: Rc<Config>) -> Option<ExecCode> {
    if state.set {
        let paths = path_try_trim("set", state.paths.clone());
        set(moved::set_paths(paths), candidate);
        return Some(ExecCode::Show);
    }
    // The parser took every token as at least the start of something
    // configured; `delete` wants each key and value in full, and says
    // when the line names nothing that is there.
    if state.delete {
        let paths = path_try_trim("delete", state.paths.clone());
        if !delete(paths, candidate) {
            return Some(ExecCode::Nomatch);
        }
        return Some(ExecCode::Show);
    }
    None
}

/// One problem [`ConfigManager::check_document`] found: the source line
/// when the document parser knows it, the command when a line of the
/// document was refused, and what is wrong.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct CheckProblem {
    pub line: Option<usize>,
    pub command: Option<String>,
    pub message: String,
}

impl std::fmt::Display for CheckProblem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.line {
            Some(line) => write!(f, "line {}: {}", line, self.message),
            None => write!(f, "{}", self.message),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ConfigFormat {
    Cli,
    Json,
    Yaml,
    SetDelete,
}

impl ConfigFormat {
    /// CLI spelling of the format: the keyword `save <format>` takes and
    /// the name the `save` reply reports back. `SetDelete` is spelled
    /// `formal`, matching `show running-config formal` — the operator
    /// never sees the internal name.
    pub fn keyword(self) -> &'static str {
        match self {
            ConfigFormat::Cli => "cli",
            ConfigFormat::Json => "json",
            ConfigFormat::Yaml => "yaml",
            ConfigFormat::SetDelete => "formal",
        }
    }
}

/// First line of a config document that isn't blank or a `#` comment —
/// `None` for a document that carries no configuration at all. This is
/// both the line the format sniffer reads and [`ConfigManager::load_config`]'s
/// "is there anything to load" test, so the two can't disagree on what
/// counts as content.
fn first_meaningful_line(config_str: &str) -> Option<&str> {
    config_str
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))
}

pub fn config_format_type(config_str: &str) -> ConfigFormat {
    // Use the first *meaningful* line for format sniffing. Skip
    // blank lines and `#`-prefixed comments so leading whitespace
    // or commentary in a file or `-c` payload doesn't fall through
    // to the YAML default.
    let first_line = first_meaningful_line(config_str).unwrap_or("");
    if first_line.starts_with('{') {
        ConfigFormat::Json
    } else if first_line.ends_with('{') || first_line.ends_with(';') {
        // CLI brace format. A block opens with `… {`, but a top-level
        // leaf or a bare keyed list entry is a `;`-terminated statement
        // with no block — e.g. a config that starts with `vrf N3;`. Both
        // are CLI; only `{` was matched before, so such a config fell
        // through to the YAML default and was silently dropped. YAML and
        // `set`/`delete` lines never end with `;`, so this is unambiguous.
        ConfigFormat::Cli
    } else if first_line.starts_with("set ") || first_line.starts_with("delete ") {
        ConfigFormat::SetDelete
    } else {
        ConfigFormat::Yaml
    }
}

/// Split a set/delete document into one command per line, dropping
/// blank lines and `#` comments. The book documents comment-only
/// files as loading an empty configuration, and the format sniffer
/// already skips comments — without this filter a `#` line reached
/// the parser and the whole document was rejected. Free function so
/// the filtering is unit-testable without a full `ConfigManager`.
fn set_delete_commands(config: &str) -> Vec<String> {
    config
        .lines()
        .filter(|l| {
            let line = l.trim();
            !line.is_empty() && !line.starts_with('#')
        })
        .map(str::to_string)
        .collect()
}

/// Extract the `system hostname` leaf value from a config tree, or
/// `None` when the leaf is absent or empty. Free function so the
/// lookup is unit-testable without a full `ConfigManager`.
fn hostname_from_config(config: &Config) -> Option<String> {
    let system = config.lookup(&"system".to_string())?;
    let hostname = system.lookup(&"hostname".to_string())?;
    let value = hostname.value.borrow().clone();
    (!value.is_empty()).then_some(value)
}

/// What the tests that need a whole [`ConfigManager`] share: the one
/// way to build it, and a session's view of it.
#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use crate::rib::label_space::SharedLabelSpace;
    use std::path::Path;

    /// A `ConfigManager` on the shipped `yang/` tree, its startup config
    /// at `path`, started with `--feature` for each of `features`, its
    /// label space `labels`.
    ///
    /// The far ends of its channels are dropped. A test therefore
    /// commits no `router <proto>` block: that spawns a protocol task,
    /// which needs a tokio runtime these tests do not have. One that
    /// must have such a block is a `#[tokio::test]`.
    pub fn manager(path: &Path, features: Vec<String>, labels: SharedLabelSpace) -> ConfigManager {
        let (rib_tx, _rib_rx) = mpsc::unbounded_channel();
        let (rib_inbound_tx, _rib_inbound_rx) = mpsc::unbounded_channel();
        let (policy_tx, _policy_rx) = mpsc::unbounded_channel();
        ConfigManager::new(
            concat!(env!("CARGO_MANIFEST_DIR"), "/yang").to_string(),
            features,
            Some(path.to_string_lossy().into_owned()),
            rib_tx,
            rib_inbound_tx,
            policy_tx,
            labels,
        )
        .expect("manager builds")
    }

    /// Type a line in a configure-mode session and return what it
    /// prints. The session takes the line: one it refuses fails the
    /// test.
    pub fn run(cm: &ConfigManager, line: &str) -> String {
        let mode = cm.modes.get("configure").expect("configure mode");
        let (code, output, _paths) = cm.execute(mode, line);
        assert_eq!(code, ExecCode::Show, "`{line}`: {output:?}");
        output
    }

    /// Type a line in a configure-mode session, without committing.
    pub fn edit(cm: &ConfigManager, line: &str) {
        run(cm, line);
    }

    /// Type `lines` in a configure-mode session and commit them. Each
    /// is taken with nothing printed, and so is the commit.
    pub fn commit(cm: &ConfigManager, lines: &[&str]) {
        for line in lines {
            assert_eq!(run(cm, line), "", "`{line}`");
        }
        assert_eq!(run(cm, "commit"), "");
    }

    /// The running config, as a commit diffs it.
    pub fn running(cm: &ConfigManager) -> String {
        cm.renderings().0
    }

    /// The candidate, as a commit diffs it.
    pub fn candidate(cm: &ConfigManager) -> String {
        cm.renderings().1
    }
}

#[cfg(test)]
mod hostname_lookup_tests {
    use super::*;
    use std::rc::Rc;

    fn tree(children: &[(&str, &str)]) -> Rc<Config> {
        let root = Rc::new(Config::new("".to_string(), None));
        let system = Rc::new(Config::new("system".to_string(), Some(root.clone())));
        for (name, value) in children {
            let leaf = Rc::new(Config::new(name.to_string(), Some(system.clone())));
            *leaf.value.borrow_mut() = value.to_string();
            system.configs.borrow_mut().push(leaf);
        }
        root.configs.borrow_mut().push(system);
        root
    }

    #[test]
    fn configured_hostname_is_found() {
        let root = tree(&[("hostname", "n1")]);
        assert_eq!(hostname_from_config(&root), Some("n1".to_string()));
    }

    #[test]
    fn absent_or_empty_hostname_is_none() {
        // No system container at all.
        let bare = Rc::new(Config::new("".to_string(), None));
        assert_eq!(hostname_from_config(&bare), None);
        // system present, hostname leaf absent.
        let root = tree(&[("router-id", "10.0.0.1")]);
        assert_eq!(hostname_from_config(&root), None);
        // hostname leaf present but empty value.
        let root = tree(&[("hostname", "")]);
        assert_eq!(hostname_from_config(&root), None);
    }
}

#[cfg(test)]
mod config_format_tests {
    use super::*;

    #[test]
    fn cli_brace_block() {
        assert_eq!(
            config_format_type("system {\n  hostname r1;\n}\n"),
            ConfigFormat::Cli
        );
    }

    /// Regression: a CLI config that opens with a `;`-terminated leaf or a
    /// bare keyed list entry (no block) — e.g. `vrf N3;` — used to be
    /// sniffed as YAML and silently dropped at load.
    #[test]
    fn cli_leading_semicolon_statement() {
        assert_eq!(config_format_type("vrf N3;\nvrf N6;\n"), ConfigFormat::Cli);
        assert_eq!(config_format_type("hostname r1;\n"), ConfigFormat::Cli);
        // Leading blank lines / comments are skipped before sniffing.
        assert_eq!(
            config_format_type("\n# a comment\nvrf N3;\n"),
            ConfigFormat::Cli
        );
    }

    #[test]
    fn json_object() {
        assert_eq!(
            config_format_type("{\n  \"system\": {}\n}"),
            ConfigFormat::Json
        );
    }

    #[test]
    fn set_delete_lines() {
        assert_eq!(config_format_type("set vrf N3\n"), ConfigFormat::SetDelete);
        assert_eq!(
            config_format_type("delete vrf N3\n"),
            ConfigFormat::SetDelete
        );
    }

    /// Regression: a `#` comment line in a set/delete document used to
    /// be passed to the parser as a command, rejecting the whole
    /// document (`vtyctl apply -f` echoed the comment as the error).
    #[test]
    fn set_delete_skips_comments() {
        assert_eq!(
            set_delete_commands("# base\nset router bgp global as 65000\n"),
            vec!["set router bgp global as 65000"]
        );
        assert_eq!(
            set_delete_commands("  # indented comment\n\n   \ndelete vrf N3\n"),
            vec!["delete vrf N3"]
        );
        assert!(set_delete_commands("# only\n# comments\n").is_empty());
    }

    #[test]
    fn yaml_mapping() {
        assert_eq!(config_format_type("vrf:\n- name: N3\n"), ConfigFormat::Yaml);
        assert_eq!(config_format_type("router:\n  bgp:\n"), ConfigFormat::Yaml);
    }
}

#[cfg(test)]
mod config_error_render_tests {
    use super::*;
    use libyang::{YangStore, to_entry};
    use std::path::PathBuf;
    use std::rc::Rc;

    fn set_entry() -> Rc<Entry> {
        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .expect("configure mode loads");
        yang.identity_resolve();
        let module = yang
            .find_module("configure")
            .expect("configure module present");
        to_entry(&yang, module)
            .dir
            .borrow()
            .iter()
            .find(|e| e.name == "set")
            .cloned()
            .expect("set subtree")
    }

    /// End-to-end reproduction of the reported failure: a YAML config
    /// with an unknown `community-set` leaf under a policy match is
    /// rejected AND the logged message names the exact source line of
    /// the offending key as a clickable `<file>:<line>:` location.
    #[test]
    fn yaml_unknown_key_renders_clickable_source_line() {
        let config = "\
policy:
- name: 198.19.14.192/28
  entry:
  - number: 10
    action: permit
    match:
      community-set: FOO
";
        assert_eq!(config_format_type(config), ConfigFormat::Yaml);

        let (_lines, errors) = yaml_read(set_entry(), config);
        let message = render_config_errors(&PathBuf::from("zebra.yaml"), &errors);

        // `community-set:` sits on line 7 (1-based) of the document.
        assert!(
            message.contains("zebra.yaml:7:"),
            "expected a clickable file:line location; message: {message}"
        );
        assert!(
            message.contains("unknown key `community-set`"),
            "message: {message}"
        );
    }
}

#[cfg(test)]
mod startup_load_tests {
    use super::*;

    /// Build a `ConfigManager` on the shipped `yang/` tree with
    /// `config_file` pointing at a temp file holding `content`, run the
    /// startup load, and return the flattened running config. The
    /// channel receivers are dropped with the manager at return — the
    /// config used here must not touch any protocol subtree, so no
    /// `ConfigRequest` is ever sent (and no protocol task is spawned,
    /// keeping this a plain non-tokio test).
    fn running_after_load(name: &str, content: &str) -> String {
        let path = std::env::temp_dir().join(format!("zebra-rs-{}-{}", name, std::process::id()));
        std::fs::write(&path, content).expect("temp config written");

        let cm = test_support::manager(&path, Vec::new(), Default::default());
        cm.load_config();
        let _ = std::fs::remove_file(&path);

        test_support::running(&cm)
    }

    /// Regression for the reported "set/delete startup config is not
    /// loaded" issue: a `-c` file in set/delete format must land in the
    /// running config at startup, exactly like `vtyctl apply -f` of the
    /// same document.
    #[test]
    fn set_delete_startup_file_is_loaded() {
        let running = running_after_load(
            "setdelete",
            "set system hostname r1\nset system router-id 10.99.0.10\n",
        );
        assert!(
            running.lines().any(|l| l == "system hostname r1"),
            "running config: {running:?}"
        );
        assert!(
            running.lines().any(|l| l == "system router-id 10.99.0.10"),
            "running config: {running:?}"
        );
    }

    /// A rejected line must not take down the rest of the document: the
    /// startup load reports it (see `render_rejected_commands`) and
    /// still commits the valid remainder.
    #[test]
    fn rejected_line_does_not_block_the_rest() {
        let running =
            running_after_load("partial", "set no such command\nset system hostname r1\n");
        assert!(
            running.lines().any(|l| l == "system hostname r1"),
            "running config: {running:?}"
        );
    }

    #[test]
    fn rejected_commands_render_path_and_lines() {
        let message = render_rejected_commands(
            &PathBuf::from("/etc/zebra-rs/zebra-rs.conf"),
            &["set no such command".to_string()],
        );
        assert_eq!(
            message,
            "startup config /etc/zebra-rs/zebra-rs.conf: 1 command(s) rejected:\n  set no such command"
        );
    }
}

#[cfg(test)]
mod save_config_tests {
    use super::*;

    /// Build a `ConfigManager` on the shipped `yang/` tree whose
    /// `--config-file` is `path`. Same constraints as the startup-load
    /// helper: the configs used here stay inside `system`, so no
    /// protocol task is ever spawned and this needs no tokio runtime.
    fn manager_with_config(path: &Path) -> ConfigManager {
        manager_with_features(path, Vec::new())
    }

    /// As [`manager_with_config`], started with `--feature` for each of
    /// `features`.
    fn manager_with_features(path: &Path, features: Vec<String>) -> ConfigManager {
        test_support::manager(path, features, Default::default())
    }

    fn temp_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("zebra-rs-save-{}-{}", name, std::process::id()))
    }

    /// The core contract: `save` writes the running config to the file
    /// named by `--config-file`, not to the default `zebra-rs.conf`.
    #[test]
    fn save_writes_to_the_config_file_path() {
        let path = temp_path("target");
        // Seeded in CLI format, which is also what comes back out —
        // `every_format_round_trips_through_save` is what covers the
        // format matrix; this test is about the path.
        std::fs::write(&path, "system {\n  hostname r1;\n}\n").expect("seed config written");

        let cm = manager_with_config(&path);
        cm.load_config();
        let saved = cm.save_config().expect("save succeeds");
        assert_eq!(saved, path.as_path());

        let on_disk = std::fs::read_to_string(&path).expect("config readable");
        assert!(
            on_disk.contains("hostname r1;"),
            "saved config: {on_disk:?}"
        );
        // The atomic-replace temp sibling must not survive the save.
        assert!(
            !path.with_extension("tmp").exists(),
            "temp sibling left behind"
        );

        let _ = std::fs::remove_file(&path);
    }

    /// Each of the four formats `--config-file` accepts must survive a
    /// load → save → load round trip: the file `save` writes sniffs back
    /// as the format it came in as, and a second daemon reading it lands
    /// on the same running config. Before this, every format was
    /// rewritten as CLI on the first save.
    #[test]
    fn every_format_round_trips_through_save() {
        let cases = [
            (
                "cli",
                ConfigFormat::Cli,
                "system {\n  hostname r1;\n  router-id 10.0.0.1;\n}\n",
            ),
            (
                "yaml",
                ConfigFormat::Yaml,
                "system:\n  hostname: r1\n  router-id: 10.0.0.1\n",
            ),
            (
                "json",
                ConfigFormat::Json,
                "{\"system\":{\"hostname\":\"r1\",\"router-id\":\"10.0.0.1\"}}\n",
            ),
            (
                "setdelete",
                ConfigFormat::SetDelete,
                "set system hostname r1\nset system router-id 10.0.0.1\n",
            ),
        ];

        for (name, format, seed) in cases {
            let path = temp_path(name);
            std::fs::write(&path, seed).expect("seed config written");

            let cm = manager_with_config(&path);
            cm.load_config();
            let mut before = String::new();
            cm.store.running.borrow().list(&mut before);
            assert!(
                before.lines().any(|l| l == "system hostname r1"),
                "{name}: seed did not load: {before:?}"
            );
            cm.save_config().expect("save succeeds");

            let saved = std::fs::read_to_string(&path).expect("saved config readable");
            assert_eq!(
                config_format_type(&saved),
                format,
                "{name}: saved in the wrong format: {saved:?}"
            );

            // The real contract: a fresh daemon booting on the file we
            // just wrote comes up with the same running config.
            let reloaded = manager_with_config(&path);
            reloaded.load_config();
            let mut after = String::new();
            reloaded.store.running.borrow().list(&mut after);
            assert_eq!(
                before, after,
                "{name}: round trip changed the running config; file: {saved:?}"
            );

            let _ = std::fs::remove_file(&path);
        }
    }

    /// `save <format>` converts the file *and* sticks: the next bare
    /// `save` must keep writing the format the operator picked, not
    /// revert to the one the file was loaded in.
    #[test]
    fn save_as_converts_the_file_and_sticks() {
        let path = temp_path("convert");
        std::fs::write(&path, "system {\n  hostname r1;\n}\n").expect("seed config written");

        let cm = manager_with_config(&path);
        cm.load_config();
        assert_eq!(*cm.config_format.borrow(), ConfigFormat::Cli);

        cm.save_config_as(ConfigFormat::Yaml).expect("save yaml");
        let saved = std::fs::read_to_string(&path).expect("config readable");
        assert_eq!(config_format_type(&saved), ConfigFormat::Yaml, "{saved:?}");
        assert_eq!(*cm.config_format.borrow(), ConfigFormat::Yaml);

        // Bare `save` now keeps YAML.
        cm.save_config().expect("bare save");
        let saved = std::fs::read_to_string(&path).expect("config readable");
        assert_eq!(config_format_type(&saved), ConfigFormat::Yaml, "{saved:?}");

        let _ = std::fs::remove_file(&path);
    }

    /// `show … formal` and `save formal` share one rendering
    /// (`Config::formal`): every line carries the `set` keyword, so the
    /// display pastes straight into another vty's configure mode and
    /// doubles as a loadable set/delete document. It used to print the
    /// bare `Config::list` bodies, which sniffed as YAML when saved.
    #[test]
    fn formal_lines_carry_the_set_keyword() {
        let path = temp_path("formal");
        std::fs::write(&path, "system {\n  hostname r1;\n}\n").expect("seed config written");

        let cm = manager_with_config(&path);
        cm.load_config();

        let mut formal = String::new();
        cm.store.running.borrow().formal(&mut formal);
        assert!(
            formal.lines().any(|l| l == "set system hostname r1"),
            "{formal:?}"
        );
        assert!(formal.lines().all(|l| l.starts_with("set ")), "{formal:?}");
        assert_eq!(config_format_type(&formal), ConfigFormat::SetDelete);

        let _ = std::fs::remove_file(&path);
    }

    /// Review of measured-loss PR 2: a value the schema lets through
    /// but the protocol refuses — a loss interval that is not whole 30 s
    /// buckets, a loss percentage over 100 or finer than 6 decimal
    /// places — must fail the commit. Before, it reached the running
    /// config while STAMP kept its previous setting, because a callback
    /// cannot reject. Driven through `set` + `commit`, as every client
    /// drives it.
    #[test]
    fn a_loss_value_the_schema_cannot_bound_fails_the_commit() {
        let path = temp_path("loss-value-check");
        let cm = manager_with_config(&path);
        let mode = cm.modes.get("configure").expect("configure mode");
        let isis = "router isis interface eth0 te-metric measurement loss";
        let ospf = "router ospf area 0.0.0.0 interface eth0 te-metric measurement loss";
        let ospfv3 = "router ospfv3 area 0.0.0.0 interface eth0 te-metric measurement loss";
        let step = "must be a multiple of 30 seconds";
        let percent = "must be 0 to 100 percent, with at most 6 decimal places";
        for (line, reason) in [
            (format!("{isis} interval 45"), step),
            (format!("{ospf} interval 45"), step),
            (format!("{ospfv3} interval 3590"), step),
            (format!("{isis} minimum-change 100.5"), percent),
            (format!("{ospf} minimum-change 1.0000001"), percent),
            (format!("{ospfv3} accelerated-threshold 101"), percent),
            (format!("{isis} anomaly-threshold 100.000001"), percent),
            (format!("{ospf} reuse-threshold 0.0000001"), percent),
        ] {
            let (code, output, _) = cm.execute(mode, &format!("set {line}"));
            assert_eq!(code, ExecCode::Show, "schema accepts `{line}`: {output:?}");
            let err = cm.commit_config().expect_err(&line).to_string();
            assert_eq!(err, format!("'{line}': {reason}"));
            let mut running = String::new();
            cm.store.running.borrow().list(&mut running);
            assert_eq!(running, "", "`{line}` must not reach the running config");
            cm.store.discard();
        }

        // In range, the same leaves pass. (Checked without committing:
        // a commit would spawn the IGPs.)
        let valid = [
            format!("{isis} interval 60"),
            format!("{ospf} interval 3600"),
            format!("{ospfv3} minimum-change 0.000003"),
            format!("{isis} accelerated-threshold 100"),
            format!("{ospf} anomaly-threshold 5.5"),
            format!("{ospfv3} reuse-threshold 0.5"),
        ];
        for line in &valid {
            let (code, output, _) = cm.execute(mode, &format!("set {line}"));
            assert_eq!(code, ExecCode::Show, "set rejected: {output:?}");
        }
        let mut candidate = String::new();
        cm.store.candidate.borrow().list(&mut candidate);
        assert!(
            valid.iter().all(|l| candidate.lines().any(|c| c == l)),
            "{candidate}"
        );
        let errors = cm.value_errors(candidate.lines().map(str::to_string), false);
        assert_eq!(errors, Vec::<String>::new(), "{candidate}");

        // The reflector modes (design D3) are enumerations YANG checks
        // itself, at `set`.
        let measurement = "router isis interface eth0 te-metric measurement";
        for (line, ok) in [
            (format!("{measurement} reflector stateful"), true),
            (format!("{measurement} loss peer-reflector stateful"), true),
            (format!("{measurement} reflector sometimes"), false),
            (format!("{ospf} peer-reflector stateless"), true),
        ] {
            let (code, output, _) = cm.execute(mode, &format!("set {line}"));
            assert_eq!(code == ExecCode::Show, ok, "`{line}`: {output:?}");
        }
    }

    /// `router bgp afi-safi evpn etree` is always in the schema (the
    /// `etree` feature no longer gates it), and a leaf AC is refused at
    /// commit without the cradle data plane: the kernel bridge cannot keep
    /// leaves apart. The startup config only warns, as for the label
    /// checks.
    #[test]
    fn an_etree_leaf_needs_cradle() {
        let line = "set router bgp afi-safi evpn etree leaf-interface ce1";

        let cm = manager_with_config(&temp_path("etree-on"));
        let mode = cm.modes.get("configure").expect("configure mode");
        let (code, output, _) = cm.execute(mode, line);
        assert_eq!(code, ExecCode::Show, "set rejected: {output:?}");
        let err = cm.commit_config().expect_err("no cradle data plane");
        assert_eq!(
            err.to_string(),
            "etree leaf-interface ce1: E-Tree needs the cradle data plane \
             (`system ebpf enabled` or `system cradle enabled`); the kernel bridge \
             cannot keep leaves apart"
        );
        let mut running = String::new();
        cm.store.running.borrow().list(&mut running);
        assert_eq!(running, "", "the leaf must not reach the running config");

        // Either switch passes. (Checked without committing: a commit would
        // spawn BGP.)
        for cradle in ["system ebpf enabled true", "system cradle enabled true"] {
            let (code, output, _) = cm.execute(mode, &format!("set {cradle}"));
            assert_eq!(code, ExecCode::Show, "set rejected: {output:?}");
            let mut candidate = String::new();
            cm.store.candidate.borrow().list(&mut candidate);
            let leaves = cm.etree_backend_leaves(&candidate);
            assert_eq!(
                check::etree_backend(&leaves),
                Vec::<String>::new(),
                "{candidate}"
            );
            let (code, output, _) = cm.execute(mode, &format!("delete {cradle}"));
            assert_eq!(code, ExecCode::Show, "delete rejected: {output:?}");
        }
    }

    /// `nexthop blackhole` and `nexthop unreachable` on one static route
    /// are refused at commit (`check::static_discard_exclusive`), and the
    /// refused commit leaves the running config alone. One replaces the
    /// other in a single commit.
    #[test]
    fn a_static_route_with_both_discard_keywords_fails_the_commit() {
        let cm = manager_with_config(&temp_path("static-discard"));
        let mode = cm.modes.get("configure").expect("configure mode");
        let edit = |line: &str| {
            let (code, output, _) = cm.execute(mode, line);
            assert_eq!(code, ExecCode::Show, "`{line}` rejected: {output:?}");
        };
        let running = || {
            let mut running = String::new();
            cm.store.running.borrow().list(&mut running);
            running
        };
        let refused = "router static ipv4 route 10.9.9.0/24: nexthop blackhole cannot be \
                       combined with nexthop unreachable; delete one or the other";

        edit("set router static ipv4 route 10.9.9.0/24 nexthop blackhole");
        edit("set router static ipv6 route 2001:db8:dead::/48 nexthop unreachable");
        edit("set router static vrf blue ipv4 route 10.9.9.0/24 nexthop unreachable");
        cm.commit_config().expect("one keyword a route commits");
        let committed = running();
        assert!(
            committed.contains("router static ipv6 route 2001:db8:dead::/48 nexthop unreachable"),
            "{committed}"
        );

        edit("set router static ipv4 route 10.9.9.0/24 nexthop unreachable");
        let err = cm.commit_config().expect_err("both on one route");
        assert_eq!(err.to_string(), refused);
        assert_eq!(running(), committed, "a refused commit changes nothing");

        // The other keyword in the blackhole's place, in one commit.
        edit("delete router static ipv4 route 10.9.9.0/24 nexthop blackhole");
        cm.commit_config().expect("replaced");
        let replaced = running();
        assert!(
            replaced.contains("router static ipv4 route 10.9.9.0/24 nexthop unreachable"),
            "{replaced}"
        );
        assert!(!replaced.contains("nexthop blackhole"), "{replaced}");
    }

    /// Two BGP VRFs with one SRv6 function are refused at commit
    /// (`check::vrf_srv6_function`), and so is a function the schema has no
    /// room for. Two VRFs exchange theirs in a single commit.
    #[tokio::test]
    async fn two_bgp_vrfs_with_one_srv6_function_fail_the_commit() {
        let cm = manager_with_config(&temp_path("vrf-srv6-function"));
        let mode = cm.modes.get("configure").expect("configure mode");
        let set = |vrf: &str, function: u32| {
            cm.execute(
                mode,
                &format!("set router bgp vrf {vrf} segment-routing srv6 function {function}"),
            )
        };
        assert_eq!(set("blue", 1).0, ExecCode::Show);
        assert_eq!(set("red", 57343).0, ExecCode::Show);
        cm.commit_config().expect("one function a VRF commits");

        assert_eq!(set("red", 1).0, ExecCode::Show);
        let err = cm.commit_config().expect_err("both have function 1");
        assert!(
            err.to_string()
                .contains("function 1 is set for the VRFs blue, red"),
            "{err}"
        );
        assert_eq!(set("blue", 57343).0, ExecCode::Show);
        cm.commit_config().expect("exchanged");

        for function in [0, 57344] {
            assert_ne!(set("red", function).0, ExecCode::Show, "{function}");
        }
    }

    /// `interface <name> ipv4 address dhcp` and a static address on the
    /// same interface are refused at commit (the `must` on that list in
    /// config.yang, enforced by `check::address_dhcp_exclusive`), in
    /// whichever order they were set, and the refused commit leaves the
    /// running config alone. Removing either one clears it.
    #[test]
    fn address_dhcp_beside_a_static_address_fails_the_commit() {
        let cm = manager_with_config(&temp_path("address-dhcp"));
        let mode = cm.modes.get("configure").expect("configure mode");
        let edit = |line: &str| {
            let (code, output, _) = cm.execute(mode, line);
            assert_eq!(code, ExecCode::Show, "`{line}` rejected: {output:?}");
        };
        let running = || {
            let mut running = String::new();
            cm.store.running.borrow().list(&mut running);
            running
        };
        let violations = || {
            let mut candidate = String::new();
            cm.store.candidate.borrow().list(&mut candidate);
            check::address_dhcp_exclusive(&cm.ipv4_address_entries(&candidate))
        };
        let refused = "interface eth0 ipv4 address: dhcp cannot be combined with a static \
                       address (10.0.0.1/24); delete one or the other";

        // Static addresses alone commit, any number of them; another
        // interface's are its own business.
        edit("set interface eth0 ipv4 address 10.0.0.1/24");
        edit("set interface eth1 ipv4 address 10.1.0.1/24");
        edit("set interface eth1 ipv4 address 10.1.0.2/24");
        cm.commit_config().expect("static addresses commit");
        let committed = running();
        assert!(
            committed.contains("interface eth0 ipv4 address 10.0.0.1/24"),
            "{committed}"
        );

        // `dhcp` beside the committed static address: refused.
        edit("set interface eth0 ipv4 address dhcp");
        let err = cm
            .commit_config()
            .expect_err("dhcp beside a static address");
        assert_eq!(err.to_string(), refused);
        assert_eq!(running(), committed, "a refused commit changes nothing");

        // Dropping the static address clears it. (Checked without
        // committing: a commit with `address dhcp` spawns the DHCP client.)
        edit("delete interface eth0 ipv4 address 10.0.0.1/24");
        assert_eq!(violations(), Vec::<String>::new());

        // The other order: a static address beside `dhcp`.
        edit("set interface eth0 ipv4 address 10.0.0.1/24");
        assert_eq!(violations(), [refused]);
        let err = cm
            .commit_config()
            .expect_err("a static address beside dhcp");
        assert_eq!(err.to_string(), refused);

        // Dropping `dhcp` clears it too, and that candidate commits.
        edit("delete interface eth0 ipv4 address dhcp");
        cm.commit_config().expect("static again");
        assert_eq!(running(), committed);

        // DHCP on one interface, static on another, is no conflict.
        edit("set interface eth2 ipv4 address dhcp");
        assert_eq!(violations(), Vec::<String>::new());

        // The rule is IPv4's: `autoconf` sits beside static IPv6
        // addresses, and beside `dhcp`.
        edit("set interface eth2 ipv6 address autoconf");
        edit("set interface eth2 ipv6 address 2001:db8::1/64");
        assert_eq!(violations(), Vec::<String>::new());
    }

    /// The RA host's leaves of one commit take effect together, taken
    /// from the lines as the manager hands them to the `nd` task and
    /// through that task's own callbacks.
    ///
    /// `address autoconf` committed with `ra-options no-name-server` used
    /// to start the host at the first line. The task takes in whatever
    /// waits between two lines, so a Router Advertisement heard there
    /// handed its name servers to the system until the second line took
    /// them back. Now nothing of the commit is in force before its end,
    /// and after it the advertised name server is kept back from the
    /// start.
    #[test]
    fn ra_host_leaves_of_one_commit_take_effect_together() {
        use crate::nd::config::{callbacks, dispatch};
        use crate::nd::engine::NdEngine;
        use crate::nd::host::{HostAction, HostLink};
        use nd_packet::{NdOption, RaFlags, Rdnss, RouterAdvert};
        use std::time::{Duration, Instant};

        const WAN: u32 = 2;
        let cm = manager_with_config(&temp_path("ra-host-commit"));
        let callbacks = callbacks();
        let mut engine = NdEngine::new();
        let now = Instant::now();
        engine.hosts_mut().link_add(
            WAN,
            HostLink {
                name: "wan0".into(),
                mac: Some([0x52, 0x54, 0, 0x12, 0x34, 0x56]),
                up: true,
                ..Default::default()
            },
            now,
        );
        let line = |engine: &mut NdEngine, text: &str, op: ConfigOp| {
            let paths = cm.paths(text.to_string()).expect("the line parses");
            dispatch(engine, &callbacks, ConfigRequest::new(paths, op), now);
        };
        let commit_end = |engine: &mut NdEngine| {
            let end = ConfigRequest::new(Vec::new(), ConfigOp::CommitEnd);
            dispatch(engine, &callbacks, end, now);
        };
        let advertise = |engine: &mut NdEngine, after: u64| {
            let ra = RouterAdvert {
                cur_hop_limit: 64,
                flags: RaFlags::empty(),
                router_lifetime: 1800,
                reachable_time: 0,
                retrans_timer: 0,
                options: vec![NdOption::Rdnss(Rdnss {
                    lifetime: 600,
                    servers: vec!["2001:db8::53".parse().unwrap()],
                })],
            };
            let router = "fe80::1".parse().unwrap();
            let at = now + Duration::from_secs(after);
            engine.hosts_mut().on_ra(WAN, router, &ra, at);
        };
        let handed_over = |engine: &mut NdEngine| {
            let actions = engine.hosts_mut().take_actions();
            let said = |action: &HostAction| {
                matches!(
                    action,
                    HostAction::Dns { dns: Some(_), .. } | HostAction::Route { route: Some(_), .. }
                )
            };
            actions.iter().filter(|action| said(action)).count()
        };

        // One commit: three lines, an advertisement between each two.
        line(
            &mut engine,
            "interface wan0 ipv6 address autoconf",
            ConfigOp::Set,
        );
        assert!(engine.hosts().host(WAN).is_none(), "no host before the end");
        advertise(&mut engine, 0);
        let leaf = "interface wan0 ipv6 ra-options no-name-server";
        line(&mut engine, leaf, ConfigOp::Set);
        advertise(&mut engine, 0);
        let leaf = "interface wan0 ipv6 ra-options no-default-route";
        line(&mut engine, leaf, ConfigOp::Set);
        assert!(engine.hosts().host(WAN).is_none());
        assert_eq!(handed_over(&mut engine), 0);

        commit_end(&mut engine);
        let cfg = engine.hosts().config("wan0");
        assert!(cfg.autoconf && cfg.no_name_server && cfg.no_default_route);
        assert!(engine.hosts().host(WAN).is_some(), "the host runs");
        advertise(&mut engine, 1);
        assert_eq!(engine.hosts().host(WAN).unwrap().dns.len(), 1);
        assert_eq!(handed_over(&mut engine), 0, "kept back from the start");

        // The next commit takes both options back: the name server and
        // the router held are the system's at its end.
        line(
            &mut engine,
            "interface wan0 ipv6 ra-options no-name-server",
            ConfigOp::Delete,
        );
        assert_eq!(handed_over(&mut engine), 0);
        let leaf = "interface wan0 ipv6 ra-options no-default-route";
        line(&mut engine, leaf, ConfigOp::Delete);
        assert_eq!(handed_over(&mut engine), 0);
        commit_end(&mut engine);
        assert_eq!(handed_over(&mut engine), 2);
    }

    /// `interface <if> ipv6 dhcpv6-options no-name-server` reaches the
    /// tasks as the path the DHCP client listens for, with the interface
    /// as its argument, and takes no value.
    #[test]
    fn no_name_server_reaches_the_dhcpv6_client_under_its_options_path() {
        let cm = manager_with_config(&temp_path("no-name-server6-path"));
        let paths = cm
            .paths("interface wan0 ipv6 dhcpv6-options no-name-server".to_string())
            .expect("the line parses");
        let (path, mut args) = path_from_command(&paths);
        assert_eq!(path, "/interface/ipv6/dhcpv6-options/no-name-server");
        assert_eq!(args.string().as_deref(), Some("wan0"));
        assert_eq!(args.string(), None);

        let mode = cm.modes.get("configure").expect("configure mode");
        let line = "set interface wan0 ipv6 dhcpv6-options no-name-server";
        let (code, _, _) = cm.execute(mode, line);
        assert_eq!(code, ExecCode::Show);
        let (code, _, _) = cm.execute(mode, &format!("{line} wan1"));
        assert_ne!(code, ExecCode::Show, "the leaf takes no value");
    }

    /// `interface <if> ipv4 dhcp-options no-name-server` reaches the
    /// tasks as the path the DHCP client listens for, with the interface
    /// as its argument, and takes no value.
    #[test]
    fn no_name_server_reaches_the_dhcp_client_under_its_options_path() {
        let cm = manager_with_config(&temp_path("no-name-server-path"));
        let paths = cm
            .paths("interface wan0 ipv4 dhcp-options no-name-server".to_string())
            .expect("the line parses");
        let (path, mut args) = path_from_command(&paths);
        assert_eq!(path, "/interface/ipv4/dhcp-options/no-name-server");
        assert_eq!(args.string().as_deref(), Some("wan0"));
        assert_eq!(args.string(), None);

        let mode = cm.modes.get("configure").expect("configure mode");
        let line = "set interface wan0 ipv4 dhcp-options no-name-server";
        let (code, _, _) = cm.execute(mode, line);
        assert_eq!(code, ExecCode::Show);
        let (code, _, _) = cm.execute(mode, &format!("{line} wan1"));
        assert_ne!(code, ExecCode::Show, "the leaf takes no value");
    }

    /// The resolver task is spawned with its first source and handed to
    /// every later one. It has no configuration of its own, so it is
    /// not among the tasks a commit is sent to.
    #[tokio::test]
    async fn the_resolver_task_is_spawned_once_and_takes_no_configuration() {
        use crate::config::resolver::spawn_resolver;

        let cm = manager_with_config(&temp_path("resolver-spawn"));
        assert!(cm.resolver_tx.borrow().is_none());

        let first = spawn_resolver(&cm);
        assert!(cm.protocol_tasks.borrow().contains_key("resolver"));
        assert!(!cm.cm_clients.borrow().contains_key("resolver"));
        let kept = cm.resolver_tx.borrow().clone().expect("a sender");
        assert!(first.same_channel(&kept));

        // Another source asking for the sender: the task there is, not
        // a second one.
        assert!(first.same_channel(&spawn_resolver(&cm)));
    }

    /// At startup the resolver task is spawned without a source when a
    /// run before this one left name servers set: a configuration with
    /// no source of them any more must still take them back. With
    /// nothing left, the task waits for its first source as before.
    #[tokio::test]
    async fn the_resolver_task_starts_by_itself_for_what_an_earlier_run_left() {
        use crate::config::resolver::resume_from;
        use crate::resolver::record::{Origin, Record};

        let dir =
            std::env::temp_dir().join(format!("zebra-resolver-resume-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let here = Origin {
            boot: "this-boot".to_string(),
            netns: "net:[4026531840]".to_string(),
        };
        let record = |name: &str| Record::load(dir.join(name), here.clone());

        let cm = manager_with_config(&temp_path("resolver-resume-nothing"));
        resume_from(&cm, record("nothing.json"));
        assert!(cm.resolver_tx.borrow().is_none());
        assert!(!cm.protocol_tasks.borrow().contains_key("resolver"));

        // An interface there is no such thing as: the task is spawned
        // for what the record names, and finds by itself that this one
        // holds nothing.
        let mut left = record("left.json");
        left.hold("zrs-no-such-if0", 4242);
        let cm = manager_with_config(&temp_path("resolver-resume-left"));
        resume_from(&cm, record("left.json"));
        assert!(cm.protocol_tasks.borrow().contains_key("resolver"));
        let tx = cm.resolver_tx.borrow().clone().expect("a sender");
        // And it is the task the sources then report to.
        assert!(tx.same_channel(&crate::config::resolver::spawn_resolver(&cm)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `parameters-only` beside `address dhcpv6` or `dhcpv6-options pd`
    /// on one interface is refused at commit
    /// (`check::dhcpv6_parameters_only_exclusive`).
    /// Checked on the candidate, without committing: a commit with
    /// either line spawns the DHCP client.
    #[test]
    fn dhcpv6_parameters_only_beside_an_address_is_a_violation() {
        let cm = manager_with_config(&temp_path("dhcpv6-mode"));
        let mode = cm.modes.get("configure").expect("configure mode");
        let edit = |line: &str| {
            let (code, output, _) = cm.execute(mode, line);
            assert_eq!(code, ExecCode::Show, "`{line}` rejected: {output:?}");
        };
        let violations = || {
            let mut candidate = String::new();
            cm.store.candidate.borrow().list(&mut candidate);
            check::dhcpv6_parameters_only_exclusive(&cm.dhcpv6_mode_entries(&candidate))
        };
        let refused = "interface eth0 ipv6: dhcpv6-options parameters-only asks for no address \
                       and cannot be combined with address dhcpv6; delete one or the other";

        edit("set interface eth0 ipv6 address dhcpv6");
        edit("set interface eth0 ipv6 dhcpv6-options rapid-commit");
        edit("set interface eth1 ipv6 dhcpv6-options parameters-only");
        edit("set interface eth1 ipv6 address autoconf");
        assert_eq!(violations(), Vec::<String>::new());
        edit("set interface eth0 ipv6 dhcpv6-options parameters-only");
        assert_eq!(violations(), [refused]);
        let err = cm.commit_config().expect_err("both on one interface");
        assert_eq!(err.to_string(), refused);
        edit("delete interface eth0 ipv6 address dhcpv6");
        assert_eq!(violations(), Vec::<String>::new());

        // Nor beside a delegation, which is something to lease too:
        // named alone, or with its hint.
        let refused = "interface eth1 ipv6: dhcpv6-options parameters-only asks for no prefix \
                       and cannot be combined with dhcpv6-options pd; delete one or the other";
        edit("delete interface eth0 ipv6 dhcpv6-options parameters-only");
        edit("set interface eth0 ipv6 dhcpv6-options pd 1 length 56");
        assert_eq!(violations(), Vec::<String>::new());
        edit("set interface eth1 ipv6 dhcpv6-options pd 7");
        assert_eq!(violations(), [refused]);
        let err = cm.commit_config().expect_err("both on one interface");
        assert_eq!(err.to_string(), refused);
        edit("delete interface eth1 ipv6 dhcpv6-options pd 7");
        edit("set interface eth1 ipv6 dhcpv6-options pd 7 length 48");
        assert_eq!(violations(), [refused]);
        edit("delete interface eth1 ipv6 dhcpv6-options pd 7");
        assert_eq!(violations(), Vec::<String>::new());
    }

    /// The interfaces of a delegation are checked at commit
    /// (`check::dhcpv6_pd_interfaces`): the candidate's lines reach the
    /// check as it reads them, and what it refuses refuses the commit.
    #[test]
    fn a_delegation_s_interfaces_are_checked_at_commit() {
        let cm = manager_with_config(&temp_path("dhcpv6-pd-interfaces"));
        let mode = cm.modes.get("configure").expect("configure mode");
        let edit = |line: &str| {
            let (code, output, _) = cm.execute(mode, line);
            assert_eq!(code, ExecCode::Show, "`{line}` rejected: {output:?}");
        };
        let found = || {
            let mut candidate = String::new();
            cm.store.candidate.borrow().list(&mut candidate);
            check::dhcpv6_pd_interfaces(&cm.dhcpv6_pd_entries(&candidate))
        };
        let at = "interface eth0 ipv6 dhcpv6-options pd 1";

        edit("set interface eth0 ipv6 dhcpv6-options pd 1 length 56");
        edit("set interface eth0 ipv6 dhcpv6-options pd 1 interface eth1 address 1");
        edit("set interface eth0 ipv6 dhcpv6-options pd 1 interface eth2 sla-id 1");
        edit("set interface eth0 ipv6 dhcpv6-options pd 2 interface eth1");
        assert_eq!(found(), check::PdFindings::default());

        // Two interfaces on one /64.
        edit("set interface eth0 ipv6 dhcpv6-options pd 1 interface eth3");
        let same = format!(
            "{at}: interfaces eth1, eth3 have the same sla-id 0, which is one /64; give each \
             its own"
        );
        assert_eq!(found().errors, std::slice::from_ref(&same));
        let err = cm.commit_config().expect_err("one /64 for two interfaces");
        assert_eq!(err.to_string(), same);
        edit("set interface eth0 ipv6 dhcpv6-options pd 1 interface eth3 sla-id 300");
        // Beyond the 256 /64s of the /56 asked for: only told.
        let found_now = found();
        assert!(found_now.errors.is_empty(), "{found_now:?}");
        assert_eq!(found_now.warnings.len(), 1, "{found_now:?}");
        assert!(found_now.warnings[0].starts_with(&format!("{at} interface eth3: sla-id 300 ")));

        // The interface the prefix is delegated on.
        edit("set interface eth0 ipv6 dhcpv6-options pd 1 interface eth0 sla-id 9");
        let upstream = format!(
            "{at} interface eth0: a delegated prefix cannot number the interface it is \
             delegated on; name an interface behind this router"
        );
        assert_eq!(found().errors, std::slice::from_ref(&upstream));
        let err = cm.commit_config().expect_err("the upstream interface");
        assert_eq!(err.to_string(), upstream);
        edit("delete interface eth0 ipv6 dhcpv6-options pd 1 interface eth0");
        assert!(found().errors.is_empty());
    }

    /// `system hostname` is checked at commit: with `--feature insomnia` it
    /// becomes the system's host name, the kernel takes 64 characters at
    /// most, and the schema's pattern admits `r1..x`. The startup config
    /// only warns: an earlier release took whatever matched the pattern.
    #[test]
    fn a_bad_system_hostname_fails_the_commit_but_not_the_startup_config() {
        let path = temp_path("hostname-check");
        let cm = manager_with_config(&path);
        let mode = cm.modes.get("configure").expect("configure mode");
        let long = "a".repeat(65);
        for (name, reason) in [
            (
                "r1..x",
                "a host name is labels separated by single dots, with none at either end",
            ),
            (
                "r1-",
                "a host name's label does not start or end with a hyphen",
            ),
            (
                long.as_str(),
                "a host name is at most 64 characters, and this one has 65",
            ),
        ] {
            let line = format!("system hostname {name}");
            let (code, output, _) = cm.execute(mode, &format!("set {line}"));
            assert_eq!(code, ExecCode::Show, "schema accepts `{line}`: {output:?}");
            let err = cm.commit_config().expect_err(&line).to_string();
            assert_eq!(err, format!("'{line}': {reason}"));
            assert_eq!(
                cm.running_hostname(),
                None,
                "`{line}` must not be committed"
            );

            // The same candidate, loaded as the startup config, only warns.
            let mut candidate = String::new();
            cm.store.candidate.borrow().list(&mut candidate);
            let errors = cm.value_errors(candidate.lines().map(str::to_string), true);
            assert_eq!(errors, Vec::<String>::new(), "{candidate}");
            cm.store.discard();
        }

        // A name the kernel takes is committed.
        let (code, output, _) = cm.execute(mode, "set system hostname r1.example.com");
        assert_eq!(code, ExecCode::Show, "set rejected: {output:?}");
        cm.commit_config().expect("a host name");
        assert_eq!(cm.running_hostname().as_deref(), Some("r1.example.com"));
    }

    /// An Ethernet Segment's ESI is checked at commit (RFC 7432 §5 reserves
    /// ESI 0 and MAX-ESI, and the schema takes any string), but the startup
    /// config only warns: an earlier release took any ESI.
    #[test]
    fn a_reserved_esi_fails_the_commit_but_not_the_startup_config() {
        let path = temp_path("esi-check");
        let cm = manager_with_config(&path);
        let mode = cm.modes.get("configure").expect("configure mode");
        let es = "router bgp afi-safi evpn ethernet-segment es1 esi";
        for (line, reason) in [
            (
                format!("{es} 00:00:00:00:00:00:00:00:00:00"),
                "ESI 0 denotes a single-homed site, not an Ethernet Segment (RFC 7432 §5)",
            ),
            (
                format!("{es} ff:ff:ff:ff:ff:ff:ff:ff:ff:ff"),
                "MAX-ESI is reserved (RFC 7432 §5)",
            ),
            (
                format!("{es} 00:11:22"),
                "must be 10 octets, colon-hex (00:11:..:99) or 20 hex digits",
            ),
        ] {
            let (code, output, _) = cm.execute(mode, &format!("set {line}"));
            assert_eq!(code, ExecCode::Show, "schema accepts `{line}`: {output:?}");
            let err = cm.commit_config().expect_err(&line).to_string();
            assert_eq!(err, format!("'{line}': {reason}"));
            let mut running = String::new();
            cm.store.running.borrow().list(&mut running);
            assert_eq!(running, "", "`{line}` must not reach the running config");

            // The same candidate, loaded as the startup config, only warns.
            let mut candidate = String::new();
            cm.store.candidate.borrow().list(&mut candidate);
            assert!(candidate.contains(&line), "{candidate}");
            let errors = cm.value_errors(candidate.lines().map(str::to_string), true);
            assert_eq!(errors, Vec::<String>::new(), "{candidate}");
            cm.store.discard();
        }

        // A segment's own ESI passes. (Checked without committing: a commit
        // would spawn BGP.)
        let valid = format!("{es} 00:11:22:33:44:55:66:77:88:99");
        let (code, output, _) = cm.execute(mode, &format!("set {valid}"));
        assert_eq!(code, ExecCode::Show, "set rejected: {output:?}");
        let mut candidate = String::new();
        cm.store.candidate.borrow().list(&mut candidate);
        assert!(candidate.contains(&valid), "{candidate}");
        let errors = cm.value_errors(candidate.lines().map(str::to_string), false);
        assert_eq!(errors, Vec::<String>::new(), "{candidate}");
    }

    /// `default` names the global routing table (and insomnia's
    /// instances and VRF bindings of it), so a VRF of that name is
    /// refused at commit; the startup config only warns.
    #[test]
    fn a_vrf_named_default_fails_the_commit_but_not_the_startup_config() {
        let path = temp_path("vrf-default");
        let cm = manager_with_config(&path);
        let mode = cm.modes.get("configure").expect("configure mode");
        let (code, output, _) = cm.execute(mode, "set vrf default");
        assert_eq!(code, ExecCode::Show, "schema accepts the name: {output:?}");
        let err = cm.commit_config().expect_err("vrf default").to_string();
        assert_eq!(
            err,
            "'vrf default': VRF name \"default\" is reserved for the global routing table"
        );
        let mut running = String::new();
        cm.store.running.borrow().list(&mut running);
        assert_eq!(
            running, "",
            "`vrf default` must not reach the running config"
        );
        let mut candidate = String::new();
        cm.store.candidate.borrow().list(&mut candidate);
        let errors = cm.value_errors(candidate.lines().map(str::to_string), true);
        assert_eq!(errors, Vec::<String>::new(), "{candidate}");
        cm.store.discard();

        // Any other name passes.
        let (code, output, _) = cm.execute(mode, "set vrf red");
        assert_eq!(code, ExecCode::Show, "set rejected: {output:?}");
        let mut candidate = String::new();
        cm.store.candidate.borrow().list(&mut candidate);
        let errors = cm.value_errors(candidate.lines().map(str::to_string), false);
        assert_eq!(errors, Vec::<String>::new(), "{candidate}");
    }

    /// An SRv6 locator of `::/0` is refused at commit: IS-IS would send
    /// it as Loc-Size 0, and a receiver ignores the TLV that carries it
    /// and every other locator of the router (RFC 9352 §7.1). The
    /// startup config only warns: an earlier release took one.
    #[test]
    fn a_default_srv6_locator_fails_the_commit_but_not_the_startup_config() {
        let path = temp_path("srv6-locator-default");
        let cm = manager_with_config(&path);
        let mode = cm.modes.get("configure").expect("configure mode");
        let (code, output, _) = cm.execute(mode, "set segment-routing locator L prefix ::/0");
        assert_eq!(
            code,
            ExecCode::Show,
            "schema accepts the prefix: {output:?}"
        );
        let err = cm.commit_config().expect_err("locator ::/0").to_string();
        assert_eq!(
            err,
            "'segment-routing locator L prefix ::/0': a locator prefix is 1 to 128 bits long, not 0"
        );
        let mut running = String::new();
        cm.store.running.borrow().list(&mut running);
        assert_eq!(running, "", "`::/0` must not reach the running config");
        let mut candidate = String::new();
        cm.store.candidate.borrow().list(&mut candidate);
        let errors = cm.value_errors(candidate.lines().map(str::to_string), true);
        assert_eq!(errors, Vec::<String>::new(), "{candidate}");
        cm.store.discard();

        // Any longer prefix passes.
        let (code, output, _) =
            cm.execute(mode, "set segment-routing locator L prefix 2001:db8:1::/48");
        assert_eq!(code, ExecCode::Show, "set rejected: {output:?}");
        let mut candidate = String::new();
        cm.store.candidate.borrow().list(&mut candidate);
        let errors = cm.value_errors(candidate.lines().map(str::to_string), false);
        assert_eq!(errors, Vec::<String>::new(), "{candidate}");
    }

    /// The .deb ships `/etc/zebra-rs/zebra-rs.conf` comment-only, and
    /// that file must count as "nothing to load": it used to reach the
    /// format sniffer, whose no-content fallback is YAML, so the first
    /// `save` on every default install silently rewrote the conffile as
    /// YAML. The default save format is CLI.
    #[test]
    fn comment_only_conffile_saves_as_cli() {
        let path = temp_path("comment-only");
        std::fs::write(
            &path,
            "# zebra-rs configuration file.\n#\n# It ships comment-only.\n\n",
        )
        .expect("seed config written");

        let cm = manager_with_config(&path);
        cm.load_config();
        assert_eq!(*cm.config_format.borrow(), ConfigFormat::Cli);

        // Give the running config content so the saved document has a
        // format to sniff.
        let mode = cm.modes.get("configure").expect("configure mode");
        let (code, output, _) = cm.execute(mode, "set system hostname r1");
        assert_eq!(code, ExecCode::Show, "set rejected: {output:?}");
        cm.commit_config().expect("commit succeeds");

        cm.save_config().expect("save succeeds");
        let saved = std::fs::read_to_string(&path).expect("config readable");
        assert_eq!(config_format_type(&saved), ConfigFormat::Cli, "{saved:?}");
        assert!(saved.contains("hostname r1;"), "{saved:?}");

        let _ = std::fs::remove_file(&path);
    }

    /// A `save <format>` that never reached disk must not switch the
    /// remembered format: the file is still in its old format, and the
    /// next bare `save` has to match the file, not the failed attempt.
    #[test]
    fn failed_save_as_keeps_the_previous_format() {
        let path = temp_path("noconvert").join("zebra-rs.conf");

        let cm = manager_with_config(&path);
        cm.save_config_as(ConfigFormat::Yaml)
            .expect_err("save fails");
        assert_eq!(*cm.config_format.borrow(), ConfigFormat::Cli);
    }

    /// The `save` keyword for `SetDelete` is `formal`, matching
    /// `show running-config formal` — the internal name never leaks to
    /// the operator.
    #[test]
    fn format_keywords_are_the_cli_spellings() {
        assert_eq!(ConfigFormat::Cli.keyword(), "cli");
        assert_eq!(ConfigFormat::Json.keyword(), "json");
        assert_eq!(ConfigFormat::Yaml.keyword(), "yaml");
        assert_eq!(ConfigFormat::SetDelete.keyword(), "formal");
    }

    /// Nothing to load — a first boot on a box with no config file —
    /// leaves the save format at CLI, the format the shipped
    /// `zebra-rs.conf` uses.
    #[test]
    fn absent_config_file_keeps_the_cli_save_format() {
        let path = temp_path("absent");
        let _ = std::fs::remove_file(&path);

        let cm = manager_with_config(&path);
        cm.load_config();
        assert_eq!(*cm.config_format.borrow(), ConfigFormat::Cli);
    }

    /// An unwritable target must come back as an `Err` the `save`
    /// handler can print. Before this it was an `expect` that killed
    /// the daemon.
    #[test]
    fn save_reports_write_failure_instead_of_panicking() {
        // Parent directory does not exist, so both the temp write and
        // the rename fail.
        let dir = temp_path("nodir");
        let path = dir.join("zebra-rs.conf");

        let cm = manager_with_config(&path);
        let err = cm.save_config().expect_err("save fails");
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
        assert!(!dir.exists(), "save must not create the parent directory");
    }

    /// The temp-file + rename dance must not widen the config's mode:
    /// a fresh temp file is created 0666 & !umask, so the previous
    /// file's permissions are carried over before the rename.
    #[cfg(unix)]
    #[test]
    fn save_preserves_existing_file_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let path = temp_path("perms");
        std::fs::write(&path, "set system hostname r1\n").expect("seed config written");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .expect("mode 0600 set");

        let cm = manager_with_config(&path);
        cm.load_config();
        cm.save_config().expect("save succeeds");

        let mode = std::fs::metadata(&path)
            .expect("config readable")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "save widened the config file mode");

        let _ = std::fs::remove_file(&path);
    }
}

/// The vty shell's exit hook asks "are there uncommitted changes?" via
/// `vtyhelper -u`, which compares the output of two **exec-mode**
/// commands: `show running-config formal` and `show candidate-config
/// formal`. These tests pin the two properties that answer depends on,
/// neither of which is local to the helper:
///
/// * both commands render through `Config::list()` — the same rendering
///   `commit_config` diffs to decide what to dispatch, so "they differ"
///   means "a commit would do something";
/// * they are reachable in exec mode at all, which is what lets a View
///   session ask without being admin.
///
/// Note the configure-mode `show` handler compares the *other*
/// rendering (`format()`), deliberately, for display. So the tree holds
/// two dirty predicates and a refactor could silently drift them apart.
#[cfg(test)]
mod uncommitted_predicate_tests {
    use super::test_support::edit;
    use super::*;

    fn manager() -> ConfigManager {
        let path =
            std::env::temp_dir().join(format!("zebra-rs-uncommitted-{}", std::process::id()));
        test_support::manager(&path, Vec::new(), Default::default())
    }

    /// Run a show command the way `vtyhelper -u` does — exec mode.
    fn exec_show(cm: &ConfigManager, input: &str) -> String {
        let mode = cm.modes.get("exec").expect("exec mode");
        let (code, output, _paths) = cm.execute(mode, input);
        assert_eq!(code, ExecCode::Show, "`{input}` did not answer Show");
        output
    }

    /// The helper's predicate, spelled exactly as it is over the wire.
    fn uncommitted(cm: &ConfigManager) -> bool {
        exec_show(cm, "show running-config formal") != exec_show(cm, "show candidate-config formal")
    }

    /// The formal show is `Config::formal()` — the `list()` rendering
    /// `commit_config` diffs, with the `set` prefix applied uniformly to
    /// both sides, so equality of the two shows still means equality of
    /// the two diffed renderings.
    #[test]
    fn formal_show_is_the_rendering_commit_diffs() {
        let cm = manager();
        edit(&cm, "set system hostname r1");

        let mut running = String::new();
        cm.store.running.borrow().formal(&mut running);
        let mut candidate = String::new();
        cm.store.candidate.borrow().formal(&mut candidate);

        assert_eq!(exec_show(&cm, "show running-config formal"), running);
        assert_eq!(exec_show(&cm, "show candidate-config formal"), candidate);
    }

    /// `has_uncommitted`, which an apply asks before it sets edits
    /// aside, is the helper's predicate: both say whether the two
    /// renderings a commit diffs differ.
    #[test]
    fn has_uncommitted_is_the_helper_s_predicate() {
        let cm = manager();
        let agree = |what: &str| {
            let (running, candidate) = cm.renderings();
            assert_eq!(cm.has_uncommitted(), running != candidate, "{what}");
            assert_eq!(cm.has_uncommitted(), uncommitted(&cm), "{what}");
            cm.has_uncommitted()
        };
        assert!(!agree("a fresh manager"));

        edit(&cm, "set system hostname r1");
        assert!(agree("an uncommitted set"));
        cm.commit_config().expect("commit succeeds");
        assert!(!agree("committed"));

        // Typed and taken back: nothing a commit would dispatch.
        edit(&cm, "set system router-id 10.0.0.1");
        assert!(agree("a second set"));
        edit(&cm, "delete system router-id");
        assert!(!agree("set and deleted again"));

        // The value the running config already has, and another: a
        // change of nothing but a leaf's value.
        edit(&cm, "set system hostname r1");
        assert!(!agree("the same value set again"));
        edit(&cm, "set system hostname r2");
        assert!(agree("another value"));
        edit(&cm, "set system hostname r1");
        assert!(!agree("and back"));

        edit(&cm, "set vrf blue ipv4 route-target import 65000:1");
        assert!(agree("a leaf-list member"));
        cm.store.discard();
        assert!(!agree("discarded"));
    }

    /// The trees are compared first, to spare rendering them when the
    /// candidate is the running config's own copy. Trees that differ
    /// are not thereby an edit: the renderings decide, as for a commit.
    #[test]
    fn has_uncommitted_is_decided_by_the_renderings() {
        let cm = manager();
        edit(&cm, "set system hostname r1");
        cm.commit_config().expect("commit succeeds");

        // A candidate whose tree is not the running one node for node,
        // and whose lines are: the leaf flagged as a presence container,
        // which a node with nothing under it prints the same line for.
        let root = Rc::new(Config::new(String::new(), None));
        let system = Rc::new(Config::new("system".to_string(), Some(root.clone())));
        let hostname = Rc::new(Config {
            presence: true,
            ..Config::new("hostname".to_string(), Some(system.clone()))
        });
        hostname.value.replace("r1".to_string());
        system.configs.borrow_mut().push(hostname);
        root.configs.borrow_mut().push(system);
        assert!(!cm.store.running.borrow().same_as(&root));
        cm.store.candidate.replace(root);

        let (running, candidate) = cm.renderings();
        assert_eq!(running, candidate);
        assert!(!cm.has_uncommitted());
        assert!(!uncommitted(&cm));
    }

    #[test]
    fn predicate_tracks_commit_and_discard() {
        let cm = manager();
        assert!(!uncommitted(&cm), "a fresh manager must look clean");

        edit(&cm, "set system hostname r1");
        assert!(uncommitted(&cm), "an uncommitted set must show up");

        cm.commit_config().expect("commit succeeds");
        assert!(!uncommitted(&cm), "commit must settle the difference");

        edit(&cm, "set system router-id 10.0.0.1");
        assert!(uncommitted(&cm));
        cm.store.discard();
        assert!(!uncommitted(&cm), "discard must settle the difference");
    }
}

#[cfg(test)]
mod label_commit_tests {
    use super::test_support::{edit, running};
    use super::*;
    use crate::rib::label_space::SharedLabelSpace;

    /// A `ConfigManager` on the shipped `yang/` tree, its startup config
    /// at `path`, its label space `labels`. Nothing here commits a
    /// `router <proto>` block, so no protocol task is spawned.
    fn manager(path: &Path, labels: SharedLabelSpace) -> ConfigManager {
        test_support::manager(path, Vec::new(), labels)
    }

    fn temp_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("zebra-rs-label-{}-{}", name, std::process::id()))
    }

    /// Every leaf the label checks read comes out of a config's rendering
    /// under the path `config::label_check` matches: a violating value on
    /// each is reported.
    #[test]
    fn every_checked_leaf_is_read_from_the_config() {
        let cm = manager(&temp_path("leaves"), Default::default());
        for line in [
            "set segment-routing block default global start 16000",
            "set segment-routing block default global range 100",
            "set segment-routing block default local start 15000",
            "set segment-routing block default local range 1000",
            "set router static mpls label 24000 nexthop 10.0.0.2",
            "set router static vrf blue mpls label 15001 nexthop 10.0.0.2",
            "set router ospf area 0.0.0.0 interface eth1 adjacency-sid absolute 16000",
            "set router ospfv3 area 0.0.0.0 interface eth2 adjacency-sid absolute 15500",
            "set router ospfv3 area 0.0.0.0 interface eth3 adjacency-sid absolute 15500",
            "set router ospf area 0.0.0.0 interface lo prefix-sid index 100",
            "set router ospf area 0.0.0.0 interface lo flex-algo-prefix-sid 128 index 101",
            "set router isis interface lo ipv4 prefix-sid index 102",
            "set router isis interface lo ipv4 flex-algo-prefix-sid 128 index 103",
            "set router isis area-proxy area-sid index 104",
        ] {
            edit(&cm, line);
        }
        let mut candidate = String::new();
        cm.store.candidate.borrow().list(&mut candidate);
        let found: Vec<_> = label_check::violations(&cm.label_leaves(&candidate), &[])
            .into_iter()
            .collect();
        let srgb = "the SRGB (16000-16099, 100 labels)";
        assert_eq!(
            found,
            vec![
                format!("IS-IS area-proxy area-sid index 104 does not fit {srgb}"),
                format!("IS-IS interface lo flex-algo 128 prefix-sid index 103 does not fit {srgb}"),
                format!("IS-IS interface lo prefix-sid index 102 does not fit {srgb}"),
                "OSPF area 0.0.0.0 interface eth1 adjacency-sid absolute 16000 is outside the SRLB (15000-15999)".to_string(),
                format!("OSPF area 0.0.0.0 interface lo flex-algo 128 prefix-sid index 101 does not fit {srgb}"),
                format!("OSPF area 0.0.0.0 interface lo prefix-sid index 100 does not fit {srgb}"),
                "adjacency-sid absolute 15500 is configured more than once: OSPFv3 area 0.0.0.0 interface eth2, OSPFv3 area 0.0.0.0 interface eth3".to_string(),
                "static MPLS label 15001 is in the SRLB of segment-routing block default (15000-15999)".to_string(),
                "static MPLS label 24000 is in the dynamic label range (24000-1048574)".to_string(),
            ]
        );
    }

    /// A commit that adds a violation is refused before anything is
    /// dispatched: the running config stays as it was.
    #[test]
    fn a_commit_that_adds_a_violation_is_refused() {
        let cm = manager(&temp_path("refused"), Default::default());
        edit(&cm, "set router static mpls label 24000 nexthop 10.0.0.2");
        let err = cm
            .commit_config()
            .expect_err("a label in the dynamic range");
        assert_eq!(
            err.to_string(),
            "static MPLS label 24000 is in the dynamic label range (24000-1048574)"
        );
        assert!(!running(&cm).contains("mpls label"), "{}", running(&cm));
    }

    /// The startup load only warns, so a config an earlier release
    /// accepted still comes up. Its violation then blocks no later
    /// commit, while a commit adding one of its own is still refused.
    #[test]
    fn a_startup_violation_is_loaded_and_blocks_no_later_commit() {
        let path = temp_path("startup");
        std::fs::write(
            &path,
            "set router static mpls label 24000 nexthop 10.0.0.2\n",
        )
        .expect("temp config written");
        let cm = manager(&path, Default::default());
        cm.load_config();
        let _ = std::fs::remove_file(&path);
        assert!(
            running(&cm).contains("mpls label 24000"),
            "{}",
            running(&cm)
        );

        edit(&cm, "set system hostname r1");
        cm.commit_config()
            .expect("an unrelated commit goes through");

        edit(&cm, "set router static mpls label 24001 nexthop 10.0.0.2");
        let err = cm
            .commit_config()
            .expect_err("a new label in the dynamic range");
        assert_eq!(
            err.to_string(),
            "static MPLS label 24001 is in the dynamic label range (24000-1048574)"
        );
    }

    /// `mpls label-range dynamic` is read from the config: an empty range
    /// is refused, and a static binding is checked against the configured
    /// range.
    #[test]
    fn the_dynamic_range_is_read_from_the_config() {
        let cm = manager(&temp_path("dynamic"), Default::default());
        edit(&cm, "set mpls label-range dynamic start 40000");
        edit(&cm, "set mpls label-range dynamic end 30000");
        let err = cm.commit_config().expect_err("an empty range");
        assert_eq!(
            err.to_string(),
            "mpls label-range dynamic 40000-30000 is empty: its start is above its end"
        );

        edit(&cm, "set mpls label-range dynamic start 30000");
        edit(&cm, "set mpls label-range dynamic end 99999");
        edit(&cm, "set router static mpls label 24000 nexthop 10.0.0.2");
        cm.commit_config().expect("24000 is static now");
        edit(&cm, "set router static mpls label 35000 nexthop 10.0.0.2");
        let err = cm.commit_config().expect_err("35000 is dynamic");
        assert_eq!(
            err.to_string(),
            "static MPLS label 35000 is in the dynamic label range (30000-99999)"
        );
    }

    /// The commit puts its dynamic range in the label space itself, before
    /// it dispatches anything. Left to the RIB at the end of the commit, a
    /// block request reaching the RIB first (BGP sends one as it starts)
    /// was served from the old range: here over a static binding the
    /// commit had just checked against the new one. No RIB runs in this
    /// test, so a block handed out now shows what the commit applied.
    #[test]
    fn a_dynamic_range_takes_effect_with_its_commit() {
        let labels = SharedLabelSpace::default();
        let cm = manager(&temp_path("range-now"), labels.clone());
        edit(&cm, "set mpls label-range dynamic start 30000");
        edit(&cm, "set router static mpls label 24000 nexthop 10.0.0.2");
        cm.commit_config().expect("24000 is static now");
        let block = labels.lock().alloc("bgp", 1024).expect("a block");
        assert_eq!(block.start, 30000, "not over the static binding at 24000");

        // A refused commit applies nothing.
        edit(&cm, "set mpls label-range dynamic start 40000");
        edit(&cm, "set router static mpls label 45000 nexthop 10.0.0.2");
        cm.commit_config().expect_err("45000 is dynamic");
        assert_eq!(labels.lock().dynamic_range(), (30000, 1048574));
    }

    /// Likewise a commit reserves its segment-routing blocks: a block
    /// request served before the RIB applies a new SR block must not land
    /// on it.
    #[test]
    fn a_new_sr_block_is_reserved_with_its_commit() {
        let labels = SharedLabelSpace::default();
        let cm = manager(&temp_path("block-now"), labels.clone());
        for line in [
            "set segment-routing block core global start 24000",
            "set segment-routing block core global range 100",
            "set segment-routing block core local start 30000",
            "set segment-routing block core local range 100",
        ] {
            edit(&cm, line);
        }
        cm.commit_config().expect("free labels");
        let block = labels.lock().alloc("bgp", 1024).expect("a block");
        assert_eq!(block.start, 24100, "stepped around core's SRGB");
        let block = labels.lock().alloc("bgp", 10000).expect("a block");
        assert_eq!(block.start, 30100, "stepped around core's SRLB");
    }

    /// The startup config's range is applied although its violations are
    /// only warned about, and an empty one, which only a startup config
    /// can carry, is not.
    #[test]
    fn a_startup_range_is_applied_unless_empty() {
        let path = temp_path("startup-range");
        std::fs::write(
            &path,
            "set mpls label-range dynamic start 30000\nset router static mpls label 35000 nexthop 10.0.0.2\n",
        )
        .expect("temp config written");
        let labels = SharedLabelSpace::default();
        let cm = manager(&path, labels.clone());
        cm.load_config();
        assert_eq!(labels.lock().dynamic_range(), (30000, 1048574));

        std::fs::write(
            &path,
            "set mpls label-range dynamic start 40000\nset mpls label-range dynamic end 30000\n",
        )
        .expect("temp config written");
        let labels = SharedLabelSpace::default();
        let cm = manager(&path, labels.clone());
        cm.load_config();
        let _ = std::fs::remove_file(&path);
        assert_eq!(labels.lock().dynamic_range(), (24000, 1048574));
    }

    /// A block is checked against the label blocks handed out at the
    /// commit: one over a block BGP holds is refused.
    #[test]
    fn a_block_over_labels_bgp_holds_is_refused() {
        let labels = SharedLabelSpace::default();
        let held = labels.lock().alloc("bgp", 1024).expect("a free block");
        let cm = manager(&temp_path("held"), labels);
        for line in [
            "set segment-routing block default global start 24500",
            "set segment-routing block default global range 8000",
            "set segment-routing block default local start 15000",
            "set segment-routing block default local range 1000",
        ] {
            edit(&cm, line);
        }
        let err = cm.commit_config().expect_err("a block over BGP's labels");
        assert_eq!(
            err.to_string(),
            format!(
                "the SRGB of segment-routing block default (24500-32499) covers labels bgp holds ({}-{}); the nearest free range of 8000 labels is {}-{}",
                held.start,
                held.end - 1,
                held.end,
                held.end + 7999
            )
        );
    }
}

#[cfg(test)]
mod yang_load_tests {
    use libyang::YangStore;

    /// Load the two root YANG modes (`exec`, `configure`) from the
    /// shipped `yang/` tree exactly as `ConfigManager::init` does, so a
    /// broken schema — an unresolved import, a bad `uses` / `when`, a
    /// dangling identity — fails here instead of at daemon startup
    /// (which CI's unit suite never reaches). This is the regression
    /// guard for hand-edited YANG (afi-safi groupings, augments, ...).
    fn load_mode(mode: &str) {
        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve(mode)
            .unwrap_or_else(|e| panic!("yang `{mode}` failed to load: {e:#}"));
        yang.identity_resolve();
        assert!(
            yang.find_module(mode).is_some(),
            "yang `{mode}` module missing after load",
        );
    }

    #[test]
    fn configure_mode_loads() {
        load_mode("configure");
    }

    #[test]
    fn exec_mode_loads() {
        load_mode("exec");
    }

    /// Naming-convention guard for the `enable` → `enabled` consolidation.
    /// Boolean activation leaves in zebra-owned modules are spelled
    /// `enabled` — the OpenConfig style-guide name, and already the
    /// spelling of the inherited `ietf-bgp` knobs (`afi-safi <af>
    /// enabled`). The vendored `ietf-*` modules keep their published
    /// spelling (including the remaining `leaf enable` holdout, the
    /// RFC 8177 AES key wrap, not wired to a handler), and `exec.yang`
    /// is excluded because its (commented-out)
    /// `enable` is the session privilege-promotion command, not a config
    /// boolean.
    #[test]
    fn zebra_yang_activation_leaves_are_named_enabled() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/yang");
        let mut offenders = Vec::new();
        for entry in std::fs::read_dir(dir).expect("yang dir readable") {
            let path = entry.expect("dir entry").path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            let owned = name == "config.yang"
                || name == "config-static.yang"
                || name == "configure.yang"
                || name == "vty.yang"
                || name.starts_with("zebra-");
            if !owned {
                continue;
            }
            let text = std::fs::read_to_string(&path).expect("yang file readable");
            for (lineno, line) in text.lines().enumerate() {
                let t = line.trim_start();
                if t == "leaf enable"
                    || t.starts_with("leaf enable ")
                    || t.starts_with("leaf enable{")
                {
                    offenders.push(format!("{name}:{}", lineno + 1));
                }
            }
        }
        assert!(
            offenders.is_empty(),
            "zebra-owned YANG must spell activation leaves `enabled` \
             (OpenConfig convention); found `leaf enable` at: {offenders:?}"
        );
    }

    /// The other half of the consolidation guard: every renamed activation
    /// leaf must resolve as a settable path under its new `enabled` name,
    /// so a silent schema regression (leaf dropped, grouping unwired) is
    /// caught here and not only in the BDD.
    #[test]
    fn enabled_activation_leaf_paths_parse() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .unwrap_or_else(|e| panic!("configure failed to load: {e:#}"));
        yang.identity_resolve();
        let module = yang.find_module("configure").unwrap();
        let entry = to_entry(&yang, module);

        for cmd in [
            "set router ospf area 0.0.0.0 interface eth0 enabled true",
            "set router ospf area 0.0.0.0 interface eth0 bfd enabled true",
            "set router ospf bfd enabled true",
            "set router ospf vrf blue area 0.0.0.0 interface eth0 enabled true",
            "set router ospfv3 area 0.0.0.0 interface eth0 enabled true",
            "set router ospfv3 area 0.0.0.0 interface eth0 bfd enabled true",
            "set router ospfv3 bfd enabled true",
            "set router ospfv3 vrf blue area 0.0.0.0 interface eth0 enabled true",
            "set router isis interface eth0 ipv4 enabled true",
            "set router isis interface eth0 ipv6 enabled true",
            "set router isis interface eth0 bfd enabled true",
            "set router isis bfd enabled true",
            "set router isis vrf blue interface eth0 ipv4 enabled true",
            "set router isis vrf blue interface eth0 ipv6 enabled true",
            "set router pim interface eth0 enabled true",
            "set router pim ipv6 interface eth0 enabled true",
            "set router pim vrf blue interface eth0 enabled true",
            "set router pim vrf blue ipv6 interface eth0 enabled true",
            "set router bgp bfd enabled true",
            "set router bgp neighbor 192.168.1.3 bfd enabled true",
            "set router bgp mup-c enabled true",
        ] {
            let (code, _comps, _state) = parse(cmd, entry.clone(), None, State::new());
            assert_eq!(
                code,
                ExecCode::Success,
                "should parse as a settable path: {cmd}"
            );
        }
    }

    /// Pin the `zebra-pim-tracing` augment: every `router pim tracing`
    /// category must resolve as a settable path. A new augment module that
    /// forgets to `import` into `config.yang` (or a renamed leaf) fails
    /// here in the unit suite instead of only at live apply as an "unknown
    /// key". Mirrors `enabled_activation_leaf_paths_parse`.
    #[test]
    fn pim_tracing_paths_parse() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .unwrap_or_else(|e| panic!("configure failed to load: {e:#}"));
        yang.identity_resolve();
        let module = yang.find_module("configure").unwrap();
        let entry = to_entry(&yang, module);

        for cmd in [
            "set router pim tracing all",
            "set router pim tracing neighbor",
            "set router pim tracing interface",
            "set router pim tracing membership",
            "set router pim tracing tib",
            "set router pim tracing join-prune",
            "set router pim tracing assert",
            "set router pim tracing register",
            "set router pim tracing bsr",
            "set router pim tracing mroute",
            "set router pim tracing event",
        ] {
            let (code, _comps, _state) = parse(cmd, entry.clone(), None, State::new());
            assert_eq!(
                code,
                ExecCode::Success,
                "should parse as a settable path: {cmd}"
            );
        }
    }

    /// Pin the per-VRF PIMv6 config subtree (`router pim vrf <name> ipv6
    /// …`), which the default `Pim<Ipv4>` strips to `router pim ipv6 …`
    /// and forwards to a per-VRF `Pim<Ipv6>` grandchild. A malformed
    /// duplication of the `ipv6` container fails here, not only at apply.
    #[test]
    fn pim_vrf_ipv6_paths_parse() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .unwrap_or_else(|e| panic!("configure failed to load: {e:#}"));
        yang.identity_resolve();
        let module = yang.find_module("configure").unwrap();
        let entry = to_entry(&yang, module);

        for cmd in [
            "set router pim vrf blue ipv6 interface eth0 dr-priority 20",
            "set router pim vrf blue ipv6 interface eth0 mld enabled true",
            "set router pim vrf blue ipv6 rp static 2001:db8::1",
            "set router pim vrf blue ipv6 rp static 2001:db8::1 group ff3e::/32",
        ] {
            let (code, _comps, _state) = parse(cmd, entry.clone(), None, State::new());
            assert_eq!(
                code,
                ExecCode::Success,
                "should parse as a settable path: {cmd}"
            );
        }
    }

    /// Pin the default-table PIMv6 Bootstrap Router config subtree
    /// (`router pim ipv6 bsr …`), stripped to `router pim bsr …` and
    /// forwarded to the default-table `Pim<Ipv6>`.
    #[test]
    fn pim_ipv6_bsr_paths_parse() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .unwrap_or_else(|e| panic!("configure failed to load: {e:#}"));
        yang.identity_resolve();
        let module = yang.find_module("configure").unwrap();
        let entry = to_entry(&yang, module);

        for cmd in [
            "set router pim ipv6 bsr candidate-bsr address 2001:db8::1",
            "set router pim ipv6 bsr candidate-bsr priority 200",
            "set router pim ipv6 bsr candidate-rp address 2001:db8::1",
            "set router pim ipv6 bsr candidate-rp group ff3e::/32",
            "set router pim ipv6 bsr candidate-rp priority 10",
        ] {
            let (code, _comps, _state) = parse(cmd, entry.clone(), None, State::new());
            assert_eq!(
                code,
                ExecCode::Success,
                "should parse as a settable path: {cmd}"
            );
        }
    }

    /// Regression guard for `remove-private-as`. The IETF model
    /// (`ietf-bgp`) shipped a `remove-private-as` identityref leaf on the
    /// neighbor whose IANA base this libyang can't resolve to a value
    /// set, and over which a same-named augment is forbidden (RFC 7950
    /// §7.17). zebra-rs removes that leaf from its vendored copy and owns
    /// the name with an FRR-style presence container (all four forms:
    /// bare, `all`, `replace-as`, `all replace-as`). This checks the
    /// source schema directly so a regression — the IETF leaf creeping
    /// back, a broken augment — is caught in the unit suite, not only in
    /// the BDD.
    #[test]
    fn bgp_neighbor_remove_private_as_paths_parse() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .unwrap_or_else(|e| panic!("configure failed to load: {e:#}"));
        yang.identity_resolve();
        let module = yang.find_module("configure").unwrap();
        let entry = to_entry(&yang, module);

        // The bare presence container and both modifier leaves must each
        // be a valid settable path on the neighbor.
        for cmd in [
            "set router bgp neighbor 192.168.1.3 remove-private-as",
            "set router bgp neighbor 192.168.1.3 remove-private-as all",
            "set router bgp neighbor 192.168.1.3 remove-private-as replace-as",
        ] {
            let (code, _comps, _state) = parse(cmd, entry.clone(), None, State::new());
            assert_eq!(
                code,
                ExecCode::Success,
                "should parse as a settable path: {cmd}"
            );
        }
    }

    /// `router bgp vrf X domain-id`: a DOMAIN-ID is a 4-octet and a 2-octet
    /// number (RFC 10039), and another value is refused where it is typed.
    #[test]
    fn bgp_vrf_domain_id_takes_two_numbers() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure").unwrap();
        yang.identity_resolve();
        let entry = to_entry(&yang, yang.find_module("configure").unwrap());
        for (value, taken) in [
            ("6500:1", true),
            ("0:0", true),
            ("4294967295:65535", true),
            ("4294967296:1", false),
            ("6500:65536", false),
            ("6500", false),
            ("192.0.2.1:1", false),
        ] {
            for side in ["evpn", "vpn", "local"] {
                let cmd = format!("set router bgp vrf red domain-id {side} {value}");
                let (code, _, _) = parse(&cmd, entry.clone(), None, State::new());
                assert_eq!(code == ExecCode::Success, taken, "{cmd}");
            }
        }
    }

    /// `update-source` (and its IETF spelling `transport local-address`)
    /// takes an interface name beside an address, on a neighbor, on a
    /// neighbor-group and on a per-VRF neighbor. The name arm has a
    /// pattern, which is what keeps a mistyped address an error instead
    /// of the name of an interface that never appears.
    #[test]
    fn bgp_update_source_takes_an_interface_name() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use crate::config::path_from_command;
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .unwrap_or_else(|e| panic!("configure failed to load: {e:#}"));
        yang.identity_resolve();
        let module = yang.find_module("configure").unwrap();
        let entry = to_entry(&yang, module);

        // (command, path, the value as the callback gets it)
        let accepted = [
            (
                "set router bgp neighbor 10.0.0.1 update-source 10.0.0.2",
                "/set/router/bgp/neighbor/update-source",
                "10.0.0.2",
            ),
            (
                "set router bgp neighbor 2001:db8::1 update-source 2001:db8::2",
                "/set/router/bgp/neighbor/update-source",
                "2001:db8::2",
            ),
            (
                "set router bgp neighbor 10.0.0.1 update-source Loopback0",
                "/set/router/bgp/neighbor/update-source",
                "Loopback0",
            ),
            (
                "set router bgp neighbor 10.0.0.1 update-source Loopback4096",
                "/set/router/bgp/neighbor/update-source",
                "Loopback4096",
            ),
            (
                "set router bgp neighbor 10.0.0.1 update-source Ethernet0.100",
                "/set/router/bgp/neighbor/update-source",
                "Ethernet0.100",
            ),
            // A hex-only word is a name, not the start of an IPv6 address.
            (
                "set router bgp neighbor 10.0.0.1 update-source face",
                "/set/router/bgp/neighbor/update-source",
                "face",
            ),
            (
                "set router bgp neighbor-group BGPMON update-source Loopback4096",
                "/set/router/bgp/neighbor-group/update-source",
                "Loopback4096",
            ),
            (
                "set router bgp neighbor-group BGPMON update-source 10.0.0.2",
                "/set/router/bgp/neighbor-group/update-source",
                "10.0.0.2",
            ),
            (
                "set router bgp neighbor 10.0.0.1 transport local-address Loopback0",
                "/set/router/bgp/neighbor/transport/local-address",
                "Loopback0",
            ),
            (
                "set router bgp vrf blue neighbor 10.0.0.1 update-source 10.0.0.2",
                "/set/router/bgp/vrf/neighbor/update-source",
                "10.0.0.2",
            ),
            (
                "set router bgp vrf blue neighbor 2001:db8::1 update-source 2001:db8::2",
                "/set/router/bgp/vrf/neighbor/update-source",
                "2001:db8::2",
            ),
            (
                "set router bgp vrf blue neighbor 10.0.0.1 update-source Loopback0",
                "/set/router/bgp/vrf/neighbor/update-source",
                "Loopback0",
            ),
        ];
        for (cmd, want_path, want_value) in accepted {
            let (code, _comps, state) = parse(cmd, entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "should parse: {cmd}");
            let (path, args) = path_from_command(&state.paths);
            assert_eq!(path, want_path, "path of `{cmd}`");
            assert_eq!(
                args.0.back().map(String::as_str),
                Some(want_value),
                "value of `{cmd}`"
            );
        }

        let refused = [
            // Mistyped addresses: not interface names.
            "set router bgp neighbor 10.0.0.1 update-source 10.0.0",
            "set router bgp neighbor 10.0.0.1 update-source 10.0.0.256",
            "set router bgp neighbor 10.0.0.1 update-source 2001:db8:::1",
            "set router bgp neighbor-group BGPMON update-source 10.0.0.256",
            // A prefix is not an address (FRR: "remove prefix length").
            "set router bgp neighbor 10.0.0.1 update-source 10.0.0.2/32",
            // One value.
            "set router bgp neighbor 10.0.0.1 update-source Loopback0 Loopback1",
            // The per-VRF leaf refuses the same mistakes.
            "set router bgp vrf blue neighbor 10.0.0.1 update-source 10.0.0",
            "set router bgp vrf blue neighbor 10.0.0.1 update-source 10.0.0.256",
        ];
        for cmd in refused {
            let (code, _comps, _state) = parse(cmd, entry.clone(), None, State::new());
            assert_ne!(code, ExecCode::Success, "should not parse: {cmd}");
        }
    }

    /// `update-source ?` offers `<IFNAME>` beside the address hints and
    /// the names of the interfaces there are, and a name typed in full
    /// is one complete command, not an ambiguous one: the name arm and
    /// the interface candidate of that name are the same reading.
    #[test]
    fn bgp_update_source_completion_names_interfaces() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .unwrap_or_else(|e| panic!("configure failed to load: {e:#}"));
        yang.identity_resolve();
        let module = yang.find_module("configure").unwrap();
        let entry = to_entry(&yang, module);

        // Interactive completion: the RIB's interface names are known.
        let complete = |input: &str| {
            let mut state = State::new();
            state.dynamic.insert(
                "rib:interface".to_string(),
                vec![
                    "Ethernet0".to_string(),
                    "Loopback0".to_string(),
                    "Loopback4096".to_string(),
                ],
            );
            let (code, comps, _state) = parse(input, entry.clone(), None, state);
            let names: Vec<String> = comps.into_iter().map(|c| c.name).collect();
            (code, names)
        };

        for leaf in [
            "set router bgp neighbor 10.0.0.1 update-source",
            "set router bgp neighbor-group G update-source",
            "set router bgp neighbor 10.0.0.1 transport local-address",
            "set router bgp vrf blue neighbor 10.0.0.1 update-source",
        ] {
            let (_code, names) = complete(&format!("{leaf} "));
            assert_eq!(
                names,
                [
                    "<A.B.C.D>",
                    "<IFNAME>",
                    "<X:X::X:X>",
                    "Ethernet0",
                    "Loopback0",
                    "Loopback4096",
                ],
                "`{leaf} ?`"
            );

            let (code, names) = complete(&format!("{leaf} Loopback0"));
            assert_eq!(code, ExecCode::Success, "`{leaf} Loopback0` is one command");
            assert_eq!(names, ["<IFNAME>", "Loopback0", "<cr>"]);

            // A prefix of two names is a name itself, and lists both.
            let (code, names) = complete(&format!("{leaf} Lo"));
            assert_eq!(code, ExecCode::Success);
            assert_eq!(names, ["<IFNAME>", "Loopback0", "Loopback4096", "<cr>"]);

            // An address is still read as an address, not as a name.
            let (code, names) = complete(&format!("{leaf} 10.0.0.2"));
            assert_eq!(code, ExecCode::Success);
            assert_eq!(names, ["<A.B.C.D>"]);
        }
    }

    /// RFC 7947 `route-server-client` (zebra-bgp-route-server.yang): the
    /// presence container must be settable on the global neighbor and the
    /// VRF neighbor (the group copy is pinned with the other group knobs).
    #[test]
    fn bgp_neighbor_route_server_client_paths_parse() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .unwrap_or_else(|e| panic!("configure failed to load: {e:#}"));
        yang.identity_resolve();
        let module = yang.find_module("configure").unwrap();
        let entry = to_entry(&yang, module);

        for cmd in [
            "set router bgp neighbor 192.168.1.3 route-server-client",
            "set router bgp vrf RED neighbor 192.168.1.3 route-server-client",
        ] {
            let (code, _comps, _state) = parse(cmd, entry.clone(), None, State::new());
            assert_eq!(
                code,
                ExecCode::Success,
                "should parse as a settable path: {cmd}"
            );
        }
    }

    /// RFC 8097 `rpki accept-state-community` and `send-state-community`
    /// (zebra-bgp-rpki-state-community.yang) must parse as a settable
    /// path on the global neighbor, the neighbor-group and
    /// the VRF neighbor. Pinned because the module only reaches the
    /// schema through config.yang's import list and the group / VRF
    /// imports.
    #[test]
    fn bgp_neighbor_rpki_state_community_paths_parse() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .unwrap_or_else(|e| panic!("configure failed to load: {e:#}"));
        yang.identity_resolve();
        let module = yang.find_module("configure").unwrap();
        let entry = to_entry(&yang, module);

        for cmd in [
            "set router bgp neighbor 192.168.1.3 rpki accept-state-community",
            "set router bgp neighbor-group G rpki accept-state-community",
            "set router bgp vrf RED neighbor 192.168.1.3 rpki accept-state-community",
            "set router bgp neighbor 192.168.1.3 rpki send-state-community",
            "set router bgp neighbor-group G rpki send-state-community",
            "set router bgp vrf RED neighbor 192.168.1.3 rpki send-state-community",
        ] {
            let (code, _comps, _state) = parse(cmd, entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "should parse: {cmd}");
        }
        let (code, _comps, _state) = parse(
            "set router bgp neighbor 192.168.1.3 rpki refuse-state-community",
            entry.clone(),
            None,
            State::new(),
        );
        assert_ne!(code, ExecCode::Success, "an unknown leaf must not parse");
    }

    /// RFC 9234 `otc-local-role` (zebra-bgp-otc.yang): the list keyed by
    /// an enumeration and its `strict` empty leaf must parse as settable
    /// paths on the global neighbor, the neighbor-group and the VRF
    /// neighbor — in IOS XR spelling (`otc-local-role customer strict`).
    /// Pinned because the module only reaches the schema through
    /// config.yang's import list and the group / VRF copies are separate
    /// YANG text that could drift.
    #[test]
    fn bgp_neighbor_otc_local_role_paths_parse() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .unwrap_or_else(|e| panic!("configure failed to load: {e:#}"));
        yang.identity_resolve();
        let module = yang.find_module("configure").unwrap();
        let entry = to_entry(&yang, module);

        for cmd in [
            "set router bgp neighbor 192.168.1.3 otc-local-role customer",
            "set router bgp neighbor 192.168.1.3 otc-local-role provider strict",
            "set router bgp neighbor 192.168.1.3 otc-local-role peer",
            "set router bgp neighbor 192.168.1.3 otc-local-role route-server-client",
            "set router bgp neighbor 192.168.1.3 otc-local-role route-server",
            "set router bgp neighbor-group G otc-local-role customer strict",
            "set router bgp vrf RED neighbor 192.168.1.3 otc-local-role customer",
            "set router bgp vrf RED neighbor 192.168.1.3 otc-local-role provider strict",
        ] {
            let (code, _comps, _state) = parse(cmd, entry.clone(), None, State::new());
            assert_eq!(
                code,
                ExecCode::Success,
                "should parse as a settable path: {cmd}"
            );
        }

        // A token outside the enumeration must not parse.
        let (code, _comps, _state) = parse(
            "set router bgp neighbor 192.168.1.3 otc-local-role rs-server",
            entry.clone(),
            None,
            State::new(),
        );
        assert_ne!(
            code,
            ExecCode::Success,
            "rs-server is not an otc-local-role"
        );
    }

    /// Grammar-rot guard for the per-neighbor `capability four-octet`
    /// knob (zebra-bgp-capability.yang). The augment reaches the schema
    /// only through config.yang's import list — dropping the import
    /// makes the YAML apply fail with `unknown key \`capability\``
    /// while everything else still compiles, so pin it here.
    #[test]
    fn bgp_neighbor_capability_four_octet_parses() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .unwrap_or_else(|e| panic!("configure failed to load: {e:#}"));
        yang.identity_resolve();
        let module = yang.find_module("configure").unwrap();
        let entry = to_entry(&yang, module);

        for cmd in [
            "set router bgp neighbor 192.168.1.3 capability four-octet false",
            "set router bgp neighbor 192.168.1.3 capability four-octet true",
        ] {
            let (code, _comps, _state) = parse(cmd, entry.clone(), None, State::new());
            assert_eq!(
                code,
                ExecCode::Success,
                "should parse as a settable path: {cmd}"
            );
        }
    }

    /// Regression guard for the per-neighbor `attach-unknown-attribute`
    /// debug knob (zebra-bgp-unknown-attr.yang). The string-valued leaf —
    /// whose `<type>:<flags>:<value-hex>` value contains colons — must
    /// parse as a settable path on the neighbor (the `set` subtree is what
    /// `parse()` resolves here; the `delete` subtree, like every other
    /// per-neighbor leaf, is exercised by the runtime diff engine, not by
    /// this harness). Pins the augment + leaf so a broken schema is caught
    /// in the unit suite, not only in the `@bgp_unknown_attr_transitive` BDD.
    #[test]
    fn bgp_neighbor_attach_unknown_attribute_paths_parse() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .unwrap_or_else(|e| panic!("configure failed to load: {e:#}"));
        yang.identity_resolve();
        let module = yang.find_module("configure").unwrap();
        let entry = to_entry(&yang, module);

        let cmd = "set router bgp neighbor 192.168.0.2 attach-unknown-attribute 250:192:deadbeef";
        let (code, _comps, _state) = parse(cmd, entry.clone(), None, State::new());
        assert_eq!(
            code,
            ExecCode::Success,
            "should parse as a settable path: {cmd}"
        );
    }

    /// Regression guard for the per-VRF MUP `segment` list
    /// (zebra-bgp-vrf.yang). `mup-ext-comm` moved from a sibling leaf of
    /// `segment` to a child leaf of the `segment direct` list entry, so the
    /// key-only `segment direct` / `segment interwork` entries and the
    /// nested `mup-ext-comm` leaf must each parse as settable paths. Pins
    /// the new shape (`segment <type> { mup-ext-comm <2:4>; }`) so a broken
    /// list key or a stale callback path is caught in the unit suite, not
    /// only in the `@bgp_mup_segment_dsd` / `@bgp_mup_st2_base` BDDs.
    #[test]
    fn bgp_vrf_mup_segment_paths_parse() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .unwrap_or_else(|e| panic!("configure failed to load: {e:#}"));
        yang.identity_resolve();
        let module = yang.find_module("configure").unwrap();
        let entry = to_entry(&yang, module);

        for cmd in [
            "set router bgp vrf N3 afi-safi mup dataplane end-dt46",
            "set router bgp vrf N3 afi-safi mup dataplane gtp",
            "set router bgp vrf N3 afi-safi mup segment direct",
            "set router bgp vrf N3 afi-safi mup segment interwork",
            "set router bgp vrf N3 afi-safi mup segment direct mup-ext-comm 1:20",
            "set router bgp vrf N3 afi-safi mup segment interwork prefix 10.60.0.0/16",
            "set router bgp vrf N3 afi-safi mup segment interwork lookup-network-instance N3",
        ] {
            let (code, _comps, _state) = parse(cmd, entry.clone(), None, State::new());
            assert_eq!(
                code,
                ExecCode::Success,
                "should parse as a settable path: {cmd}"
            );
        }
    }

    /// Regression guard for the RFC 9524 SR-P2MP `replication-segment` grammar
    /// (config.yang `segment-routing replication-segment`). Pins the segment
    /// leaves and the nested `branch` list (key + `nexthop-id` leaf) so a
    /// broken list key or a stale callback path fails in the unit suite, not
    /// only in the `@cradle_srv6_replicate*` BDDs. Mirrors the tee wired in
    /// `rib/segment_routing/repl_seg.rs`.
    #[test]
    fn srv6_replication_segment_paths_parse() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .unwrap_or_else(|e| panic!("configure failed to load: {e:#}"));
        yang.identity_resolve();
        let module = yang.find_module("configure").unwrap();
        let entry = to_entry(&yang, module);

        for cmd in [
            "set segment-routing replication-segment TREE1",
            "set segment-routing replication-segment TREE1 sid fd00:b::5",
            "set segment-routing replication-segment TREE1 hop-limit-threshold 0",
            "set segment-routing replication-segment TREE1 branch fd00:1::100",
            "set segment-routing replication-segment TREE1 branch fd00:2::100 nexthop-id 7",
        ] {
            let (code, _comps, _state) = parse(cmd, entry.clone(), None, State::new());
            assert_eq!(
                code,
                ExecCode::Success,
                "should parse as a settable path: {cmd}"
            );
        }
    }

    /// Regression guard for the BGP SR Policy `steering-mode` grammar
    /// (zebra-bgp-sr-policy.yang). Pins the enum leaf so a broken
    /// enumeration or a stale callback path is caught in the unit suite,
    /// not only in the `@bgp_sr_policy_bsid_steering` BDD. Also re-pins a
    /// couple of the existing policy leaves alongside it.
    #[test]
    fn bgp_sr_policy_steering_mode_paths_parse() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .unwrap_or_else(|e| panic!("configure failed to load: {e:#}"));
        yang.identity_resolve();
        let module = yang.find_module("configure").unwrap();
        let entry = to_entry(&yang, module);

        for cmd in [
            "set router bgp sr-policy steering-mode segment-list",
            "set router bgp sr-policy steering-mode binding-sid",
            "set router bgp sr-policy policy GREEN color 100",
            "set router bgp sr-policy policy GREEN binding-sid-label 16100",
        ] {
            let (code, _comps, _state) = parse(cmd, entry.clone(), None, State::new());
            assert_eq!(
                code,
                ExecCode::Success,
                "should parse as a settable path: {cmd}"
            );
        }
    }

    /// Regression guard for the per-VRF redistribute grammar
    /// (zebra-bgp-vrf.yang `afi-safi {ipv4,ipv6} redistribute
    /// {connected,static}`). Pins the new bare-presence paths so a
    /// broken grouping or a stale callback path is caught in the unit
    /// suite, not only in the `@bgp_vrf_redistribute` BDD.
    #[test]
    fn bgp_vrf_redistribute_paths_parse() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .unwrap_or_else(|e| panic!("configure failed to load: {e:#}"));
        yang.identity_resolve();
        let module = yang.find_module("configure").unwrap();
        let entry = to_entry(&yang, module);

        for cmd in [
            "set router bgp vrf N3 afi-safi ipv4 redistribute connected",
            "set router bgp vrf N3 afi-safi ipv4 redistribute static",
            "set router bgp vrf N3 afi-safi ipv4 redistribute ospf",
            "set router bgp vrf N3 afi-safi ipv4 redistribute isis",
            "set router bgp vrf N3 afi-safi ipv6 redistribute connected",
            "set router bgp vrf N3 afi-safi ipv6 redistribute static",
            "set router bgp vrf N3 afi-safi ipv6 redistribute ospf",
            "set router bgp vrf N3 afi-safi ipv6 redistribute isis",
        ] {
            let (code, _comps, _state) = parse(cmd, entry.clone(), None, State::new());
            assert_eq!(
                code,
                ExecCode::Success,
                "should parse as a settable path: {cmd}"
            );
        }
    }

    /// Regression guard for the per-VRF CE-neighbor `afi-safi <fam> enabled`
    /// activation (zebra-bgp-vrf.yang `bgp-vrf-neighbor` grouping). The knob
    /// is the per-VRF equivalent of the global neighbor's
    /// `/router/bgp/neighbor/afi-safi/enabled`; only the unicast families
    /// (`ipv4`, `ipv6`) are reachable. Pins the path so a broken `uses
    /// zas:afi-safi-unicast` or a stale callback registration is caught in
    /// the unit suite, not only the IPv6 PE-CE BDD.
    #[test]
    fn bgp_vrf_neighbor_afi_safi_enabled_paths_parse() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .unwrap_or_else(|e| panic!("configure failed to load: {e:#}"));
        yang.identity_resolve();
        let module = yang.find_module("configure").unwrap();
        let entry = to_entry(&yang, module);

        for cmd in [
            "set router bgp vrf VRF1 neighbor 2001:db8::2 remote-as 65001",
            "set router bgp vrf VRF1 neighbor 2001:db8::2 afi-safi ipv6 enabled true",
            "set router bgp vrf VRF1 neighbor 2001:db8::2 afi-safi ipv4 enabled true",
            "set router bgp vrf VRF1 neighbor 192.0.2.2 afi-safi ipv4 enabled false",
        ] {
            let (code, _comps, _state) = parse(cmd, entry.clone(), None, State::new());
            assert_eq!(
                code,
                ExecCode::Success,
                "should parse as a settable path: {cmd}"
            );
        }
    }

    /// Regression guard for OSPFv2 `redistribute bgp` (config.yang) at both
    /// the instance level and the per-VRF instance level — the L3VPN PE-CE
    /// down direction (PE injects VPNv4 routes into the CE-facing OSPF as
    /// Type-5 AS-External LSAs). Pins the new paths so a broken container or
    /// a stale callback registration is caught in the unit suite.
    #[test]
    fn ospf_redistribute_bgp_paths_parse() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .unwrap_or_else(|e| panic!("configure failed to load: {e:#}"));
        yang.identity_resolve();
        let module = yang.find_module("configure").unwrap();
        let entry = to_entry(&yang, module);

        for cmd in [
            "set router ospf redistribute bgp",
            "set router ospf redistribute bgp metric 30",
            "set router ospf redistribute bgp metric-type type-1",
            "set router ospf vrf vrf-cust redistribute bgp",
            "set router ospf vrf vrf-cust redistribute bgp metric 30",
            "set router ospf vrf vrf-cust redistribute connected",
            "set router ospfv3 redistribute bgp",
            "set router ospfv3 redistribute bgp metric 30",
            "set router ospfv3 redistribute bgp metric-type type-1",
            "set router ospfv3 vrf vrf-cust redistribute bgp",
            "set router ospfv3 vrf vrf-cust redistribute bgp metric 30",
        ] {
            let (code, _comps, _state) = parse(cmd, entry.clone(), None, State::new());
            assert_eq!(
                code,
                ExecCode::Success,
                "should parse as a settable path: {cmd}"
            );
        }
    }

    /// Regression guard for the per-VRF MUP `route` list (zebra-bgp-vrf.yang).
    /// Both ST bindings now live under `afi-safi mup route {st1|st2}`
    /// (collapsed enum-keyed list): st1 (downlink / N6) and st2 (uplink /
    /// N3), each with a `network-instance`, and st2 additionally with a
    /// `mup-ext-comm`. Pins the new shape so a broken list key or a stale
    /// callback path is caught in the unit suite, not only in the
    /// `@bgp_mup_st2_base` / `@bgp_mup_e2e` BDDs.
    #[test]
    fn bgp_vrf_mup_route_paths_parse() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .unwrap_or_else(|e| panic!("configure failed to load: {e:#}"));
        yang.identity_resolve();
        let module = yang.find_module("configure").unwrap();
        let entry = to_entry(&yang, module);

        for cmd in [
            "set router bgp vrf N6 afi-safi mup route st1 network-instance access",
            "set router bgp vrf N3 afi-safi mup route st2 network-instance core",
            "set router bgp vrf N3 afi-safi mup route st2 mup-ext-comm 1:30",
        ] {
            let (code, _comps, _state) = parse(cmd, entry.clone(), None, State::new());
            assert_eq!(
                code,
                ExecCode::Success,
                "should parse as a settable path: {cmd}"
            );
        }
    }

    /// The RFC 9251 Type-7/8 debug-origination surface
    /// (`clear bgp debug igmp-{join,leave}-sync-{originate,withdraw} <spec>`,
    /// zebra-bgp-clear.yang) must parse as a complete exec path against the
    /// configure tree — the `clear` augment lives there. Guards the
    /// hand-written grammar (the `debug` container + the single comma-spec
    /// list key) so a regression is caught in the unit suite, not only the
    /// `@bgp_evpn_igmp_sync` BDD.
    #[test]
    fn bgp_clear_debug_igmp_sync_paths_parse() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .unwrap_or_else(|e| panic!("configure failed to load: {e:#}"));
        yang.identity_resolve();
        let module = yang.find_module("configure").unwrap();
        let entry = to_entry(&yang, module);

        for (cmd, want_path, want_arg0) in [
            (
                "clear bgp debug igmp-join-sync-originate 10,00:01:02:03:04:05:06:07:08:09,239.1.1.1",
                "/clear/bgp/debug/igmp-join-sync-originate",
                "10,00:01:02:03:04:05:06:07:08:09,239.1.1.1",
            ),
            (
                "clear bgp debug igmp-leave-sync-originate 10,00:01:02:03:04:05:06:07:08:09,232.1.1.1,192.0.2.9",
                "/clear/bgp/debug/igmp-leave-sync-originate",
                "10,00:01:02:03:04:05:06:07:08:09,232.1.1.1,192.0.2.9",
            ),
        ] {
            let (code, _comps, state) = parse(cmd, entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "should parse: {cmd}");
            let (path, mut args) = crate::config::path_from_command(&state.paths);
            assert_eq!(path, want_path, "path for: {cmd}");
            assert_eq!(
                args.string().as_deref(),
                Some(want_arg0),
                "spec arg for: {cmd}"
            );
        }
    }

    /// `router isis afi-safi <ipv4|ipv6>` is dead config unless it carries
    /// a `network` or `redistribute` child — IS-IS does per-AFI enable
    /// per-interface, the list only holds those. The list is tagged
    /// `ext:non-empty` so a key-only entry is rejected at commit. This
    /// drives the real schema end to end (proving the extension flows
    /// YANG -> Entry -> CommandPath -> Config) and checks that a bare entry
    /// fails `validate` while a child-bearing entry passes.
    #[test]
    fn isis_afi_safi_bare_entry_is_rejected() {
        use crate::config::ExecCode;
        use crate::config::configs::set;
        use crate::config::parse::{State, parse};
        use crate::config::{Config, paths::path_try_trim};
        use libyang::to_entry;
        use std::rc::Rc;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .unwrap_or_else(|e| panic!("configure failed to load: {e:#}"));
        yang.identity_resolve();
        let module = yang.find_module("configure").unwrap();
        let entry = to_entry(&yang, module);
        // The diff/apply layer parses config lines against the `set`
        // subtree (no leading `set` keyword), so do the same here.
        let set_entry = entry
            .dir
            .borrow()
            .iter()
            .find(|e| e.name == "set")
            .cloned()
            .expect("configure mode has a `set` entry");

        let validate_errors = |cmd: &str| -> Vec<String> {
            let (code, _comps, state) = parse(cmd, set_entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "should parse: {cmd}");
            let root = Rc::new(Config::new("".to_string(), None));
            set(path_try_trim("set", state.paths), root.clone());
            let mut errors = Vec::new();
            root.validate(&mut errors);
            errors
        };

        // Bare entry → rejected.
        let errors = validate_errors("router isis afi-safi ipv4");
        assert!(
            errors
                .iter()
                .any(|e| e.contains("afi-safi ipv4") && e.contains("network or redistribute")),
            "bare `afi-safi ipv4` must be rejected, got: {errors:?}"
        );

        // network / redistribute children → validate clean.
        for cmd in [
            "router isis afi-safi ipv4 network 10.0.0.0/24",
            "router isis afi-safi ipv6 redistribute connected",
        ] {
            let errors = validate_errors(cmd);
            assert!(
                errors.is_empty(),
                "should validate clean: {cmd}, got: {errors:?}"
            );
        }
    }

    /// Companion to `isis_afi_safi_bare_entry_is_rejected`: deleting the
    /// last child of an afi-safi entry must prune the now-empty entry, so
    /// the bare `afi-safi <name>` doesn't linger and trip `ext:non-empty`
    /// at the next commit. Drives the real schema (set then delete) and
    /// checks the tree is clean and the node is gone.
    #[test]
    fn isis_afi_safi_delete_last_child_prunes_entry() {
        use crate::config::ExecCode;
        use crate::config::configs::{delete, set};
        use crate::config::parse::{State, parse};
        use crate::config::{Config, paths::path_try_trim};
        use libyang::to_entry;
        use std::rc::Rc;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .unwrap_or_else(|e| panic!("configure failed to load: {e:#}"));
        yang.identity_resolve();
        let module = yang.find_module("configure").unwrap();
        let entry = to_entry(&yang, module);
        let set_entry = entry
            .dir
            .borrow()
            .iter()
            .find(|e| e.name == "set")
            .cloned()
            .expect("configure mode has a `set` entry");

        let paths = |cmd: &str| {
            let (code, _comps, state) = parse(cmd, set_entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "should parse: {cmd}");
            path_try_trim("set", state.paths)
        };

        let root = Rc::new(Config::new("".to_string(), None));
        let line = "router isis afi-safi ipv4 network 10.0.0.1/32";
        set(paths(line), root.clone());
        delete(paths(line), root.clone());

        // No bare afi-safi entry left → validates clean.
        let mut errors = Vec::new();
        root.validate(&mut errors);
        assert!(
            errors.is_empty(),
            "tree must validate clean after set+delete, got: {errors:?}"
        );

        // And the afi-safi node itself is gone (not a key-only leftover).
        let leftover = root
            .lookup(&"router".to_string())
            .and_then(|r| r.lookup(&"isis".to_string()))
            .and_then(|i| i.lookup(&"afi-safi".to_string()));
        assert!(
            leftover.is_none(),
            "afi-safi node must be pruned after its last child is deleted"
        );
    }

    /// `router isis segment-routing {mpls|srv6}` is a YANG `choice`:
    /// setting one dataplane case must implicitly delete the other from
    /// the candidate store (RFC 7950 §7.9.3). Drives the real schema end
    /// to end — choice/case metadata flows YANG -> Entry ->
    /// CommandPath.choice_exclude -> the `config_set_dir` purge — and
    /// checks both switch directions, including a child-bearing case
    /// (srv6 + locator) being fully removed.
    #[test]
    fn isis_sr_dataplane_choice_is_exclusive() {
        use crate::config::ExecCode;
        use crate::config::configs::set;
        use crate::config::parse::{State, parse};
        use crate::config::{Config, paths::path_try_trim};
        use libyang::to_entry;
        use std::rc::Rc;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .unwrap_or_else(|e| panic!("configure failed to load: {e:#}"));
        yang.identity_resolve();
        let module = yang.find_module("configure").unwrap();
        let entry = to_entry(&yang, module);
        let set_entry = entry
            .dir
            .borrow()
            .iter()
            .find(|e| e.name == "set")
            .cloned()
            .expect("configure mode has a `set` entry");

        let root = Rc::new(Config::new("".to_string(), None));
        let run = |cmd: &str| {
            let (code, _comps, state) = parse(cmd, set_entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "should parse: {cmd}");
            set(path_try_trim("set", state.paths), root.clone());
        };
        let listing = || {
            let mut out = String::new();
            root.list(&mut out);
            out
        };

        run("router isis segment-routing mpls");
        assert!(listing().contains("segment-routing mpls"));

        // mpls -> srv6: the mpls case must be purged by the set.
        run("router isis segment-routing srv6 locator LOC1");
        let out = listing();
        assert!(out.contains("segment-routing srv6 locator LOC1"), "{out}");
        assert!(
            !out.contains("segment-routing mpls"),
            "mpls case must be auto-cleared by setting srv6, got:\n{out}"
        );

        // srv6 -> mpls: the whole srv6 subtree (locator child included)
        // must go, not just the container line.
        run("router isis segment-routing mpls");
        let out = listing();
        assert!(out.contains("segment-routing mpls"), "{out}");
        assert!(
            !out.contains("srv6"),
            "srv6 case (and its locator child) must be auto-cleared by setting mpls, got:\n{out}"
        );
    }

    /// `router ospfv3 segment-routing {mpls|srv6}` is the same YANG
    /// `choice` as the IS-IS one (RFC 8666 SR-MPLS vs RFC 9513 SRv6 —
    /// one instance advertises one dataplane). Checks both switch
    /// directions, and that the purge is scoped to the choice's own
    /// parent: OSPFv2's `segment-routing mpls` (same node names, no
    /// choice — OSPFv2 has no SRv6 sibling) must survive an OSPFv3 case
    /// switch untouched.
    #[test]
    fn ospfv3_sr_dataplane_choice_is_exclusive() {
        use crate::config::ExecCode;
        use crate::config::configs::set;
        use crate::config::parse::{State, parse};
        use crate::config::{Config, paths::path_try_trim};
        use libyang::to_entry;
        use std::rc::Rc;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .unwrap_or_else(|e| panic!("configure failed to load: {e:#}"));
        yang.identity_resolve();
        let module = yang.find_module("configure").unwrap();
        let entry = to_entry(&yang, module);
        let set_entry = entry
            .dir
            .borrow()
            .iter()
            .find(|e| e.name == "set")
            .cloned()
            .expect("configure mode has a `set` entry");

        let root = Rc::new(Config::new("".to_string(), None));
        let run = |cmd: &str| {
            let (code, _comps, state) = parse(cmd, set_entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "should parse: {cmd}");
            set(path_try_trim("set", state.paths), root.clone());
        };
        let listing = || {
            let mut out = String::new();
            root.list(&mut out);
            out
        };

        // The OSPFv2 sibling shares the container/case node names but
        // lives under a different parent — the v3 case switches below
        // must never reach it.
        run("router ospf segment-routing mpls");
        run("router ospfv3 segment-routing mpls");
        assert!(listing().contains("router ospfv3 segment-routing mpls"));

        // mpls -> srv6: the v3 mpls case is purged; v2 is untouched.
        run("router ospfv3 segment-routing srv6 locator LOC1");
        let out = listing();
        assert!(
            out.contains("router ospfv3 segment-routing srv6 locator LOC1"),
            "{out}"
        );
        assert!(
            !out.contains("router ospfv3 segment-routing mpls"),
            "v3 mpls case must be auto-cleared by setting srv6, got:\n{out}"
        );
        assert!(
            out.contains("router ospf segment-routing mpls"),
            "OSPFv2's segment-routing mpls must survive the v3 case switch, got:\n{out}"
        );

        // srv6 -> mpls: the whole srv6 subtree (locator child included)
        // must go.
        run("router ospfv3 segment-routing mpls");
        let out = listing();
        assert!(out.contains("router ospfv3 segment-routing mpls"), "{out}");
        assert!(
            !out.contains("srv6"),
            "v3 srv6 case (and its locator child) must be auto-cleared by setting mpls, got:\n{out}"
        );
    }

    /// `router static ipv4 route <prefix>` carries no forwarding info on its
    /// own, so the route list is tagged `ext:non-empty "nexthop"`: a bare
    /// entry is rejected at commit, and deleting its last child prunes it.
    /// Same generic machinery as the IS-IS afi-safi case — this pins the
    /// `config-static.yang` tags through the real schema.
    #[test]
    fn static_route_bare_entry_rejected_and_pruned() {
        use crate::config::ExecCode;
        use crate::config::configs::{delete, set};
        use crate::config::parse::{State, parse};
        use crate::config::{Config, paths::path_try_trim};
        use libyang::to_entry;
        use std::rc::Rc;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .unwrap_or_else(|e| panic!("configure failed to load: {e:#}"));
        yang.identity_resolve();
        let module = yang.find_module("configure").unwrap();
        let entry = to_entry(&yang, module);
        let set_entry = entry
            .dir
            .borrow()
            .iter()
            .find(|e| e.name == "set")
            .cloned()
            .expect("configure mode has a `set` entry");
        let paths = |cmd: &str| {
            let (code, _comps, state) = parse(cmd, set_entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "should parse: {cmd}");
            path_try_trim("set", state.paths)
        };
        let validate_errors = |line: &[crate::config::CommandPath]| -> Vec<String> {
            let root = Rc::new(Config::new("".to_string(), None));
            set(line.to_vec(), root.clone());
            let mut errors = Vec::new();
            root.validate(&mut errors);
            errors
        };

        // Bare `route 10.0.0.1/32` → rejected.
        let errors = validate_errors(&paths("router static ipv4 route 10.0.0.1/32"));
        assert!(
            errors
                .iter()
                .any(|e| e.contains("route 10.0.0.1/32") && e.contains("nexthop")),
            "bare static route must be rejected, got: {errors:?}"
        );

        // With a nexthop child → validates clean.
        let errors = validate_errors(&paths(
            "router static ipv4 route 10.0.0.1/32 nexthop 10.0.0.254",
        ));
        assert!(
            errors.is_empty(),
            "route with a nexthop must validate clean, got: {errors:?}"
        );

        // set route+nexthop, then delete the nexthop → bare route is pruned.
        let root = Rc::new(Config::new("".to_string(), None));
        let line = paths("router static ipv4 route 10.0.0.1/32 nexthop 10.0.0.254");
        set(line.clone(), root.clone());
        delete(line, root.clone());
        let mut errors = Vec::new();
        root.validate(&mut errors);
        assert!(
            errors.is_empty(),
            "tree must validate clean after set+delete, got: {errors:?}"
        );
        let leftover = root
            .lookup(&"router".to_string())
            .and_then(|r| r.lookup(&"static".to_string()))
            .and_then(|s| s.lookup(&"ipv4".to_string()))
            .and_then(|v4| v4.lookup(&"route".to_string()));
        assert!(
            leftover.is_none(),
            "static route node must be pruned after its last child is deleted"
        );
    }

    /// `router bgp neighbor <addr>` is dead config on its own — without a
    /// `remote-as` it can never form a session. The address-keyed neighbor
    /// list is tagged `ext:non-empty "remote-as"`: a bare entry is rejected
    /// at commit, and deleting its last child prunes it. Same generic
    /// machinery as the IS-IS afi-safi / static-route cases — this pins the
    /// `ietf-bgp` neighbor tag through the real schema.
    #[test]
    fn bgp_neighbor_bare_entry_rejected_and_pruned() {
        use crate::config::ExecCode;
        use crate::config::configs::{delete, set};
        use crate::config::parse::{State, parse};
        use crate::config::{Config, paths::path_try_trim};
        use libyang::to_entry;
        use std::rc::Rc;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .unwrap_or_else(|e| panic!("configure failed to load: {e:#}"));
        yang.identity_resolve();
        let module = yang.find_module("configure").unwrap();
        let entry = to_entry(&yang, module);
        let set_entry = entry
            .dir
            .borrow()
            .iter()
            .find(|e| e.name == "set")
            .cloned()
            .expect("configure mode has a `set` entry");
        let paths = |cmd: &str| {
            let (code, _comps, state) = parse(cmd, set_entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "should parse: {cmd}");
            path_try_trim("set", state.paths)
        };
        let validate_errors = |line: &[crate::config::CommandPath]| -> Vec<String> {
            let root = Rc::new(Config::new("".to_string(), None));
            set(line.to_vec(), root.clone());
            let mut errors = Vec::new();
            root.validate(&mut errors);
            errors
        };

        // Bare `neighbor 192.168.1.3` → rejected.
        let errors = validate_errors(&paths("router bgp neighbor 192.168.1.3"));
        assert!(
            errors
                .iter()
                .any(|e| e.contains("neighbor 192.168.1.3") && e.contains("remote-as")),
            "bare bgp neighbor must be rejected, got: {errors:?}"
        );

        // With a remote-as child → validates clean.
        let errors = validate_errors(&paths("router bgp neighbor 192.168.1.3 remote-as 65000"));
        assert!(
            errors.is_empty(),
            "neighbor with a remote-as must validate clean, got: {errors:?}"
        );

        // set neighbor+remote-as, then delete remote-as → bare neighbor is pruned.
        let root = Rc::new(Config::new("".to_string(), None));
        let line = paths("router bgp neighbor 192.168.1.3 remote-as 65000");
        set(line.clone(), root.clone());
        delete(line, root.clone());
        let mut errors = Vec::new();
        root.validate(&mut errors);
        assert!(
            errors.is_empty(),
            "tree must validate clean after set+delete, got: {errors:?}"
        );
        let leftover = root
            .lookup(&"router".to_string())
            .and_then(|r| r.lookup(&"bgp".to_string()))
            .and_then(|b| b.lookup(&"neighbor".to_string()));
        assert!(
            leftover.is_none(),
            "bgp neighbor node must be pruned after its last child is deleted"
        );
    }

    /// The two other BGP peer lists are dead config when bare, same as the
    /// address-keyed `neighbor`: `interface-neighbor <ifname>` (IPv6
    /// unnumbered) can't materialize a peer without a `remote-as` /
    /// `neighbor-group`, and `dynamic-neighbors listen-range <prefix>`
    /// synthesizes nothing without a `neighbor-group`. Both are tagged
    /// `ext:non-empty`, so a bare entry is rejected at commit and pruned when
    /// its last child is deleted. For `listen-range` this `ext:non-empty`
    /// replaces the old `mandatory true` on `neighbor-group` (its only child),
    /// unifying on one mechanism and adding the prune. Drives the real schema.
    #[test]
    fn bgp_unnumbered_and_dynamic_bare_entries_rejected_and_pruned() {
        use crate::config::ExecCode;
        use crate::config::configs::{delete, set};
        use crate::config::parse::{State, parse};
        use crate::config::{Config, paths::path_try_trim};
        use libyang::to_entry;
        use std::rc::Rc;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .unwrap_or_else(|e| panic!("configure failed to load: {e:#}"));
        yang.identity_resolve();
        let module = yang.find_module("configure").unwrap();
        let entry = to_entry(&yang, module);
        let set_entry = entry
            .dir
            .borrow()
            .iter()
            .find(|e| e.name == "set")
            .cloned()
            .expect("configure mode has a `set` entry");
        let paths = |cmd: &str| {
            let (code, _comps, state) = parse(cmd, set_entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "should parse: {cmd}");
            path_try_trim("set", state.paths)
        };
        let validate_errors = |line: &[crate::config::CommandPath]| -> Vec<String> {
            let root = Rc::new(Config::new("".to_string(), None));
            set(line.to_vec(), root.clone());
            let mut errors = Vec::new();
            root.validate(&mut errors);
            errors
        };
        // (bare cmd + reject-hint, child-bearing cmd, lookup path to the list)
        let cases = [
            (
                "router bgp interface-neighbor eth0",
                "remote-as or neighbor-group",
                "router bgp interface-neighbor eth0 remote-as 65000",
                ["bgp", "interface-neighbor"],
            ),
            (
                "router bgp dynamic-neighbors listen-range 10.1.0.0/24",
                "neighbor-group",
                "router bgp dynamic-neighbors listen-range 10.1.0.0/24 neighbor-group LEAF",
                ["bgp", "dynamic-neighbors"],
            ),
        ];
        for (bare, hint, with_child, _) in &cases {
            // Bare entry → rejected with exactly one error (no double-report).
            let errors = validate_errors(&paths(bare));
            assert_eq!(
                errors.len(),
                1,
                "bare `{bare}` → one error, got: {errors:?}"
            );
            assert!(
                errors[0].contains(hint),
                "bare `{bare}` must be rejected with `{hint}`, got: {errors:?}"
            );
            // With a child → validates clean.
            let errors = validate_errors(&paths(with_child));
            assert!(
                errors.is_empty(),
                "`{with_child}` must validate clean, got: {errors:?}"
            );
        }

        // set entry+child, then delete the child → the bare entry is pruned
        // (so the next commit doesn't re-reject it).
        for (_, _, with_child, lookup) in &cases {
            let root = Rc::new(Config::new("".to_string(), None));
            let line = paths(with_child);
            set(line.clone(), root.clone());
            delete(line, root.clone());
            let mut errors = Vec::new();
            root.validate(&mut errors);
            assert!(
                errors.is_empty(),
                "tree must validate clean after set+delete of `{with_child}`, got: {errors:?}"
            );
            let leftover = root
                .lookup(&"router".to_string())
                .and_then(|r| r.lookup(&lookup[0].to_string()))
                .and_then(|b| b.lookup(&lookup[1].to_string()));
            // dynamic-neighbors is a plain container (always present once
            // touched); interface-neighbor is a list that must be gone.
            if lookup[1] == "interface-neighbor" {
                assert!(
                    leftover.is_none(),
                    "interface-neighbor node must be pruned after its last child is deleted"
                );
            } else {
                // The listen-range entry under the container must be gone.
                let range = leftover.and_then(|d| d.lookup(&"listen-range".to_string()));
                assert!(
                    range.is_none(),
                    "listen-range entry must be pruned after its last child is deleted"
                );
            }
        }
    }

    /// The BGP `redistribute` presence containers (global per-AFI and
    /// per-VRF per-family) are dead config when bare — presence alone
    /// redistributes nothing; the source children (`connected` / `static` /
    /// `ospf` / `isis`) carry the intent. Both are tagged `ext:non-empty`,
    /// exercising the presence-container arm of the machinery (the list
    /// cases above ride the key-entry arm): a bare container is rejected at
    /// commit and pruned when its last source is deleted. Drives the real
    /// schema.
    #[test]
    fn bgp_redistribute_bare_container_rejected_and_pruned() {
        use crate::config::ExecCode;
        use crate::config::configs::{delete, set};
        use crate::config::parse::{State, parse};
        use crate::config::{Config, paths::path_try_trim};
        use libyang::to_entry;
        use std::rc::Rc;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .unwrap_or_else(|e| panic!("configure failed to load: {e:#}"));
        yang.identity_resolve();
        let module = yang.find_module("configure").unwrap();
        let entry = to_entry(&yang, module);
        let set_entry = entry
            .dir
            .borrow()
            .iter()
            .find(|e| e.name == "set")
            .cloned()
            .expect("configure mode has a `set` entry");
        let paths = |cmd: &str| {
            let (code, _comps, state) = parse(cmd, set_entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "should parse: {cmd}");
            path_try_trim("set", state.paths)
        };
        let validate_errors = |line: &[crate::config::CommandPath]| -> Vec<String> {
            let root = Rc::new(Config::new("".to_string(), None));
            set(line.to_vec(), root.clone());
            let mut errors = Vec::new();
            root.validate(&mut errors);
            errors
        };

        for (bare, with_child) in [
            (
                "router bgp afi-safi ipv4 redistribute",
                "router bgp afi-safi ipv4 redistribute connected",
            ),
            (
                "router bgp vrf blue afi-safi ipv4 redistribute",
                "router bgp vrf blue afi-safi ipv4 redistribute static",
            ),
        ] {
            // Bare `redistribute` → rejected with the source hint.
            let errors = validate_errors(&paths(bare));
            assert!(
                errors
                    .iter()
                    .any(|e| e.contains("redistribute")
                        && e.contains("connected, static, ospf or isis")),
                "bare `{bare}` must be rejected, got: {errors:?}"
            );

            // With a source child → validates clean.
            let errors = validate_errors(&paths(with_child));
            assert!(
                errors.is_empty(),
                "`{with_child}` must validate clean, got: {errors:?}"
            );

            // set + delete of the only source → the container is pruned,
            // leaving no bare `redistribute` to fail the next commit.
            let root = Rc::new(Config::new("".to_string(), None));
            let line = paths(with_child);
            set(line.clone(), root.clone());
            delete(line, root.clone());
            let mut errors = Vec::new();
            root.validate(&mut errors);
            assert!(
                errors.is_empty(),
                "tree must validate clean after set+delete of `{with_child}`, got: {errors:?}"
            );
            // Walk down from `router bgp` and assert no `redistribute`
            // node survives anywhere on the path (global: under the
            // afi-safi entry; VRF: under the family container — both
            // subtrees cascade away entirely once emptied).
            fn find_redistribute(c: &Rc<Config>) -> bool {
                if c.name == "redistribute" {
                    return true;
                }
                c.configs.borrow().iter().any(find_redistribute)
                    || c.keys.borrow().iter().any(find_redistribute)
            }
            assert!(
                !find_redistribute(&root),
                "redistribute container must be pruned after its last source is deleted"
            );
        }
    }

    /// Mirror SID egress-protection config paths
    /// (`draft-ietf-rtgwg-srv6-egress-protection`, config.yang). vtyctl
    /// apply is garbage-tolerant, so an unwired list / key / leaf would
    /// silently no-op at apply time — pin each settable path so the
    /// `egress-protection/protect` list (ipv6-prefix key, the mirror-sid
    /// / via-vrf / dataplane leaves and the srv6|mpls enum) stays valid.
    #[test]
    fn isis_egress_protection_paths_parse() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .unwrap_or_else(|e| panic!("configure failed to load: {e:#}"));
        yang.identity_resolve();
        let module = yang.find_module("configure").unwrap();
        let entry = to_entry(&yang, module);

        for cmd in [
            "set router isis egress-protection protect 2001:db8:a3:1::/64",
            "set router isis egress-protection protect 2001:db8:a3:1::/64 mirror-sid 2001:db8:a4:1::3",
            "set router isis egress-protection protect 2001:db8:a3:1::/64 via-vrf cust",
            "set router isis egress-protection protect 2001:db8:a3:1::/64 dataplane srv6",
            "set router isis egress-protection protect 2001:db8:a3:1::/64 dataplane mpls",
        ] {
            let (code, _comps, _state) = parse(cmd, entry.clone(), None, State::new());
            assert_eq!(
                code,
                ExecCode::Success,
                "should parse as a settable path: {cmd}"
            );
        }
    }

    /// C.4 `router bgp sharding rib-sharding <1-64>` — the shipping form of the
    /// `ZEBRA_BGP_SHARDS` env var (`zebra-bgp-sharding.yang`). Pinned
    /// because vtyctl apply is garbage-tolerant — an unwired grammar
    /// silently no-ops, and `configured_shards` reads this leaf at spawn,
    /// so a broken path would just fall back to the env/default with no
    /// visible error.
    #[test]
    fn bgp_shards_grammar() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .expect("configure mode loads");
        yang.identity_resolve();
        let module = yang
            .find_module("configure")
            .expect("configure module present");
        let entry = to_entry(&yang, module);

        // The rib-sharding leaf must be a settable path under `router bgp
        // sharding` across the valid range — this is the exact text
        // `configured_shards` scans for (`router bgp sharding rib-sharding <n>`).
        for cmd in [
            "set router bgp sharding rib-sharding 1",
            "set router bgp sharding rib-sharding 4",
            "set router bgp sharding rib-sharding 64",
        ] {
            let (code, _comps, _state) = parse(cmd, entry.clone(), None, State::new());
            assert_eq!(
                code,
                ExecCode::Success,
                "should parse as a settable path: {cmd}"
            );
        }
    }

    /// `router bgp sharding peer-sharding <true|false>` — the per-peer
    /// egress-task model knob (`zebra-bgp-sharding.yang`), the shipping form
    /// of `ZEBRA_BGP_PEER_TASK`. Pinned for the same reason as rib-sharding:
    /// `configured_peer_task` reads this leaf at spawn, and a broken path
    /// would silently fall back to the env/default.
    #[test]
    fn bgp_peer_task_grammar() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .expect("configure mode loads");
        yang.identity_resolve();
        let module = yang
            .find_module("configure")
            .expect("configure module present");
        let entry = to_entry(&yang, module);

        // Both boolean forms must be settable paths under `router bgp
        // sharding` — the exact text `configured_peer_task` scans for.
        for cmd in [
            "set router bgp sharding peer-sharding true",
            "set router bgp sharding peer-sharding false",
        ] {
            let (code, _comps, _state) = parse(cmd, entry.clone(), None, State::new());
            assert_eq!(
                code,
                ExecCode::Success,
                "should parse as a settable path: {cmd}"
            );
        }
    }

    /// TI-LFA parallel-computation knobs: `fast-reroute ti-lfa
    /// compute-mode <serial|conservative|aggressive|sharding>`. IS-IS,
    /// OSPFv2 and OSPFv3 all nest the shard count as `compute-mode
    /// sharding shards <1..256>`. Pinned because vtyctl apply is
    /// garbage-tolerant — an unwired grammar silently no-ops instead of
    /// erroring.
    #[test]
    fn isis_tilfa_compute_grammar() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .expect("configure mode loads");
        yang.identity_resolve();
        let module = yang
            .find_module("configure")
            .expect("configure module present");
        let entry = to_entry(&yang, module);

        // IS-IS, OSPFv2 and OSPFv3 all nest the shard count under the
        // `sharding` mode: the bare presence form and the explicit
        // count must both settle for each protocol.
        for proto in ["isis", "ospf", "ospfv3"] {
            for tail in [
                "compute-mode serial",
                "compute-mode conservative",
                "compute-mode aggressive",
                "compute-mode sharding",
                "compute-mode sharding shards 4",
            ] {
                let cmd = format!("set router {proto} fast-reroute ti-lfa {tail}");
                let (code, _comps, _state) = parse(&cmd, entry.clone(), None, State::new());
                assert_eq!(
                    code,
                    ExecCode::Success,
                    "should parse as a settable path: {cmd}"
                );
            }

            // An unknown mode keyword must not resolve to a settable path.
            let cmd = format!("set router {proto} fast-reroute ti-lfa compute-mode turbo");
            let (code, _comps, _state) = parse(&cmd, entry.clone(), None, State::new());
            assert_ne!(
                code,
                ExecCode::Success,
                "`compute-mode turbo` must not parse"
            );

            // The flat `compute-shards` leaf moved under `sharding`; the
            // old spelling must no longer resolve (vtyctl apply is
            // garbage-tolerant, so an unwired path silently no-ops).
            let cmd = format!("set router {proto} fast-reroute ti-lfa compute-shards 4");
            let (code, _comps, _state) = parse(&cmd, entry.clone(), None, State::new());
            assert_ne!(
                code,
                ExecCode::Success,
                "flat `{proto}` `compute-shards` must not parse after the move"
            );
        }
    }

    /// STAMP measurement grammar: the `te-metric measurement` block on
    /// both IGP interfaces (configure mode) and the `show stamp`
    /// surface (exec mode). Pinned because vtyctl apply/show are
    /// garbage-tolerant — an unwired grammar silently no-ops.
    #[test]
    fn stamp_measurement_grammar() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .expect("configure mode loads");
        yang.identity_resolve();
        let module = yang
            .find_module("configure")
            .expect("configure module present");
        let entry = to_entry(&yang, module);

        for cmd in [
            "set router isis interface eth0 te-metric measurement enabled true",
            "set router isis interface eth0 te-metric measurement interval 100",
            "set router isis interface eth0 te-metric measurement damping-period 2",
            "set router ospf area 0 interface eth0 te-metric measurement enabled true",
            "set router ospf area 0 interface eth0 te-metric measurement interval 100",
            "set router ospf area 0 interface eth0 te-metric measurement damping-period 2",
        ] {
            let (code, _comps, _state) = parse(cmd, entry.clone(), None, State::new());
            assert_eq!(
                code,
                ExecCode::Success,
                "should parse as a settable path: {cmd}"
            );
        }

        // An out-of-range interval must not parse (100..60000 ms).
        let (code, _comps, _state) = parse(
            "set router isis interface eth0 te-metric measurement interval 50",
            entry.clone(),
            None,
            State::new(),
        );
        assert_ne!(code, ExecCode::Success, "interval 50 is below the range");

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("exec").expect("exec mode loads");
        yang.identity_resolve();
        let module = yang.find_module("exec").expect("exec module present");
        let entry = to_entry(&yang, module);

        for cmd in ["show stamp", "show stamp session", "show stamp statistics"] {
            let (code, _comps, _state) = parse(cmd, entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "should parse: {cmd}");
        }
    }

    /// `router bgp global router-id` is zebra-rs's rename of the IETF
    /// model's `global/identifier` leaf (vendored ietf-bgp edit), so the
    /// BGP surface matches every other router-id knob. The leaf lives in
    /// a `uses ietf-bgp:bgp` grouping — exactly the class of change
    /// `yang_load_tests` can't see — so pin both directions at the
    /// grammar level: the new spelling parses, the old one no longer
    /// does.
    #[test]
    fn bgp_global_router_id_renamed_from_identifier() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .expect("configure mode loads");
        yang.identity_resolve();
        let module = yang
            .find_module("configure")
            .expect("configure module present");
        let entry = to_entry(&yang, module);

        let (code, _comps, _state) = parse(
            "set router bgp global router-id 10.0.0.1",
            entry.clone(),
            None,
            State::new(),
        );
        assert_eq!(
            code,
            ExecCode::Success,
            "`set router bgp global router-id <ipv4>` must be a settable path",
        );

        let (code, _comps, _state) = parse(
            "set router bgp global identifier 10.0.0.1",
            entry,
            None,
            State::new(),
        );
        assert_ne!(
            code,
            ExecCode::Success,
            "the pre-rename `identifier` spelling must no longer parse",
        );
    }

    /// The BGP `neighbor-group` list was flattened to sit directly
    /// under `router bgp` (the wrapping `neighbor-groups` container is
    /// gone) and gained per-family `afi-safi <name> enabled` toggles
    /// (zebra-bgp-neighbor-group.yang). Pin the new spellings as
    /// settable and the old container level as rejected.
    #[test]
    fn bgp_neighbor_group_flattened_with_afi_safi() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .expect("configure mode loads");
        yang.identity_resolve();
        let module = yang
            .find_module("configure")
            .expect("configure module present");
        let entry = to_entry(&yang, module);

        for cmd in [
            "set router bgp neighbor-group dynamic",
            "set router bgp neighbor-group dynamic remote-as 65000",
            "set router bgp neighbor-group dynamic afi-safi ipv4 enabled true",
            "set router bgp neighbor-group dynamic afi-safi ipv6 enabled false",
            "set router bgp neighbor 192.168.1.3 neighbor-group dynamic",
            "set router bgp interface-neighbor eth0 neighbor-group dynamic",
        ] {
            let (code, _comps, _state) = parse(cmd, entry.clone(), None, State::new());
            assert_eq!(
                code,
                ExecCode::Success,
                "should parse as a settable path: {cmd}"
            );
        }

        let (code, _comps, _state) = parse(
            "set router bgp neighbor-groups neighbor-group dynamic",
            entry,
            None,
            State::new(),
        );
        assert_ne!(
            code,
            ExecCode::Success,
            "the pre-flatten `neighbor-groups` container level must no longer parse",
        );
    }

    /// `table-map <name>` (zebra-bgp-table-map.yang) sits bare,
    /// FRR-style, directly under the global afi-safi list entry —
    /// no wrapping container. Pin the spelling so an augment-path
    /// slip is caught here, not at daemon startup. (Only the `set`
    /// spelling is pinnable: `delete` completion resolves against
    /// the running config tree, not the schema, so it Nomatches in
    /// this harness — same for every delete-subtree augment.)
    #[test]
    fn bgp_table_map_parses() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .expect("configure mode loads");
        yang.identity_resolve();
        let module = yang
            .find_module("configure")
            .expect("configure module present");
        let entry = to_entry(&yang, module);

        for cmd in [
            "set router bgp afi-safi ipv4 table-map RIB-FILTER",
            "set router bgp afi-safi ipv6 table-map RIB-FILTER",
        ] {
            let (code, _comps, _state) = parse(cmd, entry.clone(), None, State::new());
            assert_eq!(
                code,
                ExecCode::Success,
                "table-map must parse as a settable path: {cmd}"
            );
        }
    }

    /// Review finding #27, found while gating: the per-neighbor Flowspec
    /// validation toggle (zebra-bgp-flowspec.yang, RFC 9117) has a
    /// callback but its module was never imported into the configure
    /// tree, so `neighbor X flowspec validation false` was rejected as an
    /// unknown key and the knob could not be set at all.
    #[test]
    fn bgp_neighbor_flowspec_validation_parses() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .expect("configure mode loads");
        yang.identity_resolve();
        let module = yang
            .find_module("configure")
            .expect("configure module present");
        let entry = to_entry(&yang, module);

        let cmd = "set router bgp neighbor 10.0.0.1 flowspec validation false";
        let (code, _comps, _state) = parse(cmd, entry.clone(), None, State::new());
        assert_eq!(code, ExecCode::Success, "should parse: {cmd}");
    }

    /// The `neighbor-group` list inherits the per-neighbor knob set
    /// (zebra-bgp-neighbor-group.yang reuses the feature modules'
    /// groupings via cross-module `uses`, plus inline mirrors for
    /// policy / prefix-set / route-reflector / passive /
    /// afi-safi next-hop-self). Pin every group spelling as settable
    /// so a grouping rename or import slip in any feature module is
    /// caught here, not at daemon startup.
    #[test]
    fn bgp_neighbor_group_inheritable_knobs_parse() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .expect("configure mode loads");
        yang.identity_resolve();
        let module = yang
            .find_module("configure")
            .expect("configure module present");
        let entry = to_entry(&yang, module);

        for cmd in [
            "set router bgp neighbor-group G passive true",
            "set router bgp neighbor-group G update-source 10.0.0.1",
            "set router bgp neighbor-group G ttl-security",
            "set router bgp neighbor-group G ebgp-multihop 5",
            "set router bgp neighbor-group G tcp-mss 1400",
            "set router bgp neighbor-group G port 1179",
            "set router bgp neighbor-group G disable-connected-check",
            "set router bgp neighbor-group G password secret",
            "set router bgp neighbor-group G allowas-in",
            "set router bgp neighbor-group G allowas-in count 5",
            "set router bgp neighbor-group G allowas-in origin",
            "set router bgp neighbor-group G as-override",
            "set router bgp neighbor-group G route-server-client",
            "set router bgp neighbor-group G remove-private-as",
            "set router bgp neighbor-group G remove-private-as all",
            "set router bgp neighbor-group G remove-private-as replace-as",
            "set router bgp neighbor-group G enforce-first-as",
            "set router bgp neighbor-group G otc-local-role customer",
            "set router bgp neighbor-group G otc-local-role provider strict",
            "set router bgp neighbor-group G policy in PL-IN",
            "set router bgp neighbor-group G policy out PL-OUT",
            "set router bgp neighbor-group G prefix-set in PS-IN",
            "set router bgp neighbor-group G prefix-set out PS-OUT",
            "set router bgp neighbor-group G route-reflector client true",
            "set router bgp neighbor-group G afi-safi ipv4 next-hop-self true",
        ] {
            let (code, _comps, _state) = parse(cmd, entry.clone(), None, State::new());
            assert_eq!(
                code,
                ExecCode::Success,
                "should parse as a settable path: {cmd}"
            );
        }
    }

    /// The global Router-ID override moved from the top level
    /// (`router-id A.B.C.D`) under the `system` container
    /// (`system router-id A.B.C.D`); the RIB dispatch in
    /// `rib/inst.rs` matches the literal `/system/router-id` path.
    /// Pin both directions at the grammar level: the new spelling
    /// parses, the old top-level one no longer does.
    #[test]
    fn global_router_id_moved_under_system() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .expect("configure mode loads");
        yang.identity_resolve();
        let module = yang
            .find_module("configure")
            .expect("configure module present");
        let entry = to_entry(&yang, module);

        let (code, _comps, _state) = parse(
            "set system router-id 10.255.0.1",
            entry.clone(),
            None,
            State::new(),
        );
        assert_eq!(
            code,
            ExecCode::Success,
            "`set system router-id <ipv4>` must be a settable path",
        );

        let (code, _comps, _state) = parse("set router-id 10.255.0.1", entry, None, State::new());
        assert_ne!(
            code,
            ExecCode::Success,
            "the pre-move top-level `router-id` spelling must no longer parse",
        );
    }

    /// The cradle eBPF integration exposes two settable leaves under the
    /// `system cradle` container: the `system cradle enabled <bool>` switch
    /// (dispatched in `rib/inst.rs` at the literal `/system/cradle/enabled`
    /// path) and the optional `system cradle grpc-endpoint <endpoint>`
    /// override. Pin both at the grammar level so a typo in the container/leaf
    /// naming (which `load_mode` would not catch) fails loudly.
    #[test]
    fn cradle_knobs_are_settable() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .expect("configure mode loads");
        yang.identity_resolve();
        let module = yang
            .find_module("configure")
            .expect("configure module present");
        let entry = to_entry(&yang, module);

        for cmd in [
            "set system cradle enabled true",
            "set system cradle grpc-endpoint unix:cradle/grpc",
        ] {
            let (code, _comps, _state) = parse(cmd, entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "must be a settable path: {cmd}");
        }
    }

    /// The managed-cradle integration adds two `ebpf` containers: the
    /// `system ebpf enabled <bool>` spawn/supervise switch and the
    /// per-interface `interface <if-name> ebpf enabled <bool>` port
    /// attachment (both dispatched by the cradle supervisor task at the
    /// literal `/system/ebpf/enabled` and `/interface/ebpf/enabled`
    /// paths). Pin both at the grammar level so a typo in the
    /// container/leaf naming (which `load_mode` would not catch) fails
    /// loudly.
    #[test]
    fn ebpf_knobs_are_settable() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .expect("configure mode loads");
        yang.identity_resolve();
        let module = yang
            .find_module("configure")
            .expect("configure module present");
        let entry = to_entry(&yang, module);

        for cmd in [
            "set system ebpf enabled true",
            "set interface enp0s6 ebpf enabled true",
        ] {
            let (code, _comps, _state) = parse(cmd, entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "must be a settable path: {cmd}");
        }
    }

    /// A new BGP-neighbor YANG knob must be a *settable* path, not just a
    /// loadable module. Naming it the same as a leaf already present via
    /// `uses ietf-bgp:bgp` makes the augment silently dropped (RFC 7950
    /// §7.17), so the path parses as `Nomatch` — which `load_mode` above
    /// would not catch. Parse the concrete `set` line and assert success.
    #[test]
    fn bgp_neighbor_disable_connected_check_is_settable() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .expect("configure mode loads");
        yang.identity_resolve();
        let module = yang
            .find_module("configure")
            .expect("configure module present");
        let entry = to_entry(&yang, module);

        let (code, _comps, _state) = parse(
            "set router bgp neighbor 10.0.0.1 disable-connected-check",
            entry,
            None,
            State::new(),
        );
        assert_eq!(
            code,
            ExecCode::Success,
            "`set router bgp neighbor <addr> disable-connected-check` must be a valid path — \
             a silent name collision with an ietf-bgp leaf would show up here as a parse failure",
        );
    }

    /// `neighbor X local-as <ASN> [no-prepend|replace-as|dual-as <bool>]`
    /// (zebra-bgp-local-as.yang) owns a name the vendored ietf-bgp-common
    /// used to define as a plain leaf; that leaf is deleted from the
    /// vendored copy because a same-named augment is silently dropped
    /// (RFC 7950 §7.17) and `load_mode` would not notice. Pin the
    /// concrete paths: the list form parses, and a bare boolean-less
    /// flag (the old `type empty` spelling) does not.
    #[test]
    fn bgp_neighbor_local_as_is_settable() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .expect("configure mode loads");
        yang.identity_resolve();
        let module = yang
            .find_module("configure")
            .expect("configure module present");
        let entry = to_entry(&yang, module);

        for cmd in [
            "set router bgp neighbor 10.0.0.1 local-as 64999",
            "set router bgp neighbor 10.0.0.1 local-as 64999 no-prepend true",
            "set router bgp neighbor 10.0.0.1 local-as 64999 replace-as true",
            "set router bgp neighbor 10.0.0.1 local-as 64999 dual-as true",
            "set router bgp neighbor 10.0.0.1 local-as 64999 no-prepend false",
        ] {
            let (code, _comps, _state) = parse(cmd, entry.clone(), None, State::new());
            assert_eq!(
                code,
                ExecCode::Success,
                "should parse as a settable path: {cmd} — \
                 a silent name collision with the (removed) ietf-bgp-common \
                 local-as leaf would show up here as a parse failure"
            );
        }

        let (code, _comps, _state) = parse(
            "set router bgp neighbor 10.0.0.1 local-as 64999 no-prepend",
            entry,
            None,
            State::new(),
        );
        assert_ne!(
            code,
            ExecCode::Success,
            "the modifiers are boolean leaves — the value-less spelling must not parse",
        );
    }

    /// `fast-external-failover`, `hostname` and `no-fib-install` are
    /// zebra-rs leaves hoisted out of the ietf-bgp `container global` to
    /// be direct children of `bgp` (`router bgp <knob>`, FRR/IOS-XR
    /// shape). Each new path must be settable; the two boolean leaves
    /// must reject the value-less spelling; and the old `global/` paths
    /// must no longer parse (locks in the move so a stray re-add under
    /// `global` doesn't silently resurrect the old path).
    #[test]
    fn bgp_hoisted_global_leaves_are_settable() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .expect("configure mode loads");
        yang.identity_resolve();
        let module = yang
            .find_module("configure")
            .expect("configure module present");
        let entry = to_entry(&yang, module);

        // New, hoisted paths parse as valid `set` commands.
        for cmd in [
            "set router bgp fast-external-failover false",
            "set router bgp fast-external-failover true",
            "set router bgp hostname r1",
            "set router bgp no-fib-install true",
        ] {
            let (code, _comps, _state) = parse(cmd, entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "`{cmd}` must be a valid path");
        }

        // Boolean leaves reject the value-less spelling.
        for cmd in [
            "set router bgp fast-external-failover",
            "set router bgp no-fib-install",
        ] {
            let (code, _comps, _state) = parse(cmd, entry.clone(), None, State::new());
            assert_ne!(
                code,
                ExecCode::Success,
                "`{cmd}`: boolean leaf — the value-less spelling must not parse",
            );
        }

        // The pre-move paths under `global` no longer exist.
        for cmd in [
            "set router bgp global fast-external-failover false",
            "set router bgp global hostname r1",
            "set router bgp global no-fib-install true",
        ] {
            let (code, _comps, _state) = parse(cmd, entry.clone(), None, State::new());
            assert_ne!(
                code,
                ExecCode::Success,
                "`{cmd}`: the leaf moved out of `global`, so this path must not parse",
            );
        }
    }

    /// `router bgp as-sets-withdraw <true|false>` — RFC 9774 global toggle
    /// (`zebra-bgp-as-sets-withdraw.yang`). Default-on; `false` opts out
    /// during a transition period. Pinned because vtyctl apply is
    /// garbage-tolerant — an unwired grammar silently no-ops.
    #[test]
    fn bgp_as_sets_withdraw_grammar() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .expect("configure mode loads");
        yang.identity_resolve();
        let module = yang
            .find_module("configure")
            .expect("configure module present");
        let entry = to_entry(&yang, module);

        for cmd in [
            "set router bgp as-sets-withdraw true",
            "set router bgp as-sets-withdraw false",
        ] {
            let (code, _comps, _state) = parse(cmd, entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "`{cmd}` must be a valid path",);
        }

        let (code, _comps, _state) = parse(
            "set router bgp as-sets-withdraw",
            entry.clone(),
            None,
            State::new(),
        );
        assert_ne!(
            code,
            ExecCode::Success,
            "boolean leaf — the value-less spelling must not parse",
        );
    }

    /// `neighbor X ip-transparent` (zebra-bgp-transport.yang) must be a
    /// settable path on the neighbor and on the neighbor-group (the
    /// group reuses the transport grouping via `uses`). Guards against
    /// the silent-augment-drop name collision described on the
    /// disable-connected-check test above.
    #[test]
    fn bgp_neighbor_ip_transparent_is_settable() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .expect("configure mode loads");
        yang.identity_resolve();
        let module = yang
            .find_module("configure")
            .expect("configure module present");
        let entry = to_entry(&yang, module);

        for cmd in [
            "set router bgp neighbor 10.0.0.1 ip-transparent",
            "set router bgp neighbor-group G ip-transparent",
        ] {
            let (code, _comps, _state) = parse(cmd, entry.clone(), None, State::new());
            assert_eq!(
                code,
                ExecCode::Success,
                "`{cmd}` must be a valid path — a silent name collision \
                 with an ietf-bgp leaf would show up here as a parse failure",
            );
        }
    }

    /// `neighbor X port <1-65535>` and the instance-level
    /// `router bgp port <0-65535>` (zebra-bgp-transport.yang) must both
    /// be settable paths. The neighbor leaf's range starts at 1, so
    /// port 0 must be rejected there while the instance leaf accepts it
    /// (0 = do not listen).
    #[test]
    fn bgp_port_paths_are_settable() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .expect("configure mode loads");
        yang.identity_resolve();
        let module = yang
            .find_module("configure")
            .expect("configure module present");
        let entry = to_entry(&yang, module);

        for cmd in [
            "set router bgp neighbor 10.0.0.1 port 1790",
            "set router bgp port 1790",
            "set router bgp port 0",
        ] {
            let (code, _comps, _state) = parse(cmd, entry.clone(), None, State::new());
            assert_eq!(
                code,
                ExecCode::Success,
                "should parse as a settable path: {cmd}"
            );
        }

        let (code, _comps, _state) = parse(
            "set router bgp neighbor 10.0.0.1 port 0",
            entry,
            None,
            State::new(),
        );
        assert_ne!(
            code,
            ExecCode::Success,
            "neighbor port 0 is outside the 1..65535 range and must not parse",
        );
    }

    /// `interface <name> bridge <bridge>` enslaves the interface to a
    /// bridge master device (equivalent to `ip link set <name> master
    /// <bridge>`). The `bridge` leaf is a leafref to `/bridge/name`; pin
    /// that the `set` path parses so a future YANG edit that drops or
    /// renames the leaf is caught here rather than silently turning the
    /// runtime handler into a no-op. (`delete` of a leaf is not a
    /// `parse()`-settable path — like every other leaf, it flows through
    /// a separate dispatch — so only the `set` form is pinned here.)
    #[test]
    fn interface_bridge_is_settable() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .expect("configure mode loads");
        yang.identity_resolve();
        let module = yang
            .find_module("configure")
            .expect("configure module present");
        let entry = to_entry(&yang, module);

        let (code, _comps, _state) =
            parse("set interface eth0 bridge br0", entry, None, State::new());
        assert_eq!(
            code,
            ExecCode::Success,
            "`set interface eth0 bridge br0` must parse as a settable path",
        );
    }

    /// `vxlan <name> bridge <bridge>` enslaves a VXLAN device to a bridge,
    /// reusing the same `bridge` leafref (to `/bridge/name`) as the
    /// interface case. Pin that the `set` path parses so a future YANG
    /// edit dropping/renaming the leaf is caught here rather than silently
    /// turning the `/vxlan/bridge` dispatch into a no-op.
    #[test]
    fn vxlan_bridge_is_settable() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .expect("configure mode loads");
        yang.identity_resolve();
        let module = yang
            .find_module("configure")
            .expect("configure module present");
        let entry = to_entry(&yang, module);

        let (code, _comps, _state) =
            parse("set vxlan vni550 bridge br0", entry, None, State::new());
        assert_eq!(
            code,
            ExecCode::Success,
            "`set vxlan vni550 bridge br0` must parse as a settable path",
        );
    }

    /// The per-neighbor `afi-safi ipv6 encapsulation-type` knob is a
    /// hand-added leaf on the vendored `ietf-bgp-neighbor` afi-safi list.
    /// `load_mode` proves the module loads but not that the concrete path
    /// is settable, so parse the `set` line for both enum values.
    #[test]
    fn bgp_neighbor_afi_safi_encapsulation_type_is_settable() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .expect("configure mode loads");
        yang.identity_resolve();
        let module = yang
            .find_module("configure")
            .expect("configure module present");
        let entry = to_entry(&yang, module);

        for cmd in [
            "set router bgp neighbor 2001:db8::8 afi-safi ipv6 encapsulation-type srv6",
            "set router bgp neighbor 2001:db8::8 afi-safi ipv6 encapsulation-type srv6-relax",
            "set router bgp neighbor 2001:db8::8 afi-safi evpn default-encapsulation vxlan",
            "set router bgp neighbor 2001:db8::8 afi-safi evpn default-encapsulation mpls",
        ] {
            let (code, _comps, _state) = parse(cmd, entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "`{cmd}` must be a settable path");
        }
    }

    /// The per-neighbor `afi-safi <name> next-hop-self` knob is a hand-added
    /// boolean leaf on the vendored `ietf-bgp-neighbor` afi-safi list (used
    /// by Inter-AS MPLS/VPN Option C on the iBGP labeled-unicast session).
    /// `load_mode` proves the module loads but not that the concrete path is
    /// settable, so parse the `set` line for both AF and value.
    #[test]
    fn bgp_neighbor_afi_safi_next_hop_self_is_settable() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .expect("configure mode loads");
        yang.identity_resolve();
        let module = yang
            .find_module("configure")
            .expect("configure module present");
        let entry = to_entry(&yang, module);

        for cmd in [
            "set router bgp neighbor 10.0.0.2 afi-safi label-v4 next-hop-self true",
            "set router bgp neighbor 10.0.0.2 afi-safi label-v4 next-hop-self false",
            "set router bgp neighbor 2001:db8::8 afi-safi label-v6 next-hop-self true",
        ] {
            let (code, _comps, _state) = parse(cmd, entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "`{cmd}` must be a settable path");
        }
    }

    /// Per-AFI neighbor `policy` / `prefix-set` live under `afi-safi
    /// <name>` (Tasks B & C). The legacy peer-wide `policy {in,out}` is
    /// kept for backward compatibility; the peer-wide `prefix-set
    /// {in,out}` is removed (no back-compat). The policy `match`
    /// reference is `prefix-set`, not `prefix` (Task A). vtyctl apply is
    /// garbage-tolerant, so these grammar moves are pinned here.
    #[test]
    fn bgp_neighbor_afi_safi_policy_and_prefix_set_paths() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .expect("configure mode loads");
        yang.identity_resolve();
        let module = yang
            .find_module("configure")
            .expect("configure module present");
        let entry = to_entry(&yang, module);

        // Settable: per-AFI policy + prefix-set (the only per-neighbor
        // route-policy / prefix-set location) and `match prefix-set`.
        for cmd in [
            "set router bgp neighbor 10.0.0.2 afi-safi ipv4 policy in IN",
            "set router bgp neighbor 10.0.0.2 afi-safi ipv4 policy out OUT",
            "set router bgp neighbor 10.0.0.2 afi-safi ipv4 prefix-set in PIN",
            "set router bgp neighbor 10.0.0.2 afi-safi evpn policy out EOUT",
            "set router bgp neighbor 10.0.0.2 afi-safi label-v4 prefix-set out POUT",
            "set policy P entry 10 match prefix-set PS",
        ] {
            let (code, _comps, _state) = parse(cmd, entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "`{cmd}` must be a settable path");
        }

        // No longer settable: the retired peer-wide `policy` / `prefix-set`
        // nodes. (The neighbor has no surviving `policy*` / `prefix-set*`
        // child for these to abbreviate, so they must fail outright; the
        // per-family bindings under `afi-safi` are the replacement.)
        for cmd in [
            "set router bgp neighbor 10.0.0.2 policy in LEGACY-IN",
            "set router bgp neighbor 10.0.0.2 policy out LEGACY-OUT",
            "set router bgp neighbor 10.0.0.2 prefix-set in PIN",
            "set router bgp neighbor 10.0.0.2 prefix-set out POUT",
        ] {
            let (code, _comps, _state) = parse(cmd, entry.clone(), None, State::new());
            assert_ne!(code, ExecCode::Success, "`{cmd}` must NOT be settable");
        }
    }

    /// The IS-IS per-interface `passive` leaf must be a settable path.
    /// It is hand-added to `config.yang` (no YANG generator), so a typo in
    /// the leaf or its placement would otherwise only surface at runtime —
    /// `load_mode` above loads the module but does not exercise the path.
    #[test]
    fn isis_interface_passive_is_settable() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .expect("configure mode loads");
        yang.identity_resolve();
        let module = yang
            .find_module("configure")
            .expect("configure module present");
        let entry = to_entry(&yang, module);

        let (code, _comps, _state) = parse(
            "set router isis interface eth0 passive true",
            entry,
            None,
            State::new(),
        );
        assert_eq!(
            code,
            ExecCode::Success,
            "`set router isis interface <name> passive true` must be a valid settable path",
        );
    }

    /// Pin the IS-IS-only micro-loop avoidance configuration and show
    /// grammar. In particular, keep the millisecond delay range at
    /// 1..60000 so zero cannot accidentally turn a fixed hold into an
    /// immediate/repeating timer edge case.
    #[test]
    fn isis_microloop_avoidance_commands_parse() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .expect("configure mode loads");
        yang.identity_resolve();
        let module = yang
            .find_module("configure")
            .expect("configure module present");
        let entry = to_entry(&yang, module);
        for cmd in [
            "set router isis fast-reroute micro-loop-avoidance",
            "set router isis fast-reroute micro-loop-avoidance rib-update-delay 5000",
        ] {
            let (code, _, _) = parse(cmd, entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "`{cmd}` must parse");
        }
        for cmd in [
            "set router isis fast-reroute micro-loop-avoidance rib-update-delay 0",
            "set router isis fast-reroute micro-loop-avoidance rib-update-delay 60001",
        ] {
            let (code, _, _) = parse(cmd, entry.clone(), None, State::new());
            assert_ne!(
                code,
                ExecCode::Success,
                "`{cmd}` must fail range validation"
            );
        }

        let mut exec_yang = YangStore::new();
        exec_yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        exec_yang
            .read_with_resolve("exec")
            .expect("exec mode loads");
        exec_yang.identity_resolve();
        let module = exec_yang.find_module("exec").expect("exec module present");
        let entry = to_entry(&exec_yang, module);
        let cmd = "show isis micro-loop-avoidance";
        let (code, _, _) = parse(cmd, entry, None, State::new());
        assert_eq!(code, ExecCode::Success, "`{cmd}` must parse");
    }

    /// The top-level `bfd { tracing }` flag (conditional-tracing toggle) must
    /// be a settable path. It's a hand-added top-level container in
    /// `config.yang`; the BFD task reads it off the config broadcast.
    #[test]
    fn bfd_tracing_is_settable() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .expect("configure mode loads");
        yang.identity_resolve();
        let module = yang
            .find_module("configure")
            .expect("configure module present");
        let entry = to_entry(&yang, module);

        let (code, _comps, _state) = parse("set bfd tracing true", entry, None, State::new());
        assert_eq!(
            code,
            ExecCode::Success,
            "`set bfd tracing true` must be a valid settable path",
        );
    }

    /// `system tracing config startup` gates the startup-config apply
    /// summary. The toggle is dispatched line-based from
    /// `commit_config` (not via a subscriber), so a YANG misplacement
    /// would silently strand the dispatch — assert the path parses.
    #[test]
    fn system_tracing_config_startup_is_settable() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .expect("configure mode loads");
        yang.identity_resolve();
        let module = yang
            .find_module("configure")
            .expect("configure module present");
        let entry = to_entry(&yang, module);

        let (code, _comps, _state) = parse(
            "set system tracing config startup",
            entry.clone(),
            None,
            State::new(),
        );
        assert_eq!(
            code,
            ExecCode::Success,
            "`set system tracing config startup` must be a valid settable path",
        );

        let (code, _comps, _state) =
            parse("set system tracing config vty", entry, None, State::new());
        assert_eq!(
            code,
            ExecCode::Success,
            "`set system tracing config vty` must be a valid settable path",
        );
    }

    /// The OSPF `bfd` tracing category is dispatched path-based from
    /// `config_tracing_dispatch` — assert the YANG leaf parses on both
    /// versions so a misplacement can't silently strand the dispatch.
    #[test]
    fn ospf_tracing_bfd_is_settable() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .expect("configure mode loads");
        yang.identity_resolve();
        let module = yang
            .find_module("configure")
            .expect("configure module present");
        let entry = to_entry(&yang, module);

        for cmd in [
            "set router ospf tracing bfd",
            "set router ospfv3 tracing bfd",
        ] {
            let (code, _comps, _state) = parse(cmd, entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "`{cmd}` must be settable");
        }
    }

    /// The BGP SRv6 service-SID locator lives at `router bgp
    /// segment-routing srv6 locator <name>` (mirroring `router isis
    /// segment-routing srv6 locator`; BGP has no SR-MPLS sibling). It is a
    /// hand-added container on the vendored `ietf-bgp` `container bgp`
    /// grouping, so a misplacement would only surface at runtime —
    /// `load_mode` loads the module but does not exercise the path. Assert
    /// the new path is settable and that the former `global / srv6 /
    /// locator` location is gone (so a future re-add would be caught).
    #[test]
    fn bgp_segment_routing_srv6_locator_is_settable() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .expect("configure mode loads");
        yang.identity_resolve();
        let module = yang
            .find_module("configure")
            .expect("configure module present");
        let entry = to_entry(&yang, module);

        let (code, _comps, _state) = parse(
            "set router bgp segment-routing srv6 locator LOC1",
            entry.clone(),
            None,
            State::new(),
        );
        assert_eq!(
            code,
            ExecCode::Success,
            "`set router bgp segment-routing srv6 locator <name>` must be a valid settable path",
        );

        // The locator moved out of `global`; the old path must no longer
        // resolve, or operators would have two redundant ways to set it.
        let (old_code, _comps, _state) = parse(
            "set router bgp global srv6 locator LOC1",
            entry,
            None,
            State::new(),
        );
        assert_ne!(
            old_code,
            ExecCode::Success,
            "`set router bgp global srv6 locator <name>` was relocated to segment-routing \
             and must no longer parse",
        );
    }

    /// `segment-routing srv6 ipv6-unicast` is a hand-added presence
    /// container that enables End.DT6 SID origination for the global
    /// IPv6 unicast table. `load_mode` loads the module but does not
    /// prove the concrete path is settable, so parse the `set` line.
    #[test]
    fn bgp_segment_routing_srv6_ipv6_unicast_is_settable() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .expect("configure mode loads");
        yang.identity_resolve();
        let module = yang
            .find_module("configure")
            .expect("configure module present");
        let entry = to_entry(&yang, module);

        let (code, _comps, _state) = parse(
            "set router bgp segment-routing srv6 ipv6-unicast",
            entry,
            None,
            State::new(),
        );
        assert_eq!(
            code,
            ExecCode::Success,
            "`set router bgp segment-routing srv6 ipv6-unicast` must be a valid settable path",
        );
    }

    #[test]
    fn bgp_evpn_assisted_replication_is_settable() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .expect("configure mode loads");
        yang.identity_resolve();
        let module = yang
            .find_module("configure")
            .expect("configure module present");
        let entry = to_entry(&yang, module);

        for path in [
            "set router bgp afi-safi evpn assisted-replication role replicator",
            "set router bgp afi-safi evpn assisted-replication role leaf",
            "set router bgp afi-safi evpn assisted-replication replicator-ip 10.0.0.254",
            "set router bgp afi-safi evpn assisted-replication selective true",
        ] {
            let (code, _comps, _state) = parse(path, entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "`{path}` must be a settable path");
        }
    }

    /// `encapsulation mpls` (RFC 7432) and the `evi` list it needs — an MPLS
    /// EVI has no VXLAN device to read a VNI from, so the bridge domain is
    /// named explicitly. The two pre-existing encapsulations are asserted
    /// alongside so a future enum edit can't silently drop one.
    #[test]
    fn bgp_evpn_mpls_encapsulation_and_evi_are_settable() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .expect("configure mode loads");
        yang.identity_resolve();
        let module = yang
            .find_module("configure")
            .expect("configure module present");
        let entry = to_entry(&yang, module);

        for path in [
            "set router bgp afi-safi evpn encapsulation vxlan",
            "set router bgp afi-safi evpn encapsulation srv6",
            "set router bgp afi-safi evpn encapsulation mpls",
            "set router bgp afi-safi evpn evi 100",
            "set router bgp afi-safi evpn evi 100 bridge br100",
        ] {
            let (code, _comps, _state) = parse(path, entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "`{path}` must be a settable path");
        }
    }

    #[test]
    fn bgp_evpn_pruned_flood_list_is_settable() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .expect("configure mode loads");
        yang.identity_resolve();
        let module = yang
            .find_module("configure")
            .expect("configure module present");
        let entry = to_entry(&yang, module);

        for path in [
            "set router bgp afi-safi evpn pruned-flood-list broadcast-multicast true",
            "set router bgp afi-safi evpn pruned-flood-list unknown-unicast true",
        ] {
            let (code, _comps, _state) = parse(path, entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "`{path}` must be a settable path");
        }
    }

    /// `router bgp afi-safi evpn dup-addr-detection …` and `show evpn
    /// dup-addr` (RFC 7432 §15.1). `freeze` is a union of the
    /// `permanent` keyword and a number of seconds.
    #[test]
    fn bgp_evpn_dup_addr_detection_is_settable() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .expect("configure mode loads");
        yang.identity_resolve();
        let module = yang
            .find_module("configure")
            .expect("configure module present");
        let entry = to_entry(&yang, module);

        for path in [
            "set router bgp afi-safi evpn dup-addr-detection enabled false",
            "set router bgp afi-safi evpn dup-addr-detection max-moves 3",
            "set router bgp afi-safi evpn dup-addr-detection time 60",
            "set router bgp afi-safi evpn dup-addr-detection freeze permanent",
            "set router bgp afi-safi evpn dup-addr-detection freeze 300",
        ] {
            let (code, _comps, _state) = parse(path, entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "`{path}` must be a settable path");
        }
        for path in [
            "set router bgp afi-safi evpn dup-addr-detection max-moves 1",
            "set router bgp afi-safi evpn dup-addr-detection freeze 10",
        ] {
            let (code, _comps, _state) = parse(path, entry.clone(), None, State::new());
            assert_ne!(code, ExecCode::Success, "`{path}` is out of range");
        }

        let mut exec = YangStore::new();
        exec.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        exec.read_with_resolve("exec").expect("exec mode loads");
        exec.identity_resolve();
        let module = exec.find_module("exec").expect("exec module present");
        let entry = to_entry(&exec, module);
        let (code, _comps, _state) = parse("show evpn dup-addr", entry, None, State::new());
        assert_eq!(code, ExecCode::Success);
    }

    #[test]
    fn bgp_evpn_igmp_mld_proxy_is_settable() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .expect("configure mode loads");
        yang.identity_resolve();
        let module = yang
            .find_module("configure")
            .expect("configure module present");
        let entry = to_entry(&yang, module);

        for path in [
            "set router bgp afi-safi evpn igmp-mld-proxy true",
            "set router bgp afi-safi evpn igmp-mld-proxy false",
        ] {
            let (code, _comps, _state) = parse(path, entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "`{path}` must be a settable path");
        }
    }

    /// The RFC 7432 Ethernet Segment config surface
    /// (`router bgp afi-safi evpn ethernet-segment <name> …`,
    /// zebra-bgp-evpn.yang). Guards the hand-written list-under-afi-safi
    /// grammar so a regression is caught in the unit suite.
    #[test]
    fn bgp_evpn_ethernet_segment_is_settable() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .expect("configure mode loads");
        yang.identity_resolve();
        let module = yang
            .find_module("configure")
            .expect("configure module present");
        let entry = to_entry(&yang, module);

        // Only `set` paths are schema-validated here: delete-mode parsing
        // matches against the live config (empty in this test), so deleting a
        // non-existent entry is correctly Nomatch.
        for path in [
            "set router bgp afi-safi evpn ethernet-segment es1",
            "set router bgp afi-safi evpn ethernet-segment es1 esi 00:11:22:33:44:55:66:77:88:99",
            "set router bgp afi-safi evpn ethernet-segment es1 redundancy-mode all-active",
            "set router bgp afi-safi evpn ethernet-segment es1 redundancy-mode single-active",
            "set router bgp afi-safi evpn ethernet-segment es1 interface eth0",
        ] {
            let (code, _comps, _state) = parse(path, entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "`{path}` must be a settable path");
        }
    }

    /// `router bgp afi-safi evpn vpws <name> …` (RFC 8214, the `vpws` list in
    /// zebra-bgp-evpn.yang). Guards the VPWS service grammar so a regression
    /// is caught in the unit suite.
    #[test]
    fn bgp_evpn_vpws_is_settable() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .expect("configure mode loads");
        yang.identity_resolve();
        let module = yang
            .find_module("configure")
            .expect("configure module present");
        let entry = to_entry(&yang, module);

        for path in [
            "set router bgp afi-safi evpn vpws eline1",
            "set router bgp afi-safi evpn vpws eline1 evi 100",
            "set router bgp afi-safi evpn vpws eline1 local-service-id 101",
            "set router bgp afi-safi evpn vpws eline1 remote-service-id 102",
            "set router bgp afi-safi evpn vpws eline1 interface eth0",
            "set router bgp afi-safi evpn vpws eline1 mtu 1500",
            "set router bgp afi-safi evpn vpws eline1 vlan 30",
            "set router bgp afi-safi evpn vpws eline1 vni 10100",
        ] {
            let (code, _comps, _state) = parse(path, entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "`{path}` must be a settable path");
        }
    }

    #[test]
    fn mup_c_upf_address_is_settable() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .expect("configure mode loads");
        yang.identity_resolve();
        let module = yang
            .find_module("configure")
            .expect("configure module present");
        let entry = to_entry(&yang, module);

        // `mup-c upf-address` accepts both IPv4 and IPv6 (inet:ip-address);
        // `mup-c upf-teid` is a uint32.
        for path in [
            "set router bgp mup-c upf-address 10.100.0.1",
            "set router bgp mup-c upf-address 2001:db8::1",
            "set router bgp mup-c upf-teid 305419896",
        ] {
            let (code, _comps, _state) = parse(path, entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "`{path}` must be a settable path");
        }
    }

    #[test]
    fn bgp_evpn_segmentation_is_settable() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .expect("configure mode loads");
        yang.identity_resolve();
        let module = yang
            .find_module("configure")
            .expect("configure module present");
        let entry = to_entry(&yang, module);

        for path in [
            "set router bgp afi-safi evpn segmentation true",
            "set router bgp afi-safi evpn segmentation false",
        ] {
            let (code, _comps, _state) = parse(path, entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "`{path}` must be a settable path");
        }
    }

    #[test]
    fn bgp_neighbor_group_region_id_is_settable() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .expect("configure mode loads");
        yang.identity_resolve();
        let module = yang
            .find_module("configure")
            .expect("configure module present");
        let entry = to_entry(&yang, module);

        for path in [
            "set router bgp neighbor-group region-a region-id 65001",
            "set router bgp neighbor-group region-b region-id 100",
        ] {
            let (code, _comps, _state) = parse(path, entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "`{path}` must be a settable path");
        }
    }

    #[test]
    fn bgp_evpn_bum_tunnel_type_is_settable() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .expect("configure mode loads");
        yang.identity_resolve();
        let module = yang
            .find_module("configure")
            .expect("configure module present");
        let entry = to_entry(&yang, module);

        for path in [
            "set router bgp afi-safi evpn bum-tunnel-type ingress-replication",
            "set router bgp afi-safi evpn bum-tunnel-type sr-mpls-p2mp",
            "set router bgp afi-safi evpn bum-tunnel-type srv6-p2mp",
        ] {
            let (code, _comps, _state) = parse(path, entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "`{path}` must be a settable path");
        }
    }

    /// The three OSPF authentication modules (zebra-ospf-auth-simple /
    /// -md5 / -trailer) augment the per-interface subtree but were
    /// never imported by config.yang, so their leaves resolved as
    /// "unknown key" and per-interface authentication was
    /// unconfigurable. Pin every auth spelling as settable so the
    /// imports can't be dropped again.
    #[test]
    fn ospf_interface_authentication_paths_parse() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .expect("configure mode loads");
        yang.identity_resolve();
        let module = yang
            .find_module("configure")
            .expect("configure module present");
        let entry = to_entry(&yang, module);

        for path in [
            "set router ospf area 0 interface eth0 authentication simple",
            "set router ospf area 0 interface eth0 authentication message-digest",
            "set router ospf area 0 interface eth0 authentication-key secret08",
            "set router ospf area 0 interface eth0 message-digest-key 1 md5 md5secret",
            "set router ospf area 0 interface eth0 crypto-key 1 hmac-sha-1 shasecret",
            "set router ospf area 0 interface eth0 crypto-key 1 hmac-sha-256 shasecret",
            "set router ospf area 0 interface eth0 crypto-key 1 hmac-sha-384 shasecret",
            "set router ospf area 0 interface eth0 crypto-key 1 hmac-sha-512 shasecret",
            "set router ospf area 0 interface eth0 key-chain OSPF-KC",
        ] {
            let (code, _comps, _state) = parse(path, entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "`{path}` must be a settable path");
        }
    }

    /// Instance-level OSPF redistribution grew beyond connected/bgp:
    /// static, kernel and isis are settable for OSPFv2, and OSPFv3
    /// gained connected/static/kernel/isis alongside bgp. Pin every
    /// source spelling (with its metric knobs) as a settable path so
    /// the YANG containers can't drift from the config handlers.
    #[test]
    fn ospf_redistribute_source_paths_parse() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .expect("configure mode loads");
        yang.identity_resolve();
        let module = yang
            .find_module("configure")
            .expect("configure module present");
        let entry = to_entry(&yang, module);

        for proto in ["ospf", "ospfv3"] {
            for source in ["connected", "static", "kernel", "isis", "bgp"] {
                for suffix in ["", " metric 30", " metric-type type-1"] {
                    let path = format!("set router {proto} redistribute {source}{suffix}");
                    let (code, _comps, _state) = parse(&path, entry.clone(), None, State::new());
                    assert_eq!(code, ExecCode::Success, "`{path}` must be a settable path");
                }
            }
        }
    }
    /// `area <id> range <prefix> [not-advertise|cost]` — RFC 2328
    /// §12.4.3 aggregation, v2 and v3. Pin every spelling settable.
    #[test]
    fn ospf_area_range_paths_parse() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .expect("configure mode loads");
        yang.identity_resolve();
        let module = yang
            .find_module("configure")
            .expect("configure module present");
        let entry = to_entry(&yang, module);

        for (proto, prefix) in [("ospf", "10.1.0.0/16"), ("ospfv3", "2001:db8:1::/48")] {
            for suffix in ["", " not-advertise true", " cost 100"] {
                let path = format!("set router {proto} area 1 range {prefix}{suffix}");
                let (code, _comps, _state) = parse(&path, entry.clone(), None, State::new());
                assert_eq!(code, ExecCode::Success, "`{path}` must be a settable path");
            }
        }
    }
    /// `area <id> interface <n> passive` — passive interfaces, v2+v3.
    #[test]
    fn ospf_interface_passive_paths_parse() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .expect("configure mode loads");
        yang.identity_resolve();
        let module = yang
            .find_module("configure")
            .expect("configure module present");
        let entry = to_entry(&yang, module);

        for proto in ["ospf", "ospfv3"] {
            let path = format!("set router {proto} area 0 interface eth0 passive true");
            let (code, _comps, _state) = parse(&path, entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "`{path}` must be a settable path");
        }
    }
    /// `default-information originate [always|metric|metric-type]` —
    /// Type-5 default origination, v2 and v3. Pin every spelling.
    #[test]
    fn ospf_default_information_paths_parse() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .expect("configure mode loads");
        yang.identity_resolve();
        let module = yang
            .find_module("configure")
            .expect("configure module present");
        let entry = to_entry(&yang, module);

        for proto in ["ospf", "ospfv3"] {
            for suffix in ["", " always true", " metric 5", " metric-type type-1"] {
                let path = format!("set router {proto} default-information originate{suffix}");
                let (code, _comps, _state) = parse(&path, entry.clone(), None, State::new());
                assert_eq!(code, ExecCode::Success, "`{path}` must be a settable path");
            }
        }
    }
    /// `router ospfv3 graceful-restart` config knobs — pin all four
    /// spellings settable (they previously existed only for v2).
    #[test]
    fn ospfv3_graceful_restart_paths_parse() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .expect("configure mode loads");
        yang.identity_resolve();
        let module = yang
            .find_module("configure")
            .expect("configure module present");
        let entry = to_entry(&yang, module);

        for suffix in [
            "helper-enabled true",
            "max-grace-period 900",
            "helper-strict-lsa-checking false",
            "drain-time-ms 500",
        ] {
            let path = format!("set router ospfv3 graceful-restart {suffix}");
            let (code, _comps, _state) = parse(&path, entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "`{path}` must be a settable path");
        }
    }
    /// Native `router ospfv3` authentication paths (RFC 7166 trailer)
    /// — previously the v3 trailer was configurable only through the
    /// shared v2 interface tree. Pin every spelling settable.
    #[test]
    fn ospfv3_interface_authentication_paths_parse() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .expect("configure mode loads");
        yang.identity_resolve();
        let module = yang
            .find_module("configure")
            .expect("configure module present");
        let entry = to_entry(&yang, module);

        for path in [
            "set router ospfv3 area 0 interface eth0 authentication null",
            "set router ospfv3 area 0 interface eth0 authentication message-digest",
            "set router ospfv3 area 0 interface eth0 crypto-key 1 hmac-sha-1 shasecret",
            "set router ospfv3 area 0 interface eth0 crypto-key 1 hmac-sha-256 shasecret",
            "set router ospfv3 area 0 interface eth0 crypto-key 1 hmac-sha-384 shasecret",
            "set router ospfv3 area 0 interface eth0 crypto-key 1 hmac-sha-512 shasecret",
            "set router ospfv3 area 0 interface eth0 key-chain OSPF-KC",
        ] {
            let (code, _comps, _state) = parse(path, entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "`{path}` must be a settable path");
        }

        // RFC 7166 has no simple-password mode — the v2-only
        // spellings must NOT parse under router ospfv3.
        for path in [
            "set router ospfv3 area 0 interface eth0 authentication simple",
            "set router ospfv3 area 0 interface eth0 authentication-key secret08",
            "set router ospfv3 area 0 interface eth0 message-digest-key 1 md5 md5secret",
        ] {
            let (code, _comps, _state) = parse(path, entry.clone(), None, State::new());
            assert_ne!(code, ExecCode::Success, "`{path}` must NOT be settable");
        }
    }

    /// `router static <afi> route <prefix> nexthop blackhole` — the
    /// discard keyword sits at the nexthop-key position (a union with
    /// the address type). Pin both AFIs as settable alongside a normal
    /// address nexthop.
    #[test]
    fn static_route_nexthop_blackhole_paths_parse() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};
        use libyang::to_entry;

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.read_with_resolve("configure")
            .expect("configure mode loads");
        yang.identity_resolve();
        let module = yang
            .find_module("configure")
            .expect("configure module present");
        let entry = to_entry(&yang, module);

        for path in [
            "set router static ipv4 route 10.9.9.0/24 nexthop blackhole",
            "set router static ipv4 route 10.9.9.0/24 nexthop 10.0.0.2",
            "set router static ipv6 route 2001:db8:dead::/48 nexthop blackhole",
            "set router static ipv6 route 2001:db8:dead::/48 nexthop 2001:db8::2",
        ] {
            let (code, _comps, _state) = parse(path, entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "`{path}` must be a settable path");
        }
    }
}

/// Drift gate for the BGP config audit files in `docs/` (see
/// `docs/design/bgp-config-audit-followups.md`). The audits went stale
/// for months because nothing regenerated them (fixed once in #2047);
/// these tests rebuild both lists in-memory — the schema side from the
/// same `YangStore`/`to_entry` pipeline `ConfigManager::init` uses, the
/// handler side from the registration call sites in `src/bgp/` — and
/// compare them byte-exact against the docs, so any YANG or
/// `callback_build` change that lands without touching the audits fails
/// `cargo test`. `to_entry` child order is nondeterministic between
/// runs (augment injection order), so the canonical file order is a
/// plain byte sort; regenerate with
/// `ZEBRA_UPDATE_AUDIT_DOCS=1 cargo test -p zebra-rs bgp_config_audit`.
#[cfg(test)]
mod bgp_config_audit_tests {
    use libyang::{Entry, YangStore, to_entry};
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::{Path, PathBuf};
    use std::rc::Rc;

    const UPDATE_ENV: &str = "ZEBRA_UPDATE_AUDIT_DOCS";

    fn docs_path(name: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../docs")
            .join(name)
    }

    fn configure_entry() -> Rc<Entry> {
        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        // The audits pin the tree exactly as the daemon builds it, so
        // the always-on feature set must match `init()` (a stock start
        // has no --feature specs).
        super::enable_features(&mut yang, &[]);
        yang.read_with_resolve("configure")
            .expect("configure mode loads");
        yang.identity_resolve();
        let module = yang
            .find_module("configure")
            .expect("configure module present");
        to_entry(&yang, module)
    }

    fn child(e: &Rc<Entry>, name: &str) -> Rc<Entry> {
        e.dir
            .borrow()
            .iter()
            .find(|c| c.name == name)
            .unwrap_or_else(|| panic!("schema node `{name}` missing"))
            .clone()
    }

    /// Kind tag as used by `docs/schema-paths.txt`.
    fn kind(e: &Entry) -> String {
        if e.is_list() {
            format!("list keys={}", e.key.join(","))
        } else if e.is_container() {
            if e.presence {
                "p-container"
            } else {
                "container"
            }
            .into()
        } else if e.is_leaflist() {
            "leaf-list".into()
        } else {
            "leaf".into()
        }
    }

    /// Collect `path → kind` for every descendant of `e`. With
    /// `skip_key_leaves`, list-key leaves are omitted — the docs
    /// convention (a list's keys are implied by its `keys=` tag).
    fn schema_walk(
        e: &Rc<Entry>,
        path: &str,
        skip_key_leaves: bool,
        out: &mut BTreeMap<String, String>,
    ) {
        for c in e.dir.borrow().iter() {
            if skip_key_leaves && c.is_leaf() && e.is_list() && e.key.contains(&c.name) {
                continue;
            }
            let p = format!("{}/{}", path, c.name);
            out.insert(p.clone(), kind(c));
            schema_walk(c, &p, skip_key_leaves, out);
        }
    }

    /// Every config-handler registration in `src/bgp/`: a
    /// `.callback_add(` / `.pcallback_add(` / `.callback_peer(` /
    /// `.timer(` call whose first argument is a string literal
    /// (possibly on the next line). `callback_peer` prepends
    /// `/router/bgp/neighbor` and `timer` prepends
    /// `/router/bgp/neighbor/timers`, mirroring the helpers in
    /// `src/bgp/config.rs` / `src/bgp/inst.rs`.
    fn registered_handler_paths() -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        let mut stack = vec![Path::new(env!("CARGO_MANIFEST_DIR")).join("src/bgp")];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).expect("src/bgp readable") {
                let path = entry.expect("dir entry").path();
                if path.is_dir() {
                    stack.push(path);
                    continue;
                }
                if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                    continue;
                }
                let text = std::fs::read_to_string(&path).expect("source readable");
                scan_registrations(&text, &mut out);
            }
        }
        out
    }

    fn scan_registrations(text: &str, out: &mut BTreeSet<String>) {
        for (needle, prefix) in [
            (".callback_add(", ""),
            (".pcallback_add(", ""),
            (".callback_peer(", "/router/bgp/neighbor"),
            (".timer(", "/router/bgp/neighbor/timers"),
        ] {
            let mut from = 0;
            while let Some(pos) = text[from..].find(needle) {
                from += pos + needle.len();
                // Only calls whose first argument is a string literal
                // register a path (`.timer(expr)` etc. are unrelated).
                // The literal may be empty: `callback_peer("")` is the
                // bare /router/bgp/neighbor registration.
                if let Some(lit) = text[from..].trim_start().strip_prefix('"')
                    && let Some(end) = lit.find('"')
                {
                    out.insert(format!("{prefix}{}", &lit[..end]));
                }
            }
        }
    }

    /// Byte-exact compare against `docs/<name>`, or rewrite it when
    /// `ZEBRA_UPDATE_AUDIT_DOCS` is set. On mismatch the panic lists
    /// the set difference so the failing entry is visible without
    /// regenerating.
    fn assert_doc_matches(name: &str, want_lines: &[String]) {
        let path = docs_path(name);
        let want = want_lines.join("\n") + "\n";
        if std::env::var_os(UPDATE_ENV).is_some() {
            std::fs::write(&path, &want).expect("audit doc writable");
            return;
        }
        let got = std::fs::read_to_string(&path).expect("audit doc readable");
        if got == want {
            return;
        }
        let got_set: BTreeSet<&str> = got.lines().collect();
        let want_set: BTreeSet<&str> = want_lines.iter().map(String::as_str).collect();
        let missing: Vec<&&str> = want_set.difference(&got_set).collect();
        let stale: Vec<&&str> = got_set.difference(&want_set).collect();
        panic!(
            "docs/{name} does not match the current tree.\n\
             in code but missing from doc: {missing:#?}\n\
             in doc but gone from code: {stale:#?}\n\
             (byte-sorted order is canonical; regenerate with \
             `{UPDATE_ENV}=1 cargo test -p zebra-rs bgp_config_audit`)"
        );
    }

    #[test]
    fn schema_paths_doc_is_current() {
        let top = configure_entry();
        let bgp = child(&child(&child(&top, "set"), "router"), "bgp");
        let mut map = BTreeMap::new();
        schema_walk(&bgp, "/router/bgp", true, &mut map);
        let lines: Vec<String> = map.iter().map(|(p, k)| format!("{p}\t{k}")).collect();
        assert_doc_matches("schema-paths.txt", &lines);
    }

    #[test]
    fn handler_paths_doc_is_current() {
        let lines: Vec<String> = registered_handler_paths().into_iter().collect();
        assert_doc_matches("handler-paths.txt", &lines);
    }

    /// Per-AFI neighbor knobs the per-VRF neighbor deliberately does NOT
    /// mirror from the global neighbor, each with the reason it is out.
    ///
    /// Anything listed here is a decision; anything *not* listed is
    /// expected to exist in both subtrees. Entries are the path suffix
    /// below `afi-safi`.
    /// Per-AFI neighbor knobs the per-VRF neighbor deliberately does NOT
    /// mirror from the global neighbor, each with the reason it is out.
    ///
    /// Anything listed here is a decision; anything *not* listed is
    /// expected to exist in both subtrees. Entries are the path suffix
    /// below `afi-safi`.
    ///
    /// Only `maximum-prefix` is left out. Keep the list (and this test) —
    /// it is what makes the next divergence fail CI instead of going
    /// unnoticed for a release.
    const VRF_AFI_KNOB_EXCLUSIONS: &[(&str, &str)] = &[
        ("maximum-prefix/limit", MAX_PREFIX_VRF_EXCLUSION),
        ("maximum-prefix/warning-threshold", MAX_PREFIX_VRF_EXCLUSION),
        ("maximum-prefix/warning-only", MAX_PREFIX_VRF_EXCLUSION),
        ("maximum-prefix/force", MAX_PREFIX_VRF_EXCLUSION),
        ("maximum-prefix/restart", MAX_PREFIX_VRF_EXCLUSION),
        ("default-encapsulation", "a CE peer has no EVPN family"),
    ];
    const MAX_PREFIX_VRF_EXCLUSION: &str =
        "`clear bgp` does not reach a CE peer's task, so a peer held in Idle could not be cleared";

    /// The per-VRF neighbor's `afi-safi` knob set must equal the global
    /// neighbor's, modulo [`VRF_AFI_KNOB_EXCLUSIONS`].
    ///
    /// This is the drift guard for the import effort: adding a knob to
    /// `/router/bgp/neighbor/afi-safi` without either adding the per-VRF
    /// counterpart or recording *why* it is excluded fails here. Without
    /// it the two subtrees silently diverge, which is precisely how the
    /// VRF neighbor ended up with one knob against the global
    /// neighbor's twelve.
    ///
    /// Compares schema shape, not handlers — a leaf present in both
    /// subtrees but wired in only one is caught by the orphan report.
    #[test]
    fn vrf_afi_knob_parity() {
        let top = configure_entry();
        let bgp = child(&child(&child(&top, "set"), "router"), "bgp");
        let mut map = BTreeMap::new();
        schema_walk(&bgp, "/router/bgp", true, &mut map);

        let suffixes = |prefix: &str| -> BTreeSet<String> {
            map.keys()
                .filter_map(|p| p.strip_prefix(prefix))
                .filter_map(|rest| rest.strip_prefix('/'))
                .map(str::to_string)
                .collect()
        };

        let global = suffixes("/router/bgp/neighbor/afi-safi");
        let vrf = suffixes("/router/bgp/vrf/neighbor/afi-safi");

        let excluded: BTreeSet<&str> = VRF_AFI_KNOB_EXCLUSIONS.iter().map(|(k, _)| *k).collect();

        // In the global subtree, absent from the VRF one, and not an
        // acknowledged exclusion.
        let unimported: Vec<&String> = global
            .difference(&vrf)
            .filter(|p| !excluded.contains(p.as_str()))
            // A container whose children are all excluded is itself
            // legitimately absent (e.g. `policy` once policy/{in,out} are).
            .filter(|p| !excluded.iter().any(|e| e.starts_with(&format!("{p}/"))))
            .collect();
        assert!(
            unimported.is_empty(),
            "per-AFI knobs exist on the global neighbor but not on the per-VRF \
             neighbor: {unimported:#?}\n\
             Either mirror them under /router/bgp/vrf/neighbor/afi-safi (sharing \
             a setter from src/bgp/afi_knob.rs) or add them to \
             VRF_AFI_KNOB_EXCLUSIONS with the reason."
        );

        // The reverse: a VRF-only knob means the global neighbor is
        // missing something, which is equally a divergence.
        let vrf_only: Vec<&String> = vrf.difference(&global).collect();
        assert!(
            vrf_only.is_empty(),
            "per-AFI knobs exist on the per-VRF neighbor but not on the global \
             neighbor: {vrf_only:#?}"
        );

        // A stale exclusion (knob since imported, or renamed) is dead
        // documentation that will mislead the next reader.
        let stale: Vec<&&str> = excluded
            .iter()
            .filter(|e| vrf.contains(**e) || !global.contains(**e))
            .collect();
        assert!(
            stale.is_empty(),
            "VRF_AFI_KNOB_EXCLUSIONS entries no longer apply (imported, or gone \
             from the global neighbor): {stale:#?}"
        );
    }

    /// The whole `/router/bgp/tracing` and `/router/bgp/neighbor/tracing`
    /// subtrees are handled by `config_tracing_dispatch`
    /// (`src/bgp/tracing.rs`) rather than per-node callbacks.
    fn traced(p: &str) -> bool {
        ["/router/bgp/tracing", "/router/bgp/neighbor/tracing"]
            .iter()
            .any(|t| {
                p.strip_prefix(t)
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
            })
    }

    /// Recompute the orphan-report figures — settable / handled /
    /// orphan counts, the bare-node section, and the stale-handler
    /// section — and pin them against the numbers and path lists in
    /// `docs/orphan-report.txt`. The prose is hand-maintained, so this
    /// test never rewrites the file; on failure, update the report by
    /// hand (and its notes, which explain every entry).
    #[test]
    fn orphan_report_is_current() {
        let top = configure_entry();
        let set = child(&top, "set");
        // Full tree (key leaves included) — the stale-handler check
        // must see nodes outside /router/bgp (e.g. /community-list).
        let mut full = BTreeMap::new();
        schema_walk(&set, "", false, &mut full);
        let bgp = child(&child(&set, "router"), "bgp");
        let mut bgp_map = BTreeMap::new();
        schema_walk(&bgp, "/router/bgp", true, &mut bgp_map);
        let handlers = registered_handler_paths();

        let settable: BTreeMap<&str, &str> = bgp_map
            .iter()
            .filter(|(_, k)| k.as_str() != "container")
            .map(|(p, k)| (p.as_str(), k.as_str()))
            .collect();
        let handled: BTreeSet<&str> = settable
            .keys()
            .copied()
            .filter(|p| handlers.contains(*p) || traced(p))
            .collect();
        let mut bare = BTreeSet::new();
        let mut orphans = BTreeSet::new();
        for (&p, &k) in &settable {
            if handled.contains(p) {
                continue;
            }
            let dir_kind = k.starts_with("list") || k == "p-container";
            let prefix = format!("{p}/");
            if dir_kind && handled.iter().any(|h| h.starts_with(&prefix)) {
                bare.insert(p);
            } else {
                orphans.insert(p);
            }
        }
        let stale: BTreeSet<&str> = handlers
            .iter()
            .map(String::as_str)
            .filter(|p| !full.contains_key(*p))
            .collect();

        // Parse the report's machine-checkable parts.
        let report =
            std::fs::read_to_string(docs_path("orphan-report.txt")).expect("report readable");
        let mut doc_orphans = BTreeSet::new();
        let mut doc_bare = BTreeSet::new();
        let mut doc_stale = BTreeSet::new();
        let mut doc_counts = BTreeMap::new();
        let mut section = "";
        for line in report.lines() {
            if line.starts_with("== Bare") {
                section = "bare";
            } else if line.starts_with("== Handler paths") {
                section = "stale";
            } else if line.starts_with("==") {
                section = "";
            } else if let Some(rest) = line.strip_prefix("ORPHAN ") {
                doc_orphans.insert(rest.split_whitespace().last().expect("orphan path"));
            } else if let Some((label, n)) = line.split_once(':') {
                if let Ok(n) = n.trim().parse::<usize>() {
                    doc_counts.insert(label.to_string(), n);
                }
            } else if let Some(entry) = line.strip_prefix("  /") {
                let path = entry.split_whitespace().next().expect("section path");
                match section {
                    "bare" => {
                        doc_bare.insert(format!("/{path}"));
                    }
                    "stale" => {
                        doc_stale.insert(format!("/{path}"));
                    }
                    _ => {}
                }
            }
        }
        let doc_bare: BTreeSet<&str> = doc_bare.iter().map(String::as_str).collect();
        let doc_stale: BTreeSet<&str> = doc_stale.iter().map(String::as_str).collect();

        assert_eq!(
            doc_counts.get("Total settable schema nodes").copied(),
            Some(settable.len()),
            "settable-node count drifted"
        );
        assert_eq!(
            doc_counts.get("Handled").copied(),
            Some(handled.len()),
            "handled-node count drifted"
        );
        assert_eq!(
            doc_counts.get("Orphans").copied(),
            Some(orphans.len()),
            "orphan count drifted"
        );
        assert_eq!(doc_orphans, orphans, "ORPHAN entries drifted");
        assert_eq!(doc_bare, bare, "bare list/p-container section drifted");
        assert_eq!(doc_stale, stale, "stale-handler section drifted");
    }
}

#[cfg(test)]
mod feature_gate_tests {
    use super::*;
    use libyang::to_entry;
    use std::sync::atomic::{AtomicU32, Ordering};

    /// A scratch module that augments `set router` in the real
    /// configure tree with a container gated on `feat:insomnia` from the
    /// shipped zebra-features registry, exercising the augment path of
    /// the gating (the shipped `interface ipv4 address dhcp` enum arm
    /// covers the in-module path — see
    /// `shipped_interface_ipv4_address_dhcp_gated_on_insomnia`).
    const FIXTURE: &str = r#"
module test-insomnia-gated {
  yang-version "1";
  namespace "urn:test:test-insomnia-gated";
  prefix "tig";

  import configure {
    prefix configure;
  }

  import config {
    prefix config;
  }

  import zebra-features {
    prefix feat;
  }

  augment "/configure:set/config:router" {
    container insomnia-test {
      if-feature feat:insomnia;
      leaf tag {
        type string;
      }
    }
  }
}
"#;

    /// Build the configure tree from the shipped `yang/` plus the
    /// fixture module, with the given `--feature` specs applied, and
    /// report whether the gated `set router insomnia-test` node exists.
    fn gated_node_present(features: &[&str]) -> bool {
        static SEQ: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "zebra-rs-insomnia-gate-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("fixture dir");
        std::fs::write(dir.join("test-insomnia-gated.yang"), FIXTURE).expect("fixture written");

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        yang.add_path(dir.to_str().expect("utf-8 temp path"));
        let specs: Vec<String> = features.iter().map(|s| s.to_string()).collect();
        enable_features(&mut yang, &specs);
        yang.read_with_resolve("configure")
            .expect("configure loads");
        yang.read_with_resolve("test-insomnia-gated")
            .expect("fixture loads");
        yang.identity_resolve();
        let module = yang.find_module("configure").expect("configure module");
        let entry = to_entry(&yang, module);
        let _ = std::fs::remove_dir_all(&dir);

        // The shipped schema plus the fixture must build clean — a
        // diagnostic here would also mean warn-spam at every daemon
        // startup (init() now logs them).
        let diagnostics = yang.take_diagnostics();
        assert!(
            diagnostics.is_empty(),
            "unexpected yang diagnostics: {diagnostics:?}"
        );

        let child = |e: &Rc<Entry>, name: &str| -> Option<Rc<Entry>> {
            e.dir.borrow().iter().find(|c| c.name == name).cloned()
        };
        let set = child(&entry, "set").expect("set subtree");
        let router = child(&set, "router").expect("router subtree");
        child(&router, "insomnia-test").is_some()
    }

    #[test]
    fn gated_node_absent_by_default() {
        assert!(
            !gated_node_present(&[]),
            "feature-gated node must be pruned with no --feature"
        );
    }

    #[test]
    fn bare_feature_spec_resolves_to_zebra_features() {
        assert!(
            gated_node_present(&["insomnia"]),
            "--feature insomnia enables it"
        );
    }

    #[test]
    fn module_qualified_spec_must_name_the_defining_module() {
        assert!(gated_node_present(&["zebra-features:insomnia"]));
        assert!(
            !gated_node_present(&["config:insomnia"]),
            "a feature enabled against the wrong module stays off"
        );
    }

    #[test]
    fn the_old_iso_name_still_enables_insomnia() {
        assert!(gated_node_present(&["iso"]), "--feature iso enables it");
        assert!(gated_node_present(&["zebra-features:iso"]));
    }

    /// The runtime side of a feature (`system hostname` naming the system)
    /// follows the same specs as the schema side, old name included: a unit
    /// file that still says `--feature iso` gets both or neither.
    #[test]
    fn feature_enabled_follows_the_specs_and_their_old_names() {
        let specs = |names: &[&str]| names.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let insomnia =
            |names: &[&str]| feature_enabled(&specs(names), "zebra-features", "insomnia");
        assert!(insomnia(&["insomnia"]));
        assert!(insomnia(&["zebra-features:insomnia"]));
        assert!(insomnia(&["iso"]));
        assert!(insomnia(&["zebra-features:iso"]));
        assert!(insomnia(&["etree", "insomnia"]));
        assert!(!insomnia(&[]));
        assert!(!insomnia(&["etree"]));
        // Another module's feature of the same name is not ours.
        assert!(!insomnia(&["ietf-bgp:insomnia"]));
        assert!(!insomnia(&["insomniac"]));
    }

    #[test]
    fn the_old_iso_name_is_warned_as_deprecated() {
        let warnings = feature_warnings(&["iso", "zebra-features:iso"]);
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(
            warnings[0].contains("--feature iso is deprecated")
                && warnings[0].ends_with("use --feature insomnia"),
            "{}",
            warnings[0]
        );
        assert!(
            warnings[1].ends_with("use --feature zebra-features:insomnia"),
            "{}",
            warnings[1]
        );
    }

    /// The `--feature` warnings `init()` would log for `features`,
    /// against the shipped exec and configure schema.
    fn feature_warnings(features: &[&str]) -> Vec<String> {
        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        let specs: Vec<String> = features.iter().map(|s| s.to_string()).collect();
        enable_features(&mut yang, &specs);
        yang.read_with_resolve("exec").expect("exec loads");
        yang.read_with_resolve("configure")
            .expect("configure loads");
        feature_flag_warnings(&yang, &specs)
            .into_iter()
            .map(|warning| warning.message)
            .collect()
    }

    #[test]
    fn a_declared_feature_raises_no_warning() {
        let warnings = feature_warnings(&[
            "insomnia",
            "etree",
            "sonic",
            "sdplane",
            "zebra-features:insomnia",
            "iana-bgp-types:graceful-restart",
        ]);
        assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
    }

    #[test]
    fn an_undeclared_bare_feature_lists_the_registry() {
        let warnings = feature_warnings(&["firewall"]);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        let warning = &warnings[0];
        assert!(
            warning.contains(
                "--feature firewall: module \"zebra-features\" declares no feature \"firewall\""
            ),
            "{warning}"
        );
        let declared = warning
            .split_once("(it declares: ")
            .and_then(|(_, rest)| rest.split_once(')'))
            .map(|(list, _)| list.split(", ").collect::<Vec<_>>())
            .expect("the declared list is named");
        assert!(declared.contains(&"insomnia"), "{warning}");
        assert!(declared.contains(&"etree"), "{warning}");
    }

    #[test]
    fn a_wrong_or_unloaded_module_is_warned() {
        let warnings = feature_warnings(&["config:insomnia", "no-such-module:insomnia"]);
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(
            warnings[0]
                .contains("module \"config\" declares no feature \"insomnia\" (it declares: none)"),
            "{}",
            warnings[0]
        );
        assert!(
            warnings[1].contains("no loaded YANG module is named \"no-such-module\""),
            "{}",
            warnings[1]
        );
    }

    /// Whether the shipped `interface <name> ipv4 address` union
    /// accepts the `dhcp` value. It was the first feature-gated schema
    /// element (`if-feature feat:insomnia` on the enum arm) while the
    /// value was schema only; with the DHCP client it is ungated.
    fn shipped_dhcp_present(features: &[&str]) -> bool {
        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        let specs: Vec<String> = features.iter().map(|s| s.to_string()).collect();
        enable_features(&mut yang, &specs);
        yang.read_with_resolve("configure")
            .expect("configure loads");
        yang.identity_resolve();
        let module = yang.find_module("configure").expect("configure module");
        let entry = to_entry(&yang, module);

        let child = |e: &Rc<Entry>, name: &str| -> Option<Rc<Entry>> {
            e.dir.borrow().iter().find(|c| c.name == name).cloned()
        };
        let set = child(&entry, "set").expect("set subtree");
        let interface = child(&set, "interface").expect("interface list");
        let ipv4 = child(&interface, "ipv4").expect("ipv4 container");
        let list = child(&ipv4, "address").expect("address list");
        let address = child(&list, "address").expect("address key leaf");
        address
            .type_node
            .as_ref()
            .expect("address type resolved")
            .union
            .iter()
            .any(|arm| arm.enum_stmt.iter().any(|e| e.name == "dhcp"))
    }

    #[test]
    fn shipped_interface_ipv4_address_dhcp_is_ungated() {
        assert!(
            shipped_dhcp_present(&[]),
            "interface ipv4 address dhcp must be there on a stock start"
        );
        assert!(shipped_dhcp_present(&["insomnia"]));
    }

    /// End-to-end CLI grammar of the DHCP client's configuration:
    /// `address dhcp` and every `dhcp-options` leaf parse on a stock
    /// start, beside the plain prefix form.
    #[test]
    fn address_dhcp_and_its_options_parse_on_a_stock_start() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        enable_features(&mut yang, &[]);
        yang.read_with_resolve("configure")
            .expect("configure loads");
        yang.identity_resolve();
        let module = yang.find_module("configure").expect("configure module");
        let entry = to_entry(&yang, module);

        for line in [
            "set interface eth0 ipv4 address dhcp",
            "set interface eth0 ipv4 address 10.0.0.1/24",
            "set interface eth0 ipv4 dhcp-options client-id 01:02:03:04",
            "set interface eth0 ipv4 dhcp-options host-name edge1",
            "set interface eth0 ipv4 dhcp-options vendor-class-id zebra",
            "set interface eth0 ipv4 dhcp-options user-class isp",
            "set interface eth0 ipv4 dhcp-options default-route-distance 220",
            "set interface eth0 ipv4 dhcp-options no-default-route",
            "set interface eth0 ipv4 dhcp-options no-name-server",
            "set interface eth0 ipv4 dhcp-options reject 192.0.2.66",
            "set interface eth0 ipv4 dhcp-options reject 192.0.2.0/24",
        ] {
            let (code, _, _) = parse(line, entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "`{line}` must parse");
        }
        for line in [
            "set interface eth0 ipv4 dhcp-options default-route-distance 0",
            "set interface eth0 ipv4 dhcp-options reject not-an-address",
        ] {
            let (code, _, _) = parse(line, entry.clone(), None, State::new());
            assert_ne!(code, ExecCode::Success, "`{line}` must be refused");
        }
    }

    /// End-to-end CLI grammar of the RA host's configuration: `address
    /// autoconf` and the `ra-options` leaves parse on a stock start,
    /// beside the plain prefix form.
    #[test]
    fn address_autoconf_and_ra_options_parse_on_a_stock_start() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};

        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        enable_features(&mut yang, &[]);
        yang.read_with_resolve("configure")
            .expect("configure loads");
        yang.identity_resolve();
        let module = yang.find_module("configure").expect("configure module");
        let entry = to_entry(&yang, module);

        for line in [
            "set interface eth0 ipv6 address autoconf",
            "set interface eth0 ipv6 address 2001:db8::1/64",
            "set interface eth0 ipv6 ra-options default-route-distance 220",
            "set interface eth0 ipv6 ra-options no-default-route",
            "set interface eth0 ipv6 ra-options no-name-server",
        ] {
            let (code, _, _) = parse(line, entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "`{line}` must parse");
        }
        for line in [
            "set interface eth0 ipv6 address slaac",
            "set interface eth0 ipv6 ra-options default-route-distance 0",
            "set interface eth0 ipv6 ra-options default-route-distance 256",
        ] {
            let (code, _, _) = parse(line, entry.clone(), None, State::new());
            assert_ne!(code, ExecCode::Success, "`{line}` must be refused");
        }
    }

    /// End-to-end CLI grammar of the DHCPv6 client's configuration:
    /// `address dhcpv6` and every `dhcpv6-options` leaf parse on a stock
    /// start, and a DUID that is not colon-separated hex octets, or too
    /// few of them, is refused by the schema, as is a delegation whose
    /// id or hint is out of range.
    #[test]
    fn address_dhcpv6_and_dhcpv6_options_parse_on_a_stock_start() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};

        let entry = shipped_tree(&[]);
        for line in [
            "set interface eth0 ipv6 address dhcpv6",
            "set interface eth0 ipv6 dhcpv6-options duid 00:03:00:01:02:00:00:00:00:01",
            "set interface eth0 ipv6 dhcpv6-options duid 00:04:AB",
            "set interface eth0 ipv6 dhcpv6-options parameters-only",
            "set interface eth0 ipv6 dhcpv6-options rapid-commit",
            "set interface eth0 ipv6 dhcpv6-options no-release",
            "set interface eth0 ipv6 dhcpv6-options pd 0",
            "set interface eth0 ipv6 dhcpv6-options pd 4294967295 length 32",
            "set interface eth0 ipv6 dhcpv6-options pd 1 length 64",
            "set interface eth0 ipv6 dhcpv6-options pd 1 interface eth1",
            "set interface eth0 ipv6 dhcpv6-options pd 1 interface eth1 sla-id 0",
            "set interface eth0 ipv6 dhcpv6-options pd 1 interface eth1 sla-id 4294967295",
            "set interface eth0 ipv6 dhcpv6-options pd 1 interface eth1 address 1",
            "set interface eth0 ipv6 dhcpv6-options pd 1 interface lo address 18446744073709551615",
        ] {
            let (code, _, _) = parse(line, entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "`{line}` must parse");
        }
        // A delegation reaches its callbacks under the interface and its
        // id: the entry, and the hint as a leaf of it.
        for (typed, path, args) in [
            (
                "pd 7",
                "/set/interface/ipv6/dhcpv6-options/pd",
                vec!["eth0", "7"],
            ),
            (
                "pd 7 length 56",
                "/set/interface/ipv6/dhcpv6-options/pd/length",
                vec!["eth0", "7", "56"],
            ),
            // An interface numbered from it: an entry under the
            // delegation, with leaves of its own.
            (
                "pd 7 interface eth1",
                "/set/interface/ipv6/dhcpv6-options/pd/interface",
                vec!["eth0", "7", "eth1"],
            ),
            (
                "pd 7 interface eth1 sla-id 3",
                "/set/interface/ipv6/dhcpv6-options/pd/interface/sla-id",
                vec!["eth0", "7", "eth1", "3"],
            ),
            (
                "pd 7 interface eth1 address 1",
                "/set/interface/ipv6/dhcpv6-options/pd/interface/address",
                vec!["eth0", "7", "eth1", "1"],
            ),
        ] {
            let line = format!("set interface eth0 ipv6 dhcpv6-options {typed}");
            let (code, _, state) = parse(&line, entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "`{line}` must parse");
            let (at, given) = crate::config::path_from_command(&state.paths);
            assert_eq!(at, path, "`{line}`");
            assert_eq!(given.0, args, "`{line}`");
        }
        // An abbreviated keyword reaches the callbacks spelled out, as
        // everywhere in the CLI. That makes IPv4's `dhcp` an abbreviation
        // of `dhcpv6` here.
        for typed in ["dhcpv6", "dhcp", "d"] {
            let line = format!("set interface eth0 ipv6 address {typed}");
            let (code, _, state) = parse(&line, entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "`{line}` must parse");
            let (path, args) = crate::config::path_from_command(&state.paths);
            assert_eq!(path, "/set/interface/ipv6/address");
            assert_eq!(args.0, ["eth0", "dhcpv6"], "`{line}`");
        }
        for line in [
            "set interface eth0 ipv6 address dhcp6",
            "set interface eth0 ipv6 dhcpv6-options duid 00:03",
            "set interface eth0 ipv6 dhcpv6-options duid 0003000102",
            "set interface eth0 ipv6 dhcpv6-options duid 00:03:0:01",
            "set interface eth0 ipv6 dhcpv6-options duid 00:03:zz:01",
            "set interface eth0 ipv6 dhcpv6-options duid 00:03:00:",
            "set interface eth0 ipv6 dhcpv6-options temporary",
            "set interface eth0 ipv6 dhcpv6-options pd 4294967296",
            "set interface eth0 ipv6 dhcpv6-options pd one",
            "set interface eth0 ipv6 dhcpv6-options pd 1 length 31",
            "set interface eth0 ipv6 dhcpv6-options pd 1 length 65",
            "set interface eth0 ipv6 dhcpv6-options pd 1 interface eth1 sla-id 4294967296",
            "set interface eth0 ipv6 dhcpv6-options pd 1 interface eth1 sla-id -1",
            "set interface eth0 ipv6 dhcpv6-options pd 1 interface eth1 address 0",
            "set interface eth0 ipv6 dhcpv6-options pd 1 interface eth1 address 18446744073709551616",
            "set interface eth0 ipv6 dhcpv6-options pd 1 interface eth1 address ::1",
        ] {
            let (code, _, _) = parse(line, entry.clone(), None, State::new());
            assert_ne!(code, ExecCode::Success, "`{line}` must be refused");
        }
    }

    /// The DHCP client's exec grammar is zebra-rs's own: it parses on a
    /// stock start and is routed to the `dhcpc` task, ahead of the rule
    /// that hands every other `show dhcp …` to insomnia.
    #[test]
    fn dhcp_client_show_and_verbs_route_to_dhcpc() {
        use crate::config::parse::{State, parse};
        use crate::config::path_from_command;

        for features in [&[][..], &["insomnia"]] {
            let entry = shipped_tree_mode("exec", features);
            let cases: [(&str, &str, &[&str]); 8] = [
                (
                    "show dhcpv6 client leases",
                    "/show/dhcpv6/client/leases",
                    &[],
                ),
                (
                    "show dhcpv6 client leases interface eth0",
                    "/show/dhcpv6/client/leases/interface",
                    &["eth0"],
                ),
                (
                    "renew dhcpv6 interface eth0",
                    "/renew/dhcpv6/interface",
                    &["eth0"],
                ),
                (
                    "release dhcpv6 interface eth0",
                    "/release/dhcpv6/interface",
                    &["eth0"],
                ),
                ("show dhcp client leases", "/show/dhcp/client/leases", &[]),
                (
                    "show dhcp client leases interface eth0",
                    "/show/dhcp/client/leases/interface",
                    &["eth0"],
                ),
                (
                    "renew dhcp interface eth0",
                    "/renew/dhcp/interface",
                    &["eth0"],
                ),
                (
                    "release dhcp interface eth0",
                    "/release/dhcp/interface",
                    &["eth0"],
                ),
            ];
            for (cmd, path, args) in cases {
                let (code, _, state) = parse(cmd, entry.clone(), None, State::new());
                assert_eq!(code, ExecCode::Success, "parse `{cmd}`");
                assert!(state.show, "`{cmd}` is answered like a show order");
                assert_eq!(show_proto(&state.paths), "dhcpc", "routing for `{cmd}`");
                assert_eq!(show_proto_name(&state.paths), "DHCP client");
                let (got, mut got_args) = path_from_command(&state.paths);
                assert_eq!(got, path, "path of `{cmd}`");
                let mut list = Vec::new();
                while let Some(arg) = got_args.string() {
                    list.push(arg);
                }
                assert_eq!(list, args, "args of `{cmd}`");
            }
        }
        // insomnia's views stay gated, and stay insomnia's.
        for family in ["dhcp", "dhcpv6"] {
            let cmd = format!("show {family} server leases");
            let stock = shipped_tree_mode("exec", &[]);
            let (code, _, _) = parse(&cmd, stock, None, State::new());
            assert_ne!(code, ExecCode::Success, "`{cmd}` is insomnia-gated");
            let gated = shipped_tree_mode("exec", &["insomnia"]);
            let (code, _, state) = parse(&cmd, gated, None, State::new());
            assert_eq!(code, ExecCode::Success, "`{cmd}`");
            assert_eq!(show_proto(&state.paths), "dhcp", "`{cmd}`");
        }
    }

    /// `interface <name> {ipv4|ipv6} address` is a keyed list, so one
    /// command names exactly one address. As a leaf-list the CLI
    /// repeated the value position: `address dhcp ?` offered the value
    /// hints again beside `<cr>`, and `address dhcp dhcp` was accepted
    /// and stored `dhcp` twice.
    #[test]
    fn interface_address_takes_one_value_per_command() {
        use crate::config::parse::{State, parse};

        let entry = shipped_tree(&[]);
        let complete = |input: &str| {
            let (code, comps, _) = parse(input, entry.clone(), None, State::new());
            let names: Vec<String> = comps.into_iter().map(|c| c.name).collect();
            (code, names)
        };
        let names = |list: &[&str]| -> Vec<String> { list.iter().map(|s| s.to_string()).collect() };

        // Before the value: the value hints, no `<cr>`.
        assert_eq!(
            complete("set interface enp0s8 ipv4 address "),
            (ExecCode::Incomplete, names(&["<A.B.C.D/M>", "dhcp"]))
        );
        assert_eq!(
            complete("set interface enp0s8 ipv6 address "),
            (
                ExecCode::Incomplete,
                names(&["<X:X::X:X/M>", "autoconf", "dhcpv6"])
            )
        );

        // After one value: `<cr>` and nothing else.
        for input in [
            "set interface enp0s8 ipv4 address dhcp ",
            "set interface enp0s8 ipv4 address 10.0.0.1/24 ",
            "set interface enp0s8 ipv6 address 2001:db8::1/64 ",
            "set interface enp0s8 ipv6 address autoconf ",
        ] {
            assert_eq!(
                complete(input),
                (ExecCode::Success, names(&["<cr>"])),
                "`{input}`"
            );
        }

        // A second value is an error.
        for input in [
            "set interface enp0s8 ipv4 address dhcp dhcp",
            "set interface enp0s8 ipv4 address dhcp 10.0.0.1/24",
            "set interface enp0s8 ipv4 address 10.0.0.1/24 dhcp",
            "set interface enp0s8 ipv4 address 10.0.0.1/24 10.0.0.2/24",
            "set interface enp0s8 ipv6 address 2001:db8::1/64 2001:db8::2/64",
            "set interface enp0s8 ipv6 address autoconf autoconf",
            "set interface enp0s8 ipv6 address autoconf 2001:db8::1/64",
        ] {
            assert_eq!(complete(input).0, ExecCode::Nomatch, "`{input}`");
        }
    }

    /// The protocol-facing contract did not move with the leaf-list →
    /// keyed-list change: a line still dispatches to
    /// `/interface/{ipv4|ipv6}/address` with the interface name and one
    /// address as arguments (what `rib::link` and `dhcpc` register for),
    /// and an abbreviated `dhcp` still reaches them spelled out.
    #[test]
    fn interface_address_callback_path_and_args_are_unchanged() {
        use crate::config::parse::{State, parse};

        let entry = shipped_tree(&[]);
        for (line, path, value) in [
            (
                "set interface eth0 ipv4 address 10.0.0.1/24",
                "/interface/ipv4/address",
                "10.0.0.1/24",
            ),
            (
                "set interface eth0 ipv4 address dhcp",
                "/interface/ipv4/address",
                "dhcp",
            ),
            (
                "set interface eth0 ipv4 address dh",
                "/interface/ipv4/address",
                "dhcp",
            ),
            (
                "set interface eth0 ipv6 address 2001:db8::1/64",
                "/interface/ipv6/address",
                "2001:db8::1/64",
            ),
            (
                "set interface eth0 ipv6 address autoconf",
                "/interface/ipv6/address",
                "autoconf",
            ),
            (
                "set interface eth0 ipv6 address auto",
                "/interface/ipv6/address",
                "autoconf",
            ),
        ] {
            let (code, _, state) = parse(line, entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "`{line}`");
            let (got, args) = path_from_command(&path_try_trim("set", state.paths));
            assert_eq!(got, path, "`{line}`");
            let args: Vec<String> = args.0.into_iter().collect();
            assert_eq!(args, ["eth0", value], "`{line}`");
        }
    }

    /// The address list through every rendering and back. Entries come
    /// out one per line in the order they were set (`ordered-by user`:
    /// within a subnet the first address installed is the primary, so
    /// the order is configuration), a repeated `set` adds nothing, and
    /// each format `save` writes loads back to the same lines in the
    /// same order. So do the shapes written while `address` was a
    /// leaf-list — a `{ a; b; }` block in a saved `.conf`, a scalar
    /// sequence in YAML or JSON — which is what keeps existing config
    /// files loading.
    #[test]
    fn interface_address_list_renders_and_reloads() {
        use crate::config::parse::{State, parse};

        let entry = shipped_tree(&[]);
        let set_entry = entry
            .dir
            .borrow()
            .iter()
            .find(|e| e.name == "set")
            .cloned()
            .expect("set subtree");

        let apply = |store: &ConfigStore, cmd: &str| {
            let candidate = store.candidate.borrow().clone();
            let (code, _, state) = parse(cmd, entry.clone(), Some(candidate.clone()), State::new());
            assert_eq!(code, ExecCode::Success, "`{cmd}`");
            if state.set {
                set(path_try_trim("set", state.paths), candidate);
            } else {
                delete(path_try_trim("delete", state.paths), candidate);
            }
        };
        let list = |store: &ConfigStore| {
            let mut out = String::new();
            store.candidate.borrow().list(&mut out);
            out
        };
        // A fresh store built from loader output: what a daemon booting
        // on a saved file ends up with.
        let reload = |cmds: &[String]| {
            let store = ConfigStore::new();
            for cmd in cmds {
                apply(&store, cmd);
            }
            list(&store)
        };

        // Deliberately not in address order.
        let store = ConfigStore::new();
        for cmd in [
            "set interface eth0 ipv4 address 10.0.0.9/24",
            "set interface eth0 ipv4 address 10.0.0.1/24",
            "set interface eth0 ipv4 address 10.0.0.9/24",
            "set interface eth0 ipv4 address dhcp",
            "set interface eth0 ipv4 address dhcp",
            "set interface eth0 ipv6 address 2001:db8::2/64",
            "set interface eth0 ipv6 address 2001:db8::1/64",
        ] {
            apply(&store, cmd);
        }
        let lines = "interface eth0\n\
                     interface eth0 ipv4 address 10.0.0.9/24\n\
                     interface eth0 ipv4 address 10.0.0.1/24\n\
                     interface eth0 ipv4 address dhcp\n\
                     interface eth0 ipv6 address 2001:db8::2/64\n\
                     interface eth0 ipv6 address 2001:db8::1/64\n";
        assert_eq!(list(&store), lines);

        // What each loader must hand back: `list` plus the `set` keyword
        // (the brace loader does not emit the bare `interface eth0`).
        let set_lines: Vec<String> = lines.lines().map(|l| format!("set {l}")).collect();

        let mut brace = String::new();
        store.candidate.borrow().format(&mut brace);
        assert_eq!(
            brace,
            "interface eth0 {\n  ipv4 {\n    address 10.0.0.9/24;\n    address 10.0.0.1/24;\n    address dhcp;\n  }\n  ipv6 {\n    address 2001:db8::2/64;\n    address 2001:db8::1/64;\n  }\n}\n"
        );
        let loaded = load_config_file(brace);
        assert_eq!(loaded, set_lines[1..]);
        assert_eq!(reload(&loaded), lines);

        let mut json = String::new();
        store.candidate.borrow().json(&mut json);
        assert_eq!(
            json,
            r#"{"interface": [{"if-name":"eth0","ipv4":{"address": [{"address":"10.0.0.9/24"},{"address":"10.0.0.1/24"},{"address":"dhcp"}]},"ipv6":{"address": [{"address":"2001:db8::2/64"},{"address":"2001:db8::1/64"}]}}]}"#
        );
        let (loaded, errors) = json_read(set_entry.clone(), &json);
        assert!(errors.is_empty(), "json: {errors:?}");
        assert_eq!(loaded, set_lines);
        assert_eq!(reload(&loaded), lines);

        let mut yaml = String::new();
        store.candidate.borrow().yaml(&mut yaml);
        let (loaded, errors) = yaml_read(set_entry.clone(), &yaml);
        assert!(errors.is_empty(), "yaml: {errors:?}");
        assert_eq!(loaded, set_lines);
        assert_eq!(reload(&loaded), lines);

        // The leaf-list era shapes.
        let old_brace = "interface eth0 {\n  ipv4 {\n    address {\n      10.0.0.9/24;\n      10.0.0.1/24;\n      dhcp;\n    }\n  }\n  ipv6 {\n    address {\n      2001:db8::2/64;\n      2001:db8::1/64;\n    }\n  }\n}\n";
        let loaded = load_config_file(old_brace.to_string());
        assert_eq!(loaded, set_lines[1..]);
        assert_eq!(reload(&loaded), lines);

        let old_yaml = "interface:\n- if-name: eth0\n  ipv4:\n    address:\n    - 10.0.0.9/24\n    - 10.0.0.1/24\n    - dhcp\n  ipv6:\n    address:\n    - 2001:db8::2/64\n    - 2001:db8::1/64\n";
        let (loaded, errors) = yaml_read(set_entry.clone(), old_yaml);
        assert!(errors.is_empty(), "old yaml: {errors:?}");
        assert_eq!(loaded, set_lines);
        assert_eq!(reload(&loaded), lines);

        let old_json = r#"{"interface":[{"if-name":"eth0","ipv4":{"address":["10.0.0.9/24","10.0.0.1/24","dhcp"]},"ipv6":{"address":["2001:db8::2/64","2001:db8::1/64"]}}]}"#;
        let (loaded, errors) = json_read(set_entry, old_json);
        assert!(errors.is_empty(), "old json: {errors:?}");
        assert_eq!(loaded, set_lines);
        assert_eq!(reload(&loaded), lines);

        // Delete one entry, then the whole list.
        apply(&store, "delete interface eth0 ipv4 address dhcp");
        assert_eq!(
            list(&store),
            "interface eth0\n\
             interface eth0 ipv4 address 10.0.0.9/24\n\
             interface eth0 ipv4 address 10.0.0.1/24\n\
             interface eth0 ipv6 address 2001:db8::2/64\n\
             interface eth0 ipv6 address 2001:db8::1/64\n"
        );
        // An entry set again after its delete goes to the end.
        apply(&store, "delete interface eth0 ipv4 address 10.0.0.9/24");
        apply(&store, "set interface eth0 ipv4 address 10.0.0.9/24");
        apply(&store, "delete interface eth0 ipv6 address 2001:db8::2/64");
        assert_eq!(
            list(&store),
            "interface eth0\n\
             interface eth0 ipv4 address 10.0.0.1/24\n\
             interface eth0 ipv4 address 10.0.0.9/24\n\
             interface eth0 ipv6 address 2001:db8::1/64\n"
        );
        apply(&store, "delete interface eth0 ipv4 address");
        assert_eq!(
            list(&store),
            "interface eth0\ninterface eth0 ipv6 address 2001:db8::1/64\n"
        );
    }

    /// `ordered-by user` is per list: the address lists carry it, and a
    /// list without it is still sorted by key whatever order its
    /// entries were set in — here the interfaces themselves, and VRFs.
    #[test]
    fn only_ordered_by_user_lists_keep_entry_order() {
        use crate::config::parse::{State, parse};

        let entry = shipped_tree(&[]);
        let store = ConfigStore::new();
        for cmd in [
            "set vrf red",
            "set vrf blue",
            "set interface eth1 ipv4 address 10.1.0.9/24",
            "set interface eth1 ipv4 address 10.1.0.1/24",
            "set interface eth0 ipv4 address 10.0.0.9/24",
            "set interface eth0 ipv4 address 10.0.0.1/24",
        ] {
            let candidate = store.candidate.borrow().clone();
            let (code, _, state) = parse(cmd, entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "`{cmd}`");
            set(path_try_trim("set", state.paths), candidate);
        }
        let mut out = String::new();
        store.candidate.borrow().list(&mut out);
        assert_eq!(
            out,
            "vrf blue\n\
             vrf red\n\
             interface eth0\n\
             interface eth0 ipv4 address 10.0.0.9/24\n\
             interface eth0 ipv4 address 10.0.0.1/24\n\
             interface eth1\n\
             interface eth1 ipv4 address 10.1.0.9/24\n\
             interface eth1 ipv4 address 10.1.0.1/24\n"
        );
    }

    /// Build a shipped mode tree (`configure` or `exec`) with the
    /// given features — the firewall tests' shared builder. Asserts a
    /// clean build: a diagnostic here would also mean warn-spam at
    /// daemon startup.
    fn shipped_tree_mode(mode: &str, features: &[&str]) -> Rc<Entry> {
        let mut yang = YangStore::new();
        yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
        let specs: Vec<String> = features.iter().map(|s| s.to_string()).collect();
        enable_features(&mut yang, &specs);
        yang.read_with_resolve(mode).expect("mode loads");
        yang.identity_resolve();
        let module = yang.find_module(mode).expect("mode module");
        let entry = to_entry(&yang, module);
        let diagnostics = yang.take_diagnostics();
        assert!(
            diagnostics.is_empty(),
            "unexpected yang diagnostics: {diagnostics:?}"
        );
        entry
    }

    fn shipped_tree(features: &[&str]) -> Rc<Entry> {
        shipped_tree_mode("configure", features)
    }

    /// `segment-routing sid-interface` is there only with `--feature
    /// sdplane`. The rest of `segment-routing` is there either way.
    #[test]
    fn shipped_sid_interface_gated_on_sdplane() {
        let child = |e: &Rc<Entry>, name: &str| -> Option<Rc<Entry>> {
            e.dir.borrow().iter().find(|c| c.name == name).cloned()
        };
        let segment_routing = |features: &[&str]| {
            let set = child(&shipped_tree(features), "set").expect("set subtree");
            child(&set, "segment-routing").expect("segment-routing subtree")
        };

        let stock = segment_routing(&[]);
        assert!(child(&stock, "locator").is_some());
        assert!(
            child(&stock, "sid-interface").is_none(),
            "sid-interface must be absent on a stock start"
        );
        // Another feature does not bring it.
        assert!(child(&segment_routing(&["insomnia"]), "sid-interface").is_none());

        let sdplane = segment_routing(&["sdplane"]);
        assert!(child(&sdplane, "locator").is_some());
        assert!(
            child(&sdplane, "sid-interface").is_some(),
            "sid-interface with --feature sdplane"
        );
    }

    /// The whole VyOS-style `firewall` subtree (firewall.yang, used
    /// under an `if-feature feat:insomnia` container in config.yang) is
    /// part of the insomnia-only config surface: absent on a stock start,
    /// present with `--feature insomnia`.
    #[test]
    fn shipped_firewall_gated_on_insomnia() {
        let child = |e: &Rc<Entry>, name: &str| -> Option<Rc<Entry>> {
            e.dir.borrow().iter().find(|c| c.name == name).cloned()
        };

        let set = child(&shipped_tree(&[]), "set").expect("set subtree");
        assert!(
            child(&set, "firewall").is_none(),
            "firewall subtree must be absent on a stock start"
        );

        let set = child(&shipped_tree(&["insomnia"]), "set").expect("set subtree");
        let firewall = child(&set, "firewall").expect("firewall subtree with --feature insomnia");
        // The grouping expanded: all four top-level branches exist.
        for name in ["group", "ipv4", "ipv6", "global-options"] {
            assert!(
                child(&firewall, name).is_some(),
                "firewall {name} branch missing"
            );
        }
    }

    /// End-to-end CLI grammar for the firewall subtree: a battery of
    /// representative `set firewall …` commands parses with insomnia and is
    /// rejected on a stock start. Also pins hook fidelity: matchers
    /// that VyOS scopes per hook (inbound on input, outbound on
    /// output) and the restricted base-chain default-action enum must
    /// NOT parse where VyOS forbids them.
    #[test]
    fn firewall_commands_parse_only_with_insomnia() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};

        let ok = [
            // groups — one per type, plus range/name string-arm values
            "set firewall group address-group SERVERS address 10.0.0.1",
            "set firewall group address-group SERVERS address 10.0.0.1-10.0.0.5",
            "set firewall group ipv6-address-group V6HOSTS address 2001:db8::1",
            "set firewall group network-group NETS network 192.168.0.0/24",
            "set firewall group ipv6-network-group V6NETS network 2001:db8::/48",
            "set firewall group port-group WEB port 80",
            "set firewall group port-group WEB port https",
            "set firewall group port-group WEB port 8000-8080",
            "set firewall group interface-group WAN interface eth0",
            "set firewall group mac-group MACS mac-address 00:11:22:33:44:55",
            "set firewall group address-group SERVERS description web servers",
            // ipv4 base chains
            "set firewall ipv4 forward filter default-action drop",
            "set firewall ipv4 forward filter default-log",
            "set firewall ipv4 forward filter rule 10 action accept",
            "set firewall ipv4 forward filter rule 10 state established",
            "set firewall ipv4 forward filter rule 10 state related",
            "set firewall ipv4 forward filter rule 10 protocol tcp_udp",
            "set firewall ipv4 forward filter rule 10 source address 10.0.0.0/8",
            "set firewall ipv4 forward filter rule 10 source address !10.0.0.0/8",
            "set firewall ipv4 forward filter rule 10 source port 443",
            "set firewall ipv4 forward filter rule 10 destination group address-group SERVERS",
            "set firewall ipv4 forward filter rule 10 inbound-interface name eth0",
            "set firewall ipv4 forward filter rule 10 outbound-interface group WAN",
            "set firewall ipv4 forward filter rule 10 jump-target MY-CHAIN",
            "set firewall ipv4 forward filter rule 10 limit rate 5/minute",
            "set firewall ipv4 forward filter rule 10 dscp 46",
            "set firewall ipv4 forward filter rule 10 dscp 40-47",
            "set firewall ipv4 input filter rule 20 tcp flags syn",
            "set firewall ipv4 input filter rule 20 tcp flags not ack",
            "set firewall ipv4 input filter rule 20 icmp type-name echo-request",
            "set firewall ipv4 input filter rule 20 icmp type 8",
            "set firewall ipv4 output filter rule 5 ttl gt 64",
            // ipv4 custom chains
            "set firewall ipv4 name MY-CHAIN default-action drop",
            "set firewall ipv4 name MY-CHAIN default-jump-target OTHER",
            "set firewall ipv4 name MY-CHAIN rule 10 action jump",
            "set firewall ipv4 name MY-CHAIN rule 10 inbound-interface name eth1",
            // ipv6
            "set firewall ipv6 forward filter rule 10 source address 2001:db8::/32",
            "set firewall ipv6 forward filter rule 10 icmpv6 type-name nd-router-advert",
            "set firewall ipv6 input filter rule 10 hop-limit lt 10",
            "set firewall ipv6 name V6-CHAIN rule 1 action drop",
            // raw hooks (prerouting raw / output raw)
            "set firewall ipv4 prerouting raw rule 10 action notrack",
            "set firewall ipv4 prerouting raw rule 10 inbound-interface name eth0",
            "set firewall ipv4 prerouting raw rule 10 jump-target MY-CHAIN",
            "set firewall ipv4 prerouting raw rule 10 ttl eq 1",
            "set firewall ipv4 prerouting raw default-jump-target MY-CHAIN",
            "set firewall ipv4 output raw default-log",
            "set firewall ipv4 output raw rule 5 action drop",
            "set firewall ipv4 output raw rule 5 outbound-interface name eth0",
            "set firewall ipv4 output raw rule 5 tcp flags syn",
            "set firewall ipv6 prerouting raw rule 10 action notrack",
            "set firewall ipv6 prerouting raw rule 10 icmpv6 type-name echo-request",
            "set firewall ipv6 output raw rule 5 hop-limit gt 1",
            // global options
            "set firewall global-options all-ping disable",
            "set firewall global-options source-validation strict",
            "set firewall global-options state-policy established action accept",
            "set firewall global-options state-policy invalid log",
            "set firewall global-options timeout tcp established 7200",
        ];

        // VyOS scopes these per hook / per chain kind; the schema must
        // reject them even with insomnia enabled.
        let bad_with_insomnia = [
            // input has no outbound-interface, output no inbound-interface
            "set firewall ipv4 input filter rule 20 outbound-interface name eth0",
            "set firewall ipv4 output filter rule 5 inbound-interface name eth0",
            // base chains only allow accept|drop as default-action
            "set firewall ipv4 forward filter default-action reject",
            // v6 rules take icmpv6/hop-limit, not icmp/ttl. (`icmp
            // type 8` is NOT a valid negative here — the CLI prefix-
            // matches `icmp` to `icmpv6`; pin a v4-only type-name
            // instead.)
            "set firewall ipv6 input filter rule 10 icmpv6 type-name source-quench",
            "set firewall ipv6 output filter rule 5 ttl gt 64",
            // raw chains run before conntrack: no state machinery, and
            // notrack exists only there
            "set firewall ipv4 prerouting raw rule 10 state established",
            "set firewall ipv4 prerouting raw rule 10 mark 5",
            "set firewall ipv4 forward filter rule 10 action notrack",
            // prerouting raw has no default-log; output raw no jump-target
            "set firewall ipv4 prerouting raw default-log",
            "set firewall ipv4 output raw rule 5 jump-target FOO",
        ];

        let entry = shipped_tree(&["insomnia"]);
        for cmd in ok {
            let (code, _, _) = parse(cmd, entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "`{cmd}` must parse with insomnia");
        }
        for cmd in bad_with_insomnia {
            let (code, _, _) = parse(cmd, entry.clone(), None, State::new());
            assert_ne!(
                code,
                ExecCode::Success,
                "`{cmd}` must not parse (VyOS scoping)"
            );
        }

        let entry = shipped_tree(&[]);
        for cmd in [
            "set firewall group address-group SERVERS address 10.0.0.1",
            "set firewall ipv4 forward filter rule 10 action accept",
        ] {
            let (code, _, _) = parse(cmd, entry.clone(), None, State::new());
            assert_ne!(
                code,
                ExecCode::Success,
                "`{cmd}` must be rejected on a stock start"
            );
        }
    }

    /// CLI commands through the real insomnia-enabled schema into a config
    /// tree, marshaled to JSON exactly as the JSON subscriptions
    /// (`subtree_json` / zebra.config.v1) deliver it. The nftables
    /// backend lives in the insomnia daemon now, so this side pins the
    /// MARSHAL half of that wire contract as a golden: the shapes the
    /// backend's serde model depends on (unquoted numerics, null
    /// presence leaves, keyed lists and leaf-lists as arrays).
    /// insomnia's backend tests pin the parse half — change this
    /// golden only together with them.
    #[test]
    fn firewall_json_marshal_contract() {
        use crate::config::parse::{State, parse};

        let entry = shipped_tree(&["insomnia"]);

        let store = ConfigStore::new();
        for cmd in [
            "set firewall group address-group SERVERS address 10.0.0.1",
            "set firewall group address-group SERVERS address 10.0.0.2-10.0.0.5",
            "set firewall group port-group WEB port 80",
            "set firewall group port-group WEB port https",
            "set firewall ipv4 forward filter default-action drop",
            "set firewall ipv4 forward filter default-log",
            "set firewall ipv4 forward filter rule 10 action accept",
            "set firewall ipv4 forward filter rule 10 state established",
            "set firewall ipv4 forward filter rule 10 state related",
            "set firewall ipv4 forward filter rule 20 action drop",
            "set firewall ipv4 forward filter rule 20 protocol tcp",
            "set firewall ipv4 forward filter rule 20 destination group address-group SERVERS",
            "set firewall ipv4 forward filter rule 20 destination group port-group WEB",
            "set firewall ipv4 forward filter rule 20 log",
            "set firewall ipv4 prerouting raw rule 5 action notrack",
            "set firewall ipv6 input filter rule 7 action accept",
            "set firewall ipv6 input filter rule 7 icmpv6 type-name nd-router-advert",
            "set firewall global-options state-policy established action accept",
        ] {
            let candidate = store.candidate.borrow().clone();
            let (code, _, state) = parse(cmd, entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "parse `{cmd}`");
            set(path_try_trim("set", state.paths), candidate);
        }

        // Marshal the /firewall subtree the way `subtree_json` does.
        let firewall = store
            .candidate
            .borrow()
            .lookup(&"firewall".to_string())
            .expect("firewall subtree exists");
        let mut json = String::new();
        firewall.json(&mut json);

        assert_eq!(
            json,
            r#"{"global-options":{"state-policy":{"established":{"action":"accept"}}},"group":{"address-group": [{"name":"SERVERS","address": ["10.0.0.1","10.0.0.2-10.0.0.5"]}],"port-group": [{"name":"WEB","port": [80,"https"]}]},"ipv4":{"forward":{"filter":{"default-action":"drop","default-log":null,"rule": [{"number":10,"action":"accept","state": ["established","related"]},{"number":20,"action":"drop","destination":{"group":{"address-group":"SERVERS","port-group":"WEB"}},"log":null,"protocol":"tcp"}]}},"prerouting":{"raw":{"rule": [{"number":5,"action":"notrack"}]}}},"ipv6":{"input":{"filter":{"rule": [{"number":7,"action":"accept","icmpv6":{"type-name":"nd-router-advert"}}]}}}}"#
        );
    }

    /// VyOS-style whole-subtree delete (found by live namespace
    /// testing of the firewall): a delete may stop at any node that
    /// exists in the config — plain containers, bare lists, value
    /// leaves without their value — not only presence containers,
    /// list entries and full leaf+value spellings. Exercised on the
    /// firewall tree because that's where VyOS operators expect it,
    /// but the mechanics are generic to the whole config CLI.
    #[test]
    fn firewall_subtree_delete_matches_vyos() {
        use crate::config::parse::{State, parse};
        use crate::config::path_from_command;

        let entry = shipped_tree(&["insomnia"]);
        let store = ConfigStore::new();

        let apply_set = |cmd: &str| {
            let candidate = store.candidate.borrow().clone();
            let (code, _, state) = parse(cmd, entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "parse `{cmd}`");
            set(path_try_trim("set", state.paths), candidate);
        };
        // Parse + apply a delete against the candidate config; returns
        // the ExecCode and (on success) the trimmed command path.
        let apply_delete = |cmd: &str| -> (ExecCode, String) {
            let candidate = store.candidate.borrow().clone();
            let (code, _, state) = parse(cmd, entry.clone(), Some(candidate.clone()), State::new());
            if code != ExecCode::Success {
                return (code, String::new());
            }
            let paths = path_try_trim("delete", state.paths);
            let (path_str, _) = path_from_command(&paths);
            delete(paths, candidate);
            (code, path_str)
        };
        let config_text = || {
            let mut out = String::new();
            store.candidate.borrow().list(&mut out);
            out
        };

        for cmd in [
            "set firewall group address-group SERVERS address 10.0.0.1",
            "set firewall ipv4 forward filter default-action drop",
            "set firewall ipv4 forward filter default-log",
            "set firewall ipv4 forward filter rule 10 action accept",
            "set firewall ipv4 forward filter rule 20 action drop",
            "set firewall ipv4 prerouting raw rule 5 action notrack",
            "set firewall ipv6 input filter rule 7 action accept",
            "set firewall global-options state-policy established action accept",
        ] {
            apply_set(cmd);
        }

        // Plain container mid-tree.
        let (code, path) = apply_delete("delete firewall ipv4 prerouting");
        assert_eq!(code, ExecCode::Success, "container delete");
        assert_eq!(path, "/firewall/ipv4/prerouting");
        assert!(!config_text().contains("prerouting"));
        assert!(config_text().contains("forward"), "siblings survive");

        // Plain container holding only containers.
        let (code, _) = apply_delete("delete firewall global-options");
        assert_eq!(code, ExecCode::Success, "global-options delete");
        assert!(!config_text().contains("state-policy"));

        // Value leaf without its value.
        let (code, _) = apply_delete("delete firewall ipv4 forward filter default-action");
        assert_eq!(code, ExecCode::Success, "value-less leaf delete");
        assert!(!config_text().contains("default-action"));
        assert!(
            config_text().contains("default-log"),
            "sibling leaf survives"
        );

        // Bare list: removes every entry (the ipv6 rule list survives).
        let (code, _) = apply_delete("delete firewall ipv4 forward filter rule");
        assert_eq!(code, ExecCode::Success, "bare list delete");
        assert!(!config_text().contains("ipv4 forward filter rule"));
        assert!(config_text().contains("ipv6 input filter rule 7"));

        // Whole subtree, abbreviated — the CommandPath canonicalizes.
        let (code, path) = apply_delete("delete firew");
        assert_eq!(code, ExecCode::Success, "abbreviated root delete");
        assert_eq!(path, "/firewall", "abbreviation canonicalizes");
        assert!(
            store
                .candidate
                .borrow()
                .lookup(&"firewall".to_string())
                .is_none(),
            "firewall subtree gone"
        );

        // Once gone, the same delete is Nomatch — existence is checked
        // against config, not schema.
        let (code, _) = apply_delete("delete firewall");
        assert_eq!(code, ExecCode::Nomatch, "delete of absent subtree");

        // The bare `delete` keyword stays Incomplete: no silent
        // whole-config wipe.
        let (code, _) = apply_delete("delete");
        assert_eq!(code, ExecCode::Incomplete, "bare delete");

        // Set mode is untouched: a bare container is still not a
        // command there.
        apply_set("set firewall ipv4 forward filter default-log");
        let candidate = store.candidate.borrow().clone();
        let (code, _, _) = parse(
            "set firewall ipv4 forward",
            entry.clone(),
            Some(candidate),
            State::new(),
        );
        assert_ne!(code, ExecCode::Success, "set at container stays incomplete");
    }

    /// A show command whose task is not running is answered with the name
    /// of that task's subsystem, taken from the routing table itself.
    /// `show ebpf` and `show pim` used to read "Unknown protocol".
    #[test]
    fn not_running_reply_names_the_routed_subsystem() {
        use crate::config::parse::{State, parse};

        let entry = shipped_tree_mode("exec", &[]);
        let cases = [
            ("show ebpf", "cradle", "eBPF data plane"),
            ("show ebpf stats", "cradle", "eBPF data plane"),
            ("show pim neighbor", "pim", "PIM"),
            ("show igmp groups", "pim", "PIM"),
            ("show mroute", "pim", "PIM"),
            ("show bgp summary", "bgp", "BGP"),
            ("show isis neighbor", "isis", "ISIS"),
            ("show ospfv3 neighbor", "ospfv3", "OSPFv3"),
            ("show prefix-set", "policy", "Policy"),
            ("show ip route", "rib", "RIB"),
        ];
        for (cmd, key, name) in cases {
            let (code, _, state) = parse(cmd, entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "parse `{cmd}`");
            assert_eq!(show_proto(&state.paths), key, "routing for `{cmd}`");
            assert_eq!(show_proto_name(&state.paths), name, "name for `{cmd}`");
        }
    }

    /// The `show firewall` exec grammar: insomnia-gated like the config
    /// subtree, every view parses to the path the firewall task
    /// dispatches on, and the manager routes any firewall path to the
    /// `"firewall"` show subscriber.
    #[test]
    fn show_firewall_grammar_gated_on_insomnia() {
        use crate::config::parse::{State, parse};
        use crate::config::path_from_command;

        let entry = shipped_tree_mode("exec", &["insomnia"]);

        let cases: Vec<(&str, &str, Vec<&str>)> = vec![
            ("show firewall", "/show/firewall", vec![]),
            ("show firewall group", "/show/firewall/group", vec![]),
            ("show firewall ipv4", "/show/firewall/ipv4", vec![]),
            (
                "show firewall ipv4 forward filter",
                "/show/firewall/ipv4/forward/filter",
                vec![],
            ),
            (
                "show firewall ipv4 output raw",
                "/show/firewall/ipv4/output/raw",
                vec![],
            ),
            (
                "show firewall ipv6 prerouting raw",
                "/show/firewall/ipv6/prerouting/raw",
                vec![],
            ),
            (
                "show firewall ipv4 name",
                "/show/firewall/ipv4/name",
                vec![],
            ),
            (
                "show firewall ipv6 name WEB-IN",
                "/show/firewall/ipv6/name",
                vec!["WEB-IN"],
            ),
            // Abbreviations canonicalize into the dispatch path.
            ("show fire", "/show/firewall", vec![]),
            (
                "show firewall ipv4 forw filt",
                "/show/firewall/ipv4/forward/filter",
                vec![],
            ),
        ];
        for &(cmd, want_path, ref want_args) in &cases {
            let (code, _, state) = parse(cmd, entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "parse `{cmd}`");
            let (path, args) = path_from_command(&state.paths);
            assert_eq!(path, want_path, "path for `{cmd}`");
            let got: Vec<&str> = args.0.iter().map(|s| s.as_str()).collect();
            assert_eq!(&got, want_args, "args for `{cmd}`");
            assert_eq!(show_proto(&state.paths), "firewall", "routing for `{cmd}`");
        }

        // Bare hook containers are not commands (VyOS requires the
        // filter/raw priority segment).
        for cmd in ["show firewall ipv4 forward", "show firewall ipv6 output"] {
            let (code, _, _) = parse(cmd, entry.clone(), None, State::new());
            assert_ne!(code, ExecCode::Success, "`{cmd}` must not be a command");
        }

        // Stock start: the whole tree is absent.
        let entry = shipped_tree_mode("exec", &[]);
        let (code, _, _) = parse("show firewall", entry.clone(), None, State::new());
        assert_ne!(
            code,
            ExecCode::Success,
            "gated off without --feature insomnia"
        );
        let (code, _, _) = parse("show interface", entry, None, State::new());
        assert_eq!(code, ExecCode::Success, "the rest of show survives");
    }

    /// The `show vpn ipsec` exec grammar: insomnia-gated like the config
    /// subtree, every view parses to the path the ipsec task
    /// dispatches on, and the manager routes any vpn path to the
    /// `"ipsec"` show subscriber.
    #[test]
    fn show_vpn_ipsec_grammar_gated_on_insomnia() {
        use crate::config::parse::{State, parse};
        use crate::config::path_from_command;

        let entry = shipped_tree_mode("exec", &["insomnia"]);

        let cases: Vec<(&str, &str)> = vec![
            ("show vpn ipsec sa", "/show/vpn/ipsec/sa"),
            ("show vpn ipsec connections", "/show/vpn/ipsec/connections"),
            ("show vpn ipsec policy", "/show/vpn/ipsec/policy"),
            ("show vpn ipsec state", "/show/vpn/ipsec/state"),
            // Abbreviations canonicalize into the dispatch path.
            ("show vpn ips sa", "/show/vpn/ipsec/sa"),
            ("show vpn ipsec conn", "/show/vpn/ipsec/connections"),
        ];
        for &(cmd, want_path) in &cases {
            let (code, _, state) = parse(cmd, entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "parse `{cmd}`");
            let (path, _args) = path_from_command(&state.paths);
            assert_eq!(path, want_path, "path for `{cmd}`");
            assert_eq!(show_proto(&state.paths), "ipsec", "routing for `{cmd}`");
        }

        // Bare `show vpn` / `show vpn ipsec` are not commands — a
        // view must be named, like VyOS.
        for cmd in ["show vpn", "show vpn ipsec"] {
            let (code, _, _) = parse(cmd, entry.clone(), None, State::new());
            assert_ne!(code, ExecCode::Success, "`{cmd}` must not be a command");
        }

        // Stock start: the whole tree is absent.
        let entry = shipped_tree_mode("exec", &[]);
        let (code, _, _) = parse("show vpn ipsec sa", entry, None, State::new());
        assert_ne!(
            code,
            ExecCode::Success,
            "gated off without --feature insomnia"
        );
    }

    /// The VyOS-style `vpn ipsec` subtree (ipsec.yang, used inside
    /// the insomnia-gated `vpn` container in config.yang) is part of the
    /// insomnia-only config surface: absent on a stock start, present with
    /// `--feature insomnia`.
    #[test]
    fn shipped_vpn_ipsec_gated_on_insomnia() {
        let child = |e: &Rc<Entry>, name: &str| -> Option<Rc<Entry>> {
            e.dir.borrow().iter().find(|c| c.name == name).cloned()
        };

        let set = child(&shipped_tree(&[]), "set").expect("set subtree");
        assert!(
            child(&set, "vpn").is_none(),
            "vpn subtree must be absent on a stock start"
        );

        let set = child(&shipped_tree(&["insomnia"]), "set").expect("set subtree");
        let vpn = child(&set, "vpn").expect("vpn subtree with --feature insomnia");
        let ipsec = child(&vpn, "ipsec").expect("ipsec container");
        // The grouping expanded: every ported top-level branch exists.
        for name in [
            "authentication",
            "disable-uniqreqids",
            "esp-group",
            "ike-group",
            "interface",
            "log",
            "options",
            "site-to-site",
        ] {
            assert!(
                child(&ipsec, name).is_some(),
                "vpn ipsec {name} branch missing"
            );
        }
    }

    /// End-to-end CLI grammar for the `vpn ipsec` subtree: a battery
    /// of representative `set vpn ipsec …` commands parses with insomnia
    /// and is rejected on a stock start. The negatives pin VyOS
    /// fidelity: deferred branches (profile, remote-access, rsa/x509
    /// auth) must not exist, enum and range constraints must hold —
    /// including the disjoint IKE dh-group range — and `ikev2-reauth`
    /// must be valueless on the ike-group but valued on the peer.
    #[test]
    fn ipsec_commands_parse_only_with_insomnia() {
        use crate::config::ExecCode;
        use crate::config::parse::{State, parse};

        let ok = [
            // authentication + global toggles
            "set vpn ipsec authentication psk GW id 192.0.2.1",
            "set vpn ipsec authentication psk GW id @office",
            "set vpn ipsec authentication psk GW secret Vyos-Secret123",
            "set vpn ipsec authentication psk GW dhcp-interface eth0",
            "set vpn ipsec disable-uniqreqids",
            // esp-group
            "set vpn ipsec esp-group ESP-1 lifetime 1800",
            "set vpn ipsec esp-group ESP-1 life-bytes 1024000",
            "set vpn ipsec esp-group ESP-1 life-packets 1000000",
            "set vpn ipsec esp-group ESP-1 mode transport",
            "set vpn ipsec esp-group ESP-1 pfs dh-group19",
            "set vpn ipsec esp-group ESP-1 pfs enable",
            "set vpn ipsec esp-group ESP-1 compression",
            "set vpn ipsec esp-group ESP-1 disable-rekey",
            "set vpn ipsec esp-group ESP-1 proposal 10 encryption aes256gcm128",
            "set vpn ipsec esp-group ESP-1 proposal 10 hash sha256",
            "set vpn ipsec esp-group ESP-1 proposal 20 encryption chacha20poly1305",
            "set vpn ipsec esp-group ESP-1 proposal 30 encryption 3des",
            "set vpn ipsec esp-group ESP-1 proposal 30 hash md5_128",
            // ike-group
            "set vpn ipsec ike-group IKE-1 key-exchange ikev2",
            "set vpn ipsec ike-group IKE-1 lifetime 7200",
            "set vpn ipsec ike-group IKE-1 mode aggressive",
            "set vpn ipsec ike-group IKE-1 close-action trap",
            "set vpn ipsec ike-group IKE-1 disable-mobike",
            "set vpn ipsec ike-group IKE-1 ikev2-reauth",
            "set vpn ipsec ike-group IKE-1 dead-peer-detection action restart",
            "set vpn ipsec ike-group IKE-1 dead-peer-detection interval 15",
            "set vpn ipsec ike-group IKE-1 dead-peer-detection timeout 60",
            "set vpn ipsec ike-group IKE-1 proposal 10 dh-group 14",
            "set vpn ipsec ike-group IKE-1 proposal 10 encryption aes256",
            "set vpn ipsec ike-group IKE-1 proposal 10 hash sha512",
            "set vpn ipsec ike-group IKE-1 proposal 10 prf prfsha384",
            // top-level plumbing
            "set vpn ipsec interface eth0",
            "set vpn ipsec log level 2",
            "set vpn ipsec log subsystem ike",
            "set vpn ipsec log subsystem any",
            "set vpn ipsec options disable-route-autoinstall",
            "set vpn ipsec options flexvpn",
            "set vpn ipsec options interface eth1",
            "set vpn ipsec options virtual-ip",
            // site-to-site
            "set vpn ipsec site-to-site peer OFFICE-A authentication mode pre-shared-secret",
            "set vpn ipsec site-to-site peer OFFICE-A authentication local-id left",
            "set vpn ipsec site-to-site peer OFFICE-A authentication remote-id right",
            "set vpn ipsec site-to-site peer OFFICE-A connection-type respond",
            "set vpn ipsec site-to-site peer OFFICE-A default-esp-group ESP-1",
            "set vpn ipsec site-to-site peer OFFICE-A description main office tunnel",
            "set vpn ipsec site-to-site peer OFFICE-A ike-group IKE-1",
            "set vpn ipsec site-to-site peer OFFICE-A ikev2-reauth inherit",
            "set vpn ipsec site-to-site peer OFFICE-A local-address 192.0.2.1",
            "set vpn ipsec site-to-site peer OFFICE-A local-address any",
            "set vpn ipsec site-to-site peer OFFICE-A remote-address 203.0.113.9",
            "set vpn ipsec site-to-site peer OFFICE-A remote-address 2001:db8::9",
            "set vpn ipsec site-to-site peer OFFICE-A remote-address vpn.example.com",
            "set vpn ipsec site-to-site peer OFFICE-A replay-window 128",
            "set vpn ipsec site-to-site peer OFFICE-A force-udp-encapsulation",
            "set vpn ipsec site-to-site peer OFFICE-A dhcp-interface eth0",
            "set vpn ipsec site-to-site peer OFFICE-A virtual-address 10.99.0.2",
            "set vpn ipsec site-to-site peer OFFICE-A tunnel 1 esp-group ESP-1",
            "set vpn ipsec site-to-site peer OFFICE-A tunnel 1 local prefix 192.168.1.0/24",
            "set vpn ipsec site-to-site peer OFFICE-A tunnel 1 local port 443",
            "set vpn ipsec site-to-site peer OFFICE-A tunnel 1 remote prefix 10.0.0.0/24",
            "set vpn ipsec site-to-site peer OFFICE-A tunnel 1 remote prefix 2001:db8::/48",
            "set vpn ipsec site-to-site peer OFFICE-A tunnel 1 protocol tcp",
            "set vpn ipsec site-to-site peer OFFICE-A tunnel 1 priority 10",
            "set vpn ipsec site-to-site peer OFFICE-A tunnel 2 disable",
            "set vpn ipsec site-to-site peer OFFICE-A disable",
            "set vpn ipsec site-to-site peer OFFICE-B vti bind vti0",
            "set vpn ipsec site-to-site peer OFFICE-B vti esp-group ESP-1",
        ];

        let bad_with_insomnia = [
            // deferred branches must not exist yet
            "set vpn ipsec profile NHRP authentication mode pre-shared-secret",
            "set vpn ipsec remote-access connection RA pool CLIENTS",
            // deferred auth modes (need a pki tree)
            "set vpn ipsec site-to-site peer OFFICE-A authentication mode x509",
            "set vpn ipsec site-to-site peer OFFICE-A authentication mode rsa",
            // since VyOS 1.5 the PSK lives only in the authentication
            // psk table — there is no per-peer secret leaf
            "set vpn ipsec site-to-site peer OFFICE-A authentication pre-shared-secret S3cret",
            // enum / range fidelity
            "set vpn ipsec esp-group ESP-1 mode beet",
            "set vpn ipsec esp-group ESP-1 lifetime 20",
            "set vpn ipsec ike-group IKE-1 proposal 10 dh-group 3",
            "set vpn ipsec log level 3",
            "set vpn ipsec site-to-site peer OFFICE-A replay-window 4096",
            "set vpn ipsec site-to-site peer OFFICE-A tunnel 1 priority 200",
            // ikev2-reauth: valueless on the group, valued on the peer
            "set vpn ipsec ike-group IKE-1 ikev2-reauth yes",
            "set vpn ipsec site-to-site peer OFFICE-A ikev2-reauth",
        ];

        let entry = shipped_tree(&["insomnia"]);
        for cmd in ok {
            let (code, _, _) = parse(cmd, entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "`{cmd}` must parse with insomnia");
        }
        for cmd in bad_with_insomnia {
            let (code, _, _) = parse(cmd, entry.clone(), None, State::new());
            assert_ne!(
                code,
                ExecCode::Success,
                "`{cmd}` must not parse (VyOS fidelity)"
            );
        }

        let entry = shipped_tree(&[]);
        for cmd in [
            "set vpn ipsec ike-group IKE-1 key-exchange ikev2",
            "set vpn ipsec site-to-site peer OFFICE-A ike-group IKE-1",
        ] {
            let (code, _, _) = parse(cmd, entry.clone(), None, State::new());
            assert_ne!(
                code,
                ExecCode::Success,
                "`{cmd}` must be rejected on a stock start"
            );
        }
    }

    /// The `/vpn/ipsec` half of the marshal contract — same story as
    /// [`firewall_json_marshal_contract`]: the swanctl backend lives
    /// in the insomnia daemon, this golden pins what the JSON
    /// subscription delivers, and insomnia's backend tests pin the
    /// parse half.
    #[test]
    fn ipsec_json_marshal_contract() {
        use crate::config::parse::{State, parse};

        let entry = shipped_tree(&["insomnia"]);

        let store = ConfigStore::new();
        for cmd in [
            "set vpn ipsec authentication psk MAIN id 192.0.2.9",
            "set vpn ipsec authentication psk MAIN secret s3cret-key",
            "set vpn ipsec esp-group ESP-A lifetime 1800",
            "set vpn ipsec esp-group ESP-A proposal 10 encryption aes256gcm128",
            "set vpn ipsec esp-group ESP-A proposal 10 hash sha256",
            "set vpn ipsec ike-group IKE-A key-exchange ikev2",
            "set vpn ipsec ike-group IKE-A proposal 10 dh-group 19",
            "set vpn ipsec ike-group IKE-A proposal 10 encryption aes256gcm128",
            "set vpn ipsec ike-group IKE-A proposal 10 hash sha256",
            "set vpn ipsec site-to-site peer 192.0.2.9 authentication mode pre-shared-secret",
            "set vpn ipsec site-to-site peer 192.0.2.9 connection-type respond",
            "set vpn ipsec site-to-site peer 192.0.2.9 default-esp-group ESP-A",
            "set vpn ipsec site-to-site peer 192.0.2.9 ike-group IKE-A",
            "set vpn ipsec site-to-site peer 192.0.2.9 local-address 192.0.2.1",
            "set vpn ipsec site-to-site peer 192.0.2.9 remote-address 192.0.2.9",
            "set vpn ipsec site-to-site peer 192.0.2.9 tunnel 1 local prefix 10.0.1.0/24",
            "set vpn ipsec site-to-site peer 192.0.2.9 tunnel 1 remote prefix 10.0.2.0/24",
        ] {
            let candidate = store.candidate.borrow().clone();
            let (code, _, state) = parse(cmd, entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "parse `{cmd}`");
            set(path_try_trim("set", state.paths), candidate);
        }

        // Marshal the /vpn/ipsec subtree the way `subtree_json` does.
        let mut node = store.candidate.borrow().clone();
        for seg in ["vpn", "ipsec"] {
            node = node.lookup(&seg.to_string()).expect("subtree exists");
        }
        let mut json = String::new();
        node.json(&mut json);

        assert_eq!(
            json,
            r#"{"authentication":{"psk": [{"name":"MAIN","id": ["192.0.2.9"],"secret":"s3cret-key"}]},"esp-group": [{"name":"ESP-A","lifetime":1800,"proposal": [{"number":10,"encryption":"aes256gcm128","hash":"sha256"}]}],"ike-group": [{"name":"IKE-A","key-exchange":"ikev2","proposal": [{"number":10,"dh-group":19,"encryption":"aes256gcm128","hash":"sha256"}]}],"site-to-site":{"peer": [{"name":"192.0.2.9","authentication":{"mode":"pre-shared-secret"},"connection-type":"respond","default-esp-group":"ESP-A","ike-group":"IKE-A","local-address":"192.0.2.1","remote-address": ["192.0.2.9"],"tunnel": [{"number":1,"local":{"prefix": ["10.0.1.0/24"]},"remote":{"prefix": ["10.0.2.0/24"]}}]}]}}"#
        );
    }

    /// The VyOS-derived `vrrp` subtree (vrrp.yang, instantiated as an
    /// insomnia-gated top-level container in config.yang) is part of the
    /// insomnia-only config surface: absent on a stock start, present with
    /// `--feature insomnia`.
    #[test]
    fn shipped_vrrp_gated_on_insomnia() {
        let child = |e: &Rc<Entry>, name: &str| -> Option<Rc<Entry>> {
            e.dir.borrow().iter().find(|c| c.name == name).cloned()
        };

        let set = child(&shipped_tree(&[]), "set").expect("set subtree");
        assert!(
            child(&set, "vrrp").is_none(),
            "vrrp subtree must be absent on a stock start"
        );

        let set = child(&shipped_tree(&["insomnia"]), "set").expect("set subtree");
        let vrrp = child(&set, "vrrp").expect("vrrp subtree with --feature insomnia");
        // The grouping expanded: every top-level branch exists.
        for name in ["disable", "global-parameters", "group", "sync-group"] {
            assert!(child(&vrrp, name).is_some(), "vrrp {name} branch missing");
        }
    }

    /// End-to-end CLI grammar for the `vrrp` subtree: representative
    /// `set vrrp …` commands parse with insomnia and are rejected on a
    /// stock start. The negatives pin the VyOS ranges and enums, the
    /// address-typed leaves, the decimal `advertise-interval`
    /// extension, and the absence of VyOS's `high-availability`
    /// wrapper.
    #[test]
    fn vrrp_commands_parse_only_with_insomnia() {
        use crate::config::parse::{State, parse};

        let ok = [
            "set vrrp disable",
            "set vrrp global-parameters garp master-delay 10",
            "set vrrp global-parameters garp interval 0.5",
            "set vrrp global-parameters startup-delay 30",
            "set vrrp global-parameters version 3",
            "set vrrp group WAN interface eth0",
            "set vrrp group WAN vrid 10",
            "set vrrp group WAN priority 200",
            "set vrrp group WAN address 192.0.2.254/24",
            "set vrrp group WAN address 192.0.2.253/24 interface eth1",
            "set vrrp group WAN excluded-address 2001:db8::1/64",
            "set vrrp group WAN peer-address 192.0.2.1",
            "set vrrp group WAN peer-address 192.0.2.2",
            "set vrrp group WAN hello-source-address 192.0.2.1",
            "set vrrp group WAN no-preempt",
            "set vrrp group WAN preempt-delay 30",
            "set vrrp group WAN rfc3768-compatibility",
            "set vrrp group WAN v3-checksum-as-v2",
            "set vrrp group WAN version 3",
            "set vrrp group WAN advertise-interval 1",
            "set vrrp group WAN advertise-interval 0.5",
            "set vrrp group WAN authentication password s3cret",
            "set vrrp group WAN authentication type plaintext-password",
            "set vrrp group WAN authentication type ah",
            "set vrrp group WAN health-check ping 192.0.2.9",
            "set vrrp group WAN health-check script /usr/local/bin/check.sh",
            "set vrrp group WAN health-check interval 10",
            "set vrrp group WAN health-check failure-count 3",
            "set vrrp group WAN health-check timeout 5",
            "set vrrp group WAN track interface eth2",
            "set vrrp group WAN track exclude-vrrp-interface",
            "set vrrp group WAN transition-script master /usr/local/bin/master.sh",
            "set vrrp group WAN description upstream gateway pair",
            "set vrrp group WAN garp master-repeat 3",
            "set vrrp group WAN disable",
            "set vrrp sync-group SG member WAN",
            "set vrrp sync-group SG health-check ping 192.0.2.9",
            "set vrrp sync-group SG transition-script backup /usr/local/bin/backup.sh",
        ];

        let bad_with_insomnia = [
            "set vrrp group WAN vrid 0",
            "set vrrp group WAN vrid 256",
            "set vrrp group WAN priority 0",
            "set vrrp group WAN version 1",
            "set vrrp group WAN authentication type md5",
            "set vrrp group WAN preempt-delay 1001",
            "set vrrp group WAN advertise-interval fast",
            "set vrrp group WAN hello-source-address not-an-address",
            "set vrrp global-parameters startup-delay 0",
            "set vrrp global-parameters version 4",
            // VyOS's wrapper node does not exist here.
            "set high-availability vrrp group WAN vrid 10",
        ];

        let entry = shipped_tree(&["insomnia"]);
        for cmd in ok {
            let (code, _, _) = parse(cmd, entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "`{cmd}` must parse with insomnia");
        }
        for cmd in bad_with_insomnia {
            let (code, _, _) = parse(cmd, entry.clone(), None, State::new());
            assert_ne!(code, ExecCode::Success, "`{cmd}` must not parse");
        }

        let entry = shipped_tree(&[]);
        for cmd in [
            "set vrrp group WAN vrid 10",
            "set vrrp global-parameters version 3",
        ] {
            let (code, _, _) = parse(cmd, entry.clone(), None, State::new());
            assert_ne!(
                code,
                ExecCode::Success,
                "`{cmd}` must be rejected on a stock start"
            );
        }
    }

    /// `show vrrp …` grammar (exec.yang, insomnia-gated): the summary, the
    /// two views, and their per-group filters map to the dispatch
    /// paths the insomnia provider matches on, and every one of them
    /// routes to the `"vrrp"` show subscriber.
    #[test]
    fn show_vrrp_grammar_gated_on_insomnia() {
        use crate::config::parse::{State, parse};
        use crate::config::path_from_command;

        let entry = shipped_tree_mode("exec", &["insomnia"]);

        let cases: Vec<(&str, &str, Vec<&str>)> = vec![
            ("show vrrp", "/show/vrrp", vec![]),
            ("show vrrp statistics", "/show/vrrp/statistics", vec![]),
            (
                "show vrrp statistics group WAN",
                "/show/vrrp/statistics/group",
                vec!["WAN"],
            ),
            ("show vrrp detail", "/show/vrrp/detail", vec![]),
            (
                "show vrrp detail group WAN",
                "/show/vrrp/detail/group",
                vec!["WAN"],
            ),
            ("show vrrp vrf red", "/show/vrrp/vrf", vec!["red"]),
            (
                "show vrrp vrf red statistics",
                "/show/vrrp/vrf/statistics",
                vec!["red"],
            ),
            (
                "show vrrp vrf red detail group WAN",
                "/show/vrrp/vrf/detail/group",
                vec!["red", "WAN"],
            ),
        ];
        for (cmd, want_path, want_args) in &cases {
            let (code, _, state) = parse(cmd, entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "parse `{cmd}`");
            let (path, args) = path_from_command(&state.paths);
            assert_eq!(path, *want_path, "path for `{cmd}`");
            let args: Vec<&str> = args.0.iter().map(String::as_str).collect();
            assert_eq!(args, *want_args, "args for `{cmd}`");
            assert_eq!(show_proto(&state.paths), "vrrp", "routing for `{cmd}`");
        }

        // Stock start: the whole tree is absent.
        let entry = shipped_tree_mode("exec", &[]);
        let (code, _, _) = parse("show vrrp", entry, None, State::new());
        assert_ne!(
            code,
            ExecCode::Success,
            "gated off without --feature insomnia"
        );
    }

    /// The `/vrrp` half of the marshal contract — same story as
    /// [`ipsec_json_marshal_contract`]: the keepalived backend lives in
    /// the insomnia daemon, this golden pins what the JSON
    /// subscription delivers, and insomnia's backend tests pin the
    /// parse half. Covers a keyed list whose key leaf shares the list
    /// name (`address`), a per-entry sub-leaf, a leaf-list, a presence
    /// leaf and a decimal.
    #[test]
    fn vrrp_json_marshal_contract() {
        use crate::config::parse::{State, parse};

        let entry = shipped_tree(&["insomnia"]);

        let store = ConfigStore::new();
        for cmd in [
            "set vrrp global-parameters version 3",
            "set vrrp group WAN interface eth0",
            "set vrrp group WAN vrid 10",
            "set vrrp group WAN priority 200",
            "set vrrp group WAN advertise-interval 0.5",
            "set vrrp group WAN no-preempt",
            "set vrrp group WAN address 192.0.2.254/24",
            "set vrrp group WAN address 192.0.2.253/24 interface eth1",
            "set vrrp group WAN peer-address 192.0.2.1",
            "set vrrp group WAN peer-address 192.0.2.2",
            "set vrrp sync-group SG member WAN",
            "set vrrp vrf red group LAN interface eth3",
            "set vrrp vrf red group LAN vrid 10",
            "set vrrp vrf red group LAN address 10.1.0.254/24",
        ] {
            let candidate = store.candidate.borrow().clone();
            let (code, _, state) = parse(cmd, entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "parse `{cmd}`");
            set(path_try_trim("set", state.paths), candidate);
        }

        // Marshal the /vrrp subtree the way `subtree_json` does. Note
        // the shape: children come out in name order (not schema
        // order), keyed-list entries in key order, the key leaf first.
        let node = store
            .candidate
            .borrow()
            .clone()
            .lookup(&"vrrp".to_string())
            .expect("subtree exists");
        let mut json = String::new();
        node.json(&mut json);
        eprintln!("vrrp json: {json}");

        assert_eq!(
            json,
            r#"{"global-parameters":{"version":3},"group": [{"name":"WAN","address": [{"address":"192.0.2.253/24","interface":"eth1"},{"address":"192.0.2.254/24"}],"advertise-interval":0.5,"interface":"eth0","no-preempt":null,"peer-address": ["192.0.2.1","192.0.2.2"],"priority":200,"vrid":10}],"sync-group": [{"name":"SG","member": ["WAN"]}],"vrf": [{"name":"red","group": [{"name":"LAN","address": [{"address":"10.1.0.254/24"}],"interface":"eth3","vrid":10}]}]}"#
        );
    }

    /// The VyOS-derived `service` subtree (dhcp.yang, instantiated as an
    /// insomnia-gated top-level container in config.yang) is part of the
    /// insomnia-only config surface: absent on a stock start, present
    /// with `--feature insomnia`. The IETF-draft `system dhcp` it
    /// replaced is gone either way.
    #[test]
    fn shipped_service_gated_on_insomnia() {
        let child = |e: &Rc<Entry>, name: &str| -> Option<Rc<Entry>> {
            e.dir.borrow().iter().find(|c| c.name == name).cloned()
        };

        let set = child(&shipped_tree(&[]), "set").expect("set subtree");
        assert!(
            child(&set, "service").is_none(),
            "service subtree must be absent on a stock start"
        );
        let system = child(&set, "system").expect("system subtree");
        assert!(child(&system, "dhcp").is_none(), "system dhcp is removed");

        let set = child(&shipped_tree(&["insomnia"]), "set").expect("set subtree");
        let system = child(&set, "system").expect("system subtree");
        assert!(child(&system, "dhcp").is_none(), "system dhcp is removed");
        let service = child(&set, "service").expect("service subtree with --feature insomnia");
        let v4 = child(&service, "dhcp-relay").expect("service dhcp-relay");
        for name in [
            "disable",
            "listen-interface",
            "upstream-interface",
            "server",
            "relay-options",
            "vrf",
        ] {
            assert!(
                child(&v4, name).is_some(),
                "dhcp-relay {name} branch missing"
            );
        }
        let v6 = child(&service, "dhcpv6-relay").expect("service dhcpv6-relay");
        for name in [
            "disable",
            "listen-interface",
            "upstream-interface",
            "max-hop-count",
            "use-interface-id-option",
            "vrf",
        ] {
            assert!(
                child(&v6, name).is_some(),
                "dhcpv6-relay {name} branch missing"
            );
        }
        let s4 = child(&service, "dhcp-server").expect("service dhcp-server");
        for name in [
            "disable",
            "listen-address",
            "listen-interface",
            "log-level",
            "client-class",
            "pool",
            "vrf",
        ] {
            assert!(
                child(&s4, name).is_some(),
                "dhcp-server {name} branch missing"
            );
        }
        // Not carried over (dhcp.yang module description).
        for name in [
            "dynamic-dns-update",
            "hostfile-update",
            "high-availability",
            "ping-check",
        ] {
            assert!(
                child(&s4, name).is_none(),
                "dhcp-server {name} must be absent"
            );
        }
        let s6 = child(&service, "dhcpv6-server").expect("service dhcpv6-server");
        for name in [
            "disable",
            "disable-route-autoinstall",
            "listen-interface",
            "log-level",
            "preference",
            "global-parameters",
            "pool",
            "vrf",
        ] {
            assert!(
                child(&s6, name).is_some(),
                "dhcpv6-server {name} branch missing"
            );
        }
    }

    /// End-to-end CLI grammar for the DHCP server trees: representative
    /// VyOS `set service dhcp-server …` / `dhcpv6-server …` lines parse
    /// with insomnia, in the default VRF and per VRF, and are rejected
    /// on a stock start. The negatives pin VyOS's ranges, the
    /// address-typed leaves, and the leaves not carried over.
    #[test]
    fn dhcp_server_commands_parse_only_with_insomnia() {
        use crate::config::parse::{State, parse};

        // A pool is one subnet: `subnet` is a leaf of the pool, and what
        // VyOS has under a subnet entry is beside it.
        let n = "set service dhcp-server pool LAN";
        let n6 = "set service dhcpv6-server pool LAN";
        let ok = [
            "set service dhcp-server disable".to_string(),
            "set service dhcp-server listen-address 192.0.2.2".to_string(),
            "set service dhcp-server listen-interface eth1".to_string(),
            "set service dhcp-server log-level debug".to_string(),
            "set service dhcp-server client-class VOIP vendor-class-id value voip".to_string(),
            "set service dhcp-server client-class VOIP hostname value 0x6869".to_string(),
            "set service dhcp-server client-class R relay-agent-information circuit-id lan1"
                .to_string(),
            "set service dhcp-server client-class R relay-agent-information remote-id 0x01"
                .to_string(),
            "set service dhcp-server client-class R option tftp-server-name tftp.example"
                .to_string(),
            format!("{n} authoritative"),
            format!("{n} description office"),
            format!("{n} option domain-name example.com"),
            format!("{n} option name-server 192.0.2.53"),
            format!("{n} subnet 10.1.0.0/24"),
            format!("{n} subnet-id 1"),
            format!("{n} option default-router 10.1.0.1"),
            format!("{n} option static-route 198.51.100.0/24 next-hop 10.1.0.1"),
            format!("{n} option domain-search example.com"),
            format!("{n} option ntp-server 192.0.2.123"),
            format!("{n} option client-prefix-length 24"),
            format!("{n} option interface-mtu 1500"),
            format!("{n} option ip-forwarding"),
            format!("{n} option ipv6-only-preferred 1800"),
            format!("{n} option time-offset -3600"),
            format!("{n} option time-zone Asia/Tokyo"),
            format!("{n} option vendor-option ubiquiti unifi-controller 10.1.0.5"),
            format!("{n} option wpad-url http://wpad.example/wpad.dat"),
            format!("{n} option bootfile-name pxelinux.0"),
            format!("{n} option bootfile-server 10.1.0.9"),
            format!("{n} exclude 10.1.0.100"),
            format!("{n} ignore-client-id"),
            format!("{n} lease 3600"),
            format!("{n} client-class VOIP"),
            format!("{n} range 0 start 10.1.0.100"),
            format!("{n} range 0 stop 10.1.0.199"),
            format!("{n} range 0 client-class VOIP"),
            format!("{n} range 0 option default-router 10.1.0.2"),
            format!("{n} static-mapping printer ip-address 10.1.0.10"),
            format!("{n} static-mapping printer mac 02:00:00:00:00:01"),
            format!("{n} static-mapping phone duid 00:03:00:01:02:00:00:00:00:02"),
            format!("{n} static-mapping printer description lobby"),
            format!("{n} static-mapping printer disable"),
            "set service dhcp-server vrf red pool LAN subnet 10.1.0.0/24".to_string(),
            "set service dhcp-server vrf red pool LAN subnet-id 1".to_string(),
            "set service dhcp-server vrf red pool LAN range 0 start 10.1.0.100".to_string(),
            "set service dhcp-server vrf red listen-interface lanred".to_string(),
            "set service dhcpv6-server disable".to_string(),
            "set service dhcpv6-server disable-route-autoinstall".to_string(),
            "set service dhcpv6-server listen-interface eth1".to_string(),
            "set service dhcpv6-server preference 255".to_string(),
            "set service dhcpv6-server global-parameters name-server 2001:db8::53".to_string(),
            format!("{n6} description office"),
            format!("{n6} interface eth1"),
            format!("{n6} option sip-server sip.example"),
            format!("{n6} subnet 2001:db8:1::/64"),
            format!("{n6} subnet-id 1"),
            format!("{n6} range 0 start 2001:db8:1::100"),
            format!("{n6} range 0 stop 2001:db8:1::1ff"),
            format!("{n6} range 1 prefix 2001:db8:1:0:8000::/65"),
            format!("{n6} lease-time default 3600"),
            format!("{n6} prefix-delegation prefix 2001:db8:8000:: prefix-length 48"),
            format!("{n6} prefix-delegation prefix 2001:db8:8000:: delegated-length 56"),
            format!("{n6} static-mapping c1 duid 00:03:00:01:02:00:00:00:00:01"),
            format!("{n6} static-mapping c1 ipv6-address 2001:db8:1::10"),
            format!("{n6} static-mapping c1 ipv6-prefix 2001:db8:9000::/56"),
            format!("{n6} option vendor-option cisco tftp-server 2001:db8::69"),
            "set service dhcpv6-server vrf red pool LAN subnet 2001:db8:1::/64".to_string(),
            "set service dhcpv6-server vrf red pool LAN subnet-id 1".to_string(),
        ];

        let bad_with_insomnia = [
            format!("{n} subnet-id 0"),
            format!("{n} subnet-id 4294967295"),
            format!("{n} option client-prefix-length 33"),
            format!("{n} option interface-mtu 575"),
            format!("{n} option bootfile-size 17"),
            format!("{n} option default-router 2001:db8::1"),
            format!("{n} range 0 start 2001:db8::1"),
            format!("{n} static-mapping printer mac not-a-mac"),
            "set service dhcp-server listen-address 2001:db8::1".to_string(),
            "set service dhcp-server log-level trace".to_string(),
            format!("{n} subnet 2001:db8::/64"),
            format!("{n6} subnet 10.1.0.0/24"),
            "set service dhcpv6-server preference 256".to_string(),
            format!("{n6} prefix-delegation prefix 2001:db8:8000:: prefix-length 31"),
            format!("{n6} prefix-delegation prefix 2001:db8:8000:: delegated-length 97"),
            // VyOS's shape: the subnet is a leaf here, not a list whose
            // entries hold the ranges and mappings.
            format!("{n} subnet 10.1.0.0/24 subnet-id 1"),
            format!("{n} subnet 10.1.0.0/24 range 0 start 10.1.0.100"),
            format!("{n6} subnet 2001:db8:1::/64 subnet-id 1"),
            format!("{n6} subnet 2001:db8:1::/64 range 0 start 2001:db8:1::100"),
            // Not carried over (dhcp.yang module description).
            "set service dhcp-server hostfile-update".to_string(),
            format!("{n} ping-check"),
            format!("{n} dynamic-dns-update send-updates enable"),
            "set service dhcp-server high-availability mode active-active".to_string(),
            "set service dhcp-server client-class VOIP vendor-class-id substring value voip"
                .to_string(),
        ];

        let entry = shipped_tree(&["insomnia"]);
        for cmd in &ok {
            let (code, _, _) = parse(cmd, entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "`{cmd}` must parse with insomnia");
        }
        for cmd in &bad_with_insomnia {
            let (code, _, _) = parse(cmd, entry.clone(), None, State::new());
            assert_ne!(code, ExecCode::Success, "`{cmd}` must not parse");
        }

        let entry = shipped_tree(&[]);
        for cmd in [
            format!("{n} subnet-id 1"),
            "set service dhcpv6-server listen-interface eth1".to_string(),
        ] {
            let (code, _, _) = parse(&cmd, entry.clone(), None, State::new());
            assert_ne!(
                code,
                ExecCode::Success,
                "`{cmd}` must be rejected on a stock start"
            );
        }
    }

    /// End-to-end CLI grammar for the DHCP relay trees: representative
    /// `set service dhcp-relay …` / `dhcpv6-relay …` commands parse with
    /// insomnia, in the default VRF and per VRF, and are rejected on a
    /// stock start. The negatives pin VyOS's ranges and enum, the
    /// address-typed leaves, and the leaves not carried over.
    #[test]
    fn dhcp_relay_commands_parse_only_with_insomnia() {
        use crate::config::parse::{State, parse};

        let ok = [
            "set service dhcp-relay disable",
            "set service dhcp-relay listen-interface eth1",
            "set service dhcp-relay listen-interface eth2",
            "set service dhcp-relay upstream-interface eth0",
            "set service dhcp-relay server 192.0.2.10",
            "set service dhcp-relay relay-options hop-count 4",
            "set service dhcp-relay relay-options max-size 1400",
            "set service dhcp-relay relay-options relay-agents-packets append",
            "set service dhcp-relay relay-options relay-agents-packets discard",
            "set service dhcp-relay vrf red listen-interface eth3",
            "set service dhcp-relay vrf red server 198.51.100.10",
            "set service dhcp-relay vrf red relay-options hop-count 10",
            "set service dhcpv6-relay disable",
            "set service dhcpv6-relay listen-interface eth1",
            "set service dhcpv6-relay listen-interface eth1 address 2001:db8:1::1",
            "set service dhcpv6-relay upstream-interface eth0 address 2001:db8::10",
            "set service dhcpv6-relay upstream-interface eth0 address ff05::1:3",
            "set service dhcpv6-relay max-hop-count 8",
            "set service dhcpv6-relay use-interface-id-option",
            "set service dhcpv6-relay vrf red listen-interface eth3",
            "set service dhcpv6-relay vrf red upstream-interface eth4 address 2001:db8:4::10",
        ];

        let bad_with_insomnia = [
            "set service dhcp-relay relay-options hop-count 0",
            "set service dhcp-relay relay-options hop-count 256",
            "set service dhcp-relay relay-options max-size 63",
            "set service dhcp-relay relay-options max-size 1401",
            "set service dhcp-relay relay-options relay-agents-packets drop",
            "set service dhcp-relay server not-an-address",
            "set service dhcp-relay server 2001:db8::10",
            "set service dhcpv6-relay listen-interface eth1 address 192.0.2.1",
            "set service dhcpv6-relay upstream-interface eth0 address 192.0.2.10",
            "set service dhcpv6-relay max-hop-count 0",
            // VyOS's deprecated both-directions leaf is not carried over.
            "set service dhcp-relay interface eth1",
            // The IETF-draft tree this replaced.
            "set system dhcp relay server-group CORE server-address 192.0.2.10",
            "set system dhcp server default-lease-time 600",
        ];

        let entry = shipped_tree(&["insomnia"]);
        for cmd in ok {
            let (code, _, _) = parse(cmd, entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "`{cmd}` must parse with insomnia");
        }
        for cmd in bad_with_insomnia {
            let (code, _, _) = parse(cmd, entry.clone(), None, State::new());
            assert_ne!(code, ExecCode::Success, "`{cmd}` must not parse");
        }

        let entry = shipped_tree(&[]);
        for cmd in [
            "set service dhcp-relay server 192.0.2.10",
            "set service dhcpv6-relay listen-interface eth1",
            "set system dhcp server default-lease-time 600",
        ] {
            let (code, _, _) = parse(cmd, entry.clone(), None, State::new());
            assert_ne!(
                code,
                ExecCode::Success,
                "`{cmd}` must be rejected on a stock start"
            );
        }
    }

    /// `show process [<name>]` and `start|stop|restart process <name>`
    /// (exec.yang, insomnia-gated): each maps to the dispatch path the
    /// insomnia provider matches on, with the name as its argument, is
    /// redirected like a show order, and routes to the `"process"`
    /// provider — ahead of any protocol whose node name the free-form
    /// process name might spell.
    #[test]
    fn process_grammar_gated_on_insomnia() {
        use crate::config::parse::{State, parse};
        use crate::config::path_from_command;

        let entry = shipped_tree_mode("exec", &["insomnia"]);
        let cases: Vec<(&str, &str, Vec<&str>)> = vec![
            ("show process", "/show/process", vec![]),
            (
                "show process kea-dhcp4@red",
                "/show/process",
                vec!["kea-dhcp4@red"],
            ),
            ("show process dhcp", "/show/process", vec!["dhcp"]),
            (
                "start process keepalived@default",
                "/start/process",
                vec!["keepalived@default"],
            ),
            (
                "stop process dhcp-relay",
                "/stop/process",
                vec!["dhcp-relay"],
            ),
            (
                "restart process kea-dhcp6@blue",
                "/restart/process",
                vec!["kea-dhcp6@blue"],
            ),
        ];
        for (cmd, want_path, want_args) in &cases {
            let (code, _, state) = parse(cmd, entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "parse `{cmd}`");
            assert!(state.show, "`{cmd}` is redirected like a show order");
            let (path, args) = path_from_command(&state.paths);
            assert_eq!(path, *want_path, "path for `{cmd}`");
            let args: Vec<&str> = args.0.iter().map(String::as_str).collect();
            assert_eq!(args, *want_args, "args for `{cmd}`");
            assert_eq!(show_proto(&state.paths), "process", "routing for `{cmd}`");
            assert_eq!(show_proto_name(&state.paths), "Process");
        }

        // The actions need a name.
        for cmd in ["start process", "stop process", "restart process"] {
            let (code, _, _) = parse(cmd, entry.clone(), None, State::new());
            assert_ne!(code, ExecCode::Success, "`{cmd}` needs a name");
        }

        // Only a leading start/stop/restart is an action: config leaves of
        // the same name stay plain set lines.
        let config = shipped_tree(&["insomnia"]);
        let (code, _, state) = parse(
            "set service dhcp-server pool LAN range 0 start 10.1.0.100",
            config,
            None,
            State::new(),
        );
        assert_eq!(code, ExecCode::Success);
        assert!(!state.show, "a range's `start` leaf is not an action");

        // Stock start: the whole tree is absent.
        let entry = shipped_tree_mode("exec", &[]);
        for cmd in ["show process", "stop process dhcp-relay"] {
            let (code, _, _) = parse(cmd, entry.clone(), None, State::new());
            assert_ne!(
                code,
                ExecCode::Success,
                "`{cmd}` gated off without --feature insomnia"
            );
        }
    }

    /// `show dhcp …` / `show dhcpv6 …` grammar (exec.yang, insomnia-gated):
    /// the server views with their `vrf` and `pool` filters and the relay
    /// statistics map to the dispatch paths the insomnia provider matches
    /// on and route to the `"dhcp"` show subscriber.
    #[test]
    fn show_dhcp_grammar_gated_on_insomnia() {
        use crate::config::parse::{State, parse};
        use crate::config::path_from_command;

        let entry = shipped_tree_mode("exec", &["insomnia"]);
        let mut cases: Vec<(String, String, Vec<&str>)> = vec![
            (
                "show dhcp relay statistics".into(),
                "/show/dhcp/relay/statistics".into(),
                vec![],
            ),
            (
                "show dhcpv6 relay statistics".into(),
                "/show/dhcpv6/relay/statistics".into(),
                vec![],
            ),
            (
                "show dhcp relay vrf red statistics".into(),
                "/show/dhcp/relay/vrf/statistics".into(),
                vec!["red"],
            ),
            (
                "show dhcpv6 relay vrf red statistics".into(),
                "/show/dhcpv6/relay/vrf/statistics".into(),
                vec!["red"],
            ),
        ];
        // `show <feature> vrf <name> <view>`, VyOS's `show dhcp server
        // vrf <name> leases` order.
        for family in ["dhcp", "dhcpv6"] {
            for view in ["leases", "statistics", "static-mappings"] {
                let base = format!("show {family} server {view}");
                let path = format!("/show/{family}/server/{view}");
                cases.push((base.clone(), path.clone(), vec![]));
                cases.push((
                    format!("{base} pool LAN"),
                    format!("{path}/pool"),
                    vec!["LAN"],
                ));
                cases.push((
                    format!("show {family} server vrf red {view}"),
                    format!("/show/{family}/server/vrf/{view}"),
                    vec!["red"],
                ));
                cases.push((
                    format!("show {family} server vrf red {view} pool LAN"),
                    format!("/show/{family}/server/vrf/{view}/pool"),
                    vec!["red", "LAN"],
                ));
            }
        }
        // The view comes after the VRF, never before it. (A bare `show
        // dhcp server vrf red` parses, as list keys do; insomnia answers
        // it with the views to choose from.)
        for cmd in [
            "show dhcp server leases vrf red",
            "show dhcp relay statistics vrf red",
        ] {
            let (code, _, _) = parse(cmd, entry.clone(), None, State::new());
            assert_ne!(code, ExecCode::Success, "`{cmd}` must not parse");
        }
        for (cmd, want_path, want_args) in &cases {
            let (code, _, state) = parse(cmd, entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "parse `{cmd}`");
            let (path, args) = path_from_command(&state.paths);
            assert_eq!(&path, want_path, "path for `{cmd}`");
            let args: Vec<&str> = args.0.iter().map(String::as_str).collect();
            assert_eq!(&args, want_args, "args for `{cmd}`");
            assert_eq!(show_proto(&state.paths), "dhcp", "routing for `{cmd}`");
            assert_eq!(show_proto_name(&state.paths), "DHCP");
        }

        // Stock start: the whole tree is absent.
        let entry = shipped_tree_mode("exec", &[]);
        let (code, _, _) = parse("show dhcp relay statistics", entry, None, State::new());
        assert_ne!(
            code,
            ExecCode::Success,
            "gated off without --feature insomnia"
        );
    }

    /// The `/service/dhcp-server` and `/service/dhcpv6-server` halves of
    /// the marshal contract, as for [`dhcp_relay_json_marshal_contract`]:
    /// insomnia's Kea backend subscribes to each subtree, this golden
    /// pins what the JSON subscription delivers, and insomnia's backend
    /// tests pin the parse half. Covers nested keyed lists (pool →
    /// range / static-mapping), the pool's `subnet` leaf, the option container
    /// with a leaf-list, a keyed static-route list and a presence leaf,
    /// numeric leaves (subnet-id, lease, lengths), and the per-VRF list.
    #[test]
    fn dhcp_server_json_marshal_contract() {
        use crate::config::parse::{State, parse};

        let entry = shipped_tree(&["insomnia"]);

        let store = ConfigStore::new();
        let n = "set service dhcp-server pool LAN";
        let n6 = "set service dhcpv6-server pool LAN";
        for cmd in [
            "set service dhcp-server listen-interface eth1".to_string(),
            "set service dhcp-server client-class VOIP vendor-class-id value voip".to_string(),
            "set service dhcp-server pool LAN authoritative".to_string(),
            "set service dhcp-server pool LAN option name-server 192.0.2.53".to_string(),
            "set service dhcp-server pool LAN option name-server 192.0.2.54".to_string(),
            format!("{n} subnet 10.1.0.0/24"),
            format!("{n} subnet-id 1"),
            format!("{n} lease 3600"),
            format!("{n} exclude 10.1.0.100"),
            format!("{n} option default-router 10.1.0.1"),
            format!("{n} option ip-forwarding"),
            format!("{n} option static-route 198.51.100.0/24 next-hop 10.1.0.1"),
            format!("{n} range 0 start 10.1.0.100"),
            format!("{n} range 0 stop 10.1.0.199"),
            format!("{n} static-mapping printer ip-address 10.1.0.10"),
            format!("{n} static-mapping printer mac 02:00:00:00:00:01"),
            "set service dhcp-server vrf red pool T subnet 10.1.0.0/24".to_string(),
            "set service dhcp-server vrf red pool T subnet-id 7".to_string(),
            "set service dhcpv6-server preference 10".to_string(),
            "set service dhcpv6-server global-parameters name-server 2001:db8::53".to_string(),
            format!("{n6} subnet 2001:db8:1::/64"),
            format!("{n6} subnet-id 1"),
            format!("{n6} interface eth1"),
            format!("{n6} option name-server 2001:db8::54"),
            format!("{n6} lease-time default 3600"),
            format!("{n6} range 0 start 2001:db8:1::100"),
            format!("{n6} range 0 stop 2001:db8:1::1ff"),
            format!("{n6} prefix-delegation prefix 2001:db8:8000:: prefix-length 48"),
            format!("{n6} prefix-delegation prefix 2001:db8:8000:: delegated-length 56"),
            format!("{n6} static-mapping c1 duid 00:03:00:01:02:00:00:00:00:01"),
            format!("{n6} static-mapping c1 ipv6-address 2001:db8:1::10"),
        ] {
            let candidate = store.candidate.borrow().clone();
            let (code, _, state) = parse(&cmd, entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "parse `{cmd}`");
            set(path_try_trim("set", state.paths), candidate);
        }

        let subtree = |name: &str| {
            let mut node = store.candidate.borrow().clone();
            for seg in ["service", name] {
                node = node.lookup(&seg.to_string()).expect("subtree exists");
            }
            let mut json = String::new();
            node.json(&mut json);
            eprintln!("{name} json: {json}");
            json
        };

        assert_eq!(
            subtree("dhcp-server"),
            r#"{"client-class": [{"name":"VOIP","vendor-class-id":{"value":"voip"}}],"listen-interface": ["eth1"],"pool": [{"name":"LAN","authoritative":null,"exclude": ["10.1.0.100"],"lease":3600,"option":{"default-router":"10.1.0.1","ip-forwarding":null,"name-server": ["192.0.2.53","192.0.2.54"],"static-route": [{"prefix":"198.51.100.0/24","next-hop":"10.1.0.1"}]},"range": [{"name":0,"start":"10.1.0.100","stop":"10.1.0.199"}],"static-mapping": [{"name":"printer","ip-address":"10.1.0.10","mac":"02:00:00:00:00:01"}],"subnet":"10.1.0.0/24","subnet-id":1}],"vrf": [{"name":"red","pool": [{"name":"T","subnet":"10.1.0.0/24","subnet-id":7}]}]}"#
        );
        assert_eq!(
            subtree("dhcpv6-server"),
            r#"{"global-parameters":{"name-server": ["2001:db8::53"]},"pool": [{"name":"LAN","interface":"eth1","lease-time":{"default":3600},"option":{"name-server": ["2001:db8::54"]},"prefix-delegation":{"prefix": [{"prefix":"2001:db8:8000::","delegated-length":56,"prefix-length":48}]},"range": [{"name":0,"start":"2001:db8:1::100","stop":"2001:db8:1::1ff"}],"static-mapping": [{"name":"c1","duid":"00:03:00:01:02:00:00:00:00:01","ipv6-address": ["2001:db8:1::10"]}],"subnet":"2001:db8:1::/64","subnet-id":1}],"preference":10}"#
        );
    }

    /// A pool is its subnet: one without `subnet` or without `subnet-id`
    /// is refused at commit, in both trees and per VRF, and the refusal
    /// names the pool. A complete pool passes.
    #[test]
    fn dhcp_pool_needs_its_subnet() {
        use crate::config::parse::{State, parse};

        let entry = shipped_tree(&["insomnia"]);
        let errors = |cmds: &[&str]| {
            let store = ConfigStore::new();
            for cmd in cmds {
                let candidate = store.candidate.borrow().clone();
                let (code, _, state) = parse(cmd, entry.clone(), None, State::new());
                assert_eq!(code, ExecCode::Success, "parse `{cmd}`");
                set(path_try_trim("set", state.paths), candidate);
            }
            let mut errors = Vec::new();
            store.candidate.borrow().validate(&mut errors);
            errors
        };

        assert_eq!(
            errors(&[
                "set service dhcp-server pool LAN subnet 10.1.0.0/24",
                "set service dhcp-server pool LAN subnet-id 1",
                "set service dhcp-server pool LAN range 0 start 10.1.0.100",
                "set service dhcp-server pool LAN range 0 stop 10.1.0.199",
                "set service dhcpv6-server pool LAN subnet 2001:db8:1::/64",
                "set service dhcpv6-server pool LAN subnet-id 1",
            ]),
            Vec::<String>::new()
        );
        assert_eq!(
            errors(&[
                "set service dhcp-server pool LAN range 0 start 10.1.0.100",
                "set service dhcp-server pool LAN range 0 stop 10.1.0.199",
            ]),
            [
                "'service dhcp-server pool LAN' missing mandatory node 'subnet-id'",
                "'service dhcp-server pool LAN' missing mandatory node 'subnet'",
            ]
        );
        assert_eq!(
            errors(&[
                "set service dhcp-server pool LAN subnet 10.1.0.0/24",
                "set service dhcp-server pool LAN subnet-id 1",
                "set service dhcp-server pool GUEST subnet 10.2.0.0/24",
            ]),
            ["'service dhcp-server pool GUEST' missing mandatory node 'subnet-id'"]
        );
        assert_eq!(
            errors(&["set service dhcp-server vrf red pool T subnet-id 7"]),
            ["'service dhcp-server vrf red pool T' missing mandatory node 'subnet'"]
        );
        assert_eq!(
            errors(&["set service dhcpv6-server pool LAN interface eth1"]),
            [
                "'service dhcpv6-server pool LAN' missing mandatory node 'subnet-id'",
                "'service dhcpv6-server pool LAN' missing mandatory node 'subnet'",
            ]
        );
    }

    /// The `/service/dhcp-relay` and `/service/dhcpv6-relay` halves of
    /// the marshal contract, as for [`vrrp_json_marshal_contract`]: the
    /// relay backend lives in the insomnia daemon, which subscribes to
    /// each subtree; this golden pins what the JSON subscription
    /// delivers and insomnia's backend tests pin the parse half. Covers
    /// leaf-lists, a numeric leaf, an enum, presence leaves, a keyed
    /// list with an optional sub-leaf and a sub-leaf-list, and the
    /// per-VRF list.
    #[test]
    fn dhcp_relay_json_marshal_contract() {
        use crate::config::parse::{State, parse};

        let entry = shipped_tree(&["insomnia"]);

        let store = ConfigStore::new();
        for cmd in [
            "set service dhcp-relay listen-interface eth1",
            "set service dhcp-relay listen-interface eth2",
            "set service dhcp-relay upstream-interface eth0",
            "set service dhcp-relay server 192.0.2.10",
            "set service dhcp-relay server 192.0.2.11",
            "set service dhcp-relay relay-options hop-count 4",
            "set service dhcp-relay relay-options relay-agents-packets replace",
            "set service dhcp-relay vrf red listen-interface eth3",
            "set service dhcp-relay vrf red upstream-interface eth4",
            "set service dhcp-relay vrf red server 198.51.100.10",
            "set service dhcp-relay vrf red disable",
            "set service dhcpv6-relay listen-interface eth1 address 2001:db8:1::1",
            "set service dhcpv6-relay listen-interface eth2",
            "set service dhcpv6-relay upstream-interface eth0 address 2001:db8::10",
            "set service dhcpv6-relay upstream-interface eth0 address ff05::1:3",
            "set service dhcpv6-relay max-hop-count 8",
            "set service dhcpv6-relay use-interface-id-option",
            "set service dhcpv6-relay vrf red listen-interface eth3",
            "set service dhcpv6-relay vrf red upstream-interface eth4 address 2001:db8:4::10",
        ] {
            let candidate = store.candidate.borrow().clone();
            let (code, _, state) = parse(cmd, entry.clone(), None, State::new());
            assert_eq!(code, ExecCode::Success, "parse `{cmd}`");
            set(path_try_trim("set", state.paths), candidate);
        }

        // Marshal each subtree the way `subtree_json` does.
        let subtree = |name: &str| {
            let mut node = store.candidate.borrow().clone();
            for seg in ["service", name] {
                node = node.lookup(&seg.to_string()).expect("subtree exists");
            }
            let mut json = String::new();
            node.json(&mut json);
            eprintln!("{name} json: {json}");
            json
        };

        assert_eq!(
            subtree("dhcp-relay"),
            r#"{"listen-interface": ["eth1","eth2"],"relay-options":{"hop-count":4,"relay-agents-packets":"replace"},"server": ["192.0.2.10","192.0.2.11"],"upstream-interface": ["eth0"],"vrf": [{"name":"red","disable":null,"listen-interface": ["eth3"],"server": ["198.51.100.10"],"upstream-interface": ["eth4"]}]}"#
        );
        assert_eq!(
            subtree("dhcpv6-relay"),
            r#"{"listen-interface": [{"name":"eth1","address":"2001:db8:1::1"},{"name":"eth2"}],"max-hop-count":8,"upstream-interface": [{"name":"eth0","address": ["2001:db8::10","ff05::1:3"]}],"use-interface-id-option":null,"vrf": [{"name":"red","listen-interface": [{"name":"eth3"}],"upstream-interface": [{"name":"eth4","address": ["2001:db8:4::10"]}]}]}"#
        );
    }
}

#[cfg(test)]
#[path = "tests/apply_isolation.rs"]
mod apply_isolation_tests;

#[cfg(test)]
#[path = "tests/multikey.rs"]
mod multikey_tests;

#[cfg(test)]
#[path = "tests/sonic.rs"]
mod sonic_tests;

#[cfg(test)]
#[path = "tests/configdb.rs"]
mod configdb_tests;

#[cfg(test)]
#[path = "tests/rpki.rs"]
mod rpki_tests;

#[cfg(test)]
#[path = "tests/clear.rs"]
mod clear_tests;

#[cfg(test)]
#[path = "tests/monitor.rs"]
mod monitor_tests;

#[cfg(test)]
#[path = "tests/isis_auth.rs"]
mod isis_auth_tests;

#[cfg(test)]
#[path = "tests/save_values.rs"]
mod save_values_tests;

#[cfg(test)]
#[test]
fn bgp_snmp_grammar() {
    let cm = test_support::manager(
        &std::env::temp_dir().join("zebra-snmp-grammar"),
        vec![],
        Default::default(),
    );
    for suffix in [
        "socket /tmp/agentx.sock",
        "enterprise-number 32473",
        "bgp4v2 true",
        "traps format bgp4v2",
        "traps format bgp-m2",
        "vrf blue",
        "traps format rfc1657",
        "traps established true",
        "traps backward-transition true",
        "traps backward-traps-only-from-established false",
    ] {
        let cmd = format!("router bgp snmp agentx {suffix}");
        let paths = cm.paths(cmd.clone()).unwrap_or_else(|| panic!("{cmd}"));
        let (path, args) = path_from_command(&paths);
        let (leaf, value) = cmd.rsplit_once(' ').unwrap();
        assert_eq!(path, format!("/{}", leaf.replace(' ', "/")));
        assert_eq!(args.0, [value]);
    }
    let exec = cm.modes.get("exec").unwrap();
    let (code, _, state) = parse("show bgp snmp", exec.entry.clone(), None, State::new());
    assert_eq!(code, ExecCode::Success);
    assert_eq!(show_proto(&state.paths), "bgp");
}

#[cfg(test)]
#[path = "tests/isis_metric.rs"]
mod isis_metric_tests;

#[cfg(test)]
#[path = "tests/vrf_rd.rs"]
mod vrf_rd_tests;
