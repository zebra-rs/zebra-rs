//! `router bgp bmp target <name> { … }` (zebra-bgp-bmp.yang).
//!
//! The callbacks only stage: they write the target's configuration into
//! [`Bmp::config`](super::Bmp::config) and mark it dirty. Target tasks are
//! started, told of a change, or stopped once per commit, at `CommitEnd`
//! ([`Bgp::apply_bmp_commit_diff`]), so that a target configured in one
//! commit connects once, with all of its leaves.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use bgp_packet::{Afi, AfiSafi, Safi};

use crate::bgp::inst::Bgp;
use crate::bgp::shard::ShardMsg;
use crate::config::{Args, ConfigOp};

use super::adj_rib_out;
use super::target::{SysInfo, TargetHandle};

/// RFC 7854 §3.2 suggests these two.
pub const DEFAULT_MIN_RETRY: u32 = 30;
pub const DEFAULT_MAX_RETRY: u32 = 720;

/// A family whose routes a target can be shown: `afi-safi <name>`. In
/// the order a session is sent them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BmpFamily {
    /// IPv4 unicast.
    Ipv4,
    /// IPv6 unicast.
    Ipv6,
    /// IPv4 labeled unicast (RFC 8277).
    LabelV4,
    /// IPv6 labeled unicast.
    LabelV6,
    /// VPN-IPv4 (RFC 4364).
    VpnV4,
    /// VPN-IPv6 (RFC 4659).
    VpnV6,
    /// EVPN (RFC 7432).
    Evpn,
    /// IPv4 MUP (draft-ietf-bess-mup-safi).
    MupV4,
    /// IPv6 MUP. The two are configured under one name, `mup`, as they
    /// are for a neighbor ([`Self::named_with`]).
    MupV6,
    /// IPv4 Flow Specification (RFC 8955).
    FlowspecV4,
    /// IPv6 Flow Specification (RFC 8956).
    FlowspecV6,
    /// BGP Link-State (RFC 9552).
    LinkState,
}

impl BmpFamily {
    pub const ALL: [BmpFamily; 12] = [
        BmpFamily::Ipv4,
        BmpFamily::Ipv6,
        BmpFamily::LabelV4,
        BmpFamily::LabelV6,
        BmpFamily::VpnV4,
        BmpFamily::VpnV6,
        BmpFamily::Evpn,
        BmpFamily::MupV4,
        BmpFamily::MupV6,
        BmpFamily::FlowspecV4,
        BmpFamily::FlowspecV6,
        BmpFamily::LinkState,
    ];

    pub fn from_afi_safi(afi_safi: AfiSafi) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|family| family.afi_safi() == afi_safi)
    }

    pub fn afi_safi(self) -> AfiSafi {
        match self {
            BmpFamily::Ipv4 => AfiSafi::new(Afi::Ip, Safi::Unicast),
            BmpFamily::Ipv6 => AfiSafi::new(Afi::Ip6, Safi::Unicast),
            BmpFamily::LabelV4 => AfiSafi::new(Afi::Ip, Safi::MplsLabel),
            BmpFamily::LabelV6 => AfiSafi::new(Afi::Ip6, Safi::MplsLabel),
            BmpFamily::VpnV4 => AfiSafi::new(Afi::Ip, Safi::MplsVpn),
            BmpFamily::VpnV6 => AfiSafi::new(Afi::Ip6, Safi::MplsVpn),
            BmpFamily::Evpn => AfiSafi::new(Afi::L2vpn, Safi::Evpn),
            BmpFamily::MupV4 => AfiSafi::new(Afi::Ip, Safi::Mup),
            BmpFamily::MupV6 => AfiSafi::new(Afi::Ip6, Safi::Mup),
            BmpFamily::FlowspecV4 => AfiSafi::new(Afi::Ip, Safi::Flowspec),
            BmpFamily::FlowspecV6 => AfiSafi::new(Afi::Ip6, Safi::Flowspec),
            BmpFamily::LinkState => AfiSafi::new(Afi::LinkState, Safi::LinkState),
        }
    }

    /// The families that are configured under the name of this one:
    /// itself, and for MUP the two address families `mup` stands for
    /// wherever it is a name — a target is shown both or neither.
    pub fn named_with(self) -> &'static [BmpFamily] {
        match self {
            BmpFamily::Ipv4 => &[BmpFamily::Ipv4],
            BmpFamily::Ipv6 => &[BmpFamily::Ipv6],
            BmpFamily::LabelV4 => &[BmpFamily::LabelV4],
            BmpFamily::LabelV6 => &[BmpFamily::LabelV6],
            BmpFamily::VpnV4 => &[BmpFamily::VpnV4],
            BmpFamily::VpnV6 => &[BmpFamily::VpnV6],
            BmpFamily::Evpn => &[BmpFamily::Evpn],
            BmpFamily::MupV4 | BmpFamily::MupV6 => &[BmpFamily::MupV4, BmpFamily::MupV6],
            BmpFamily::FlowspecV4 => &[BmpFamily::FlowspecV4],
            BmpFamily::FlowspecV6 => &[BmpFamily::FlowspecV6],
            BmpFamily::LinkState => &[BmpFamily::LinkState],
        }
    }

    /// The name the family has in the configuration.
    pub fn as_str(self) -> &'static str {
        match self {
            BmpFamily::Ipv4 => "ipv4",
            BmpFamily::Ipv6 => "ipv6",
            BmpFamily::LabelV4 => "label-v4",
            BmpFamily::LabelV6 => "label-v6",
            BmpFamily::VpnV4 => "vpnv4",
            BmpFamily::VpnV6 => "vpnv6",
            BmpFamily::Evpn => "evpn",
            BmpFamily::MupV4 | BmpFamily::MupV6 => "mup",
            BmpFamily::FlowspecV4 => "flowspec-ipv4",
            BmpFamily::FlowspecV6 => "flowspec-ipv6",
            BmpFamily::LinkState => "link-state",
        }
    }

    /// Whether a route of the family has a label in front of its prefix
    /// (RFC 8277): labeled unicast, and VPN. Not EVPN: where a route of
    /// it has labels they are fields of its own NLRI (RFC 7432 §7). Not
    /// MUP, Flow Specification or Link-State, which have none.
    pub fn is_labeled(self) -> bool {
        matches!(
            self,
            BmpFamily::LabelV4 | BmpFamily::LabelV6 | BmpFamily::VpnV4 | BmpFamily::VpnV6
        )
    }

    /// Whether a route of the family has a route distinguisher in front
    /// of its prefix (RFC 4364), and a table per distinguisher.
    pub fn is_vpn(self) -> bool {
        matches!(self, BmpFamily::VpnV4 | BmpFamily::VpnV6)
    }

    /// The place of the family in [`Self::ALL`].
    pub fn index(self) -> usize {
        self as usize
    }
}

/// A RIB of a family that a target can be shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BmpView {
    /// `adj-rib-in-pre`: what each neighbor sent (RFC 7854 §5).
    PrePolicy,
    /// `adj-rib-in-post`: what inbound policy left of it.
    PostPolicy,
    /// `loc-rib`: the path selected for each prefix (RFC 9069).
    LocRib,
    /// `adj-rib-out-post`: what each neighbor is sent, after outbound
    /// policy (RFC 8671).
    OutPost,
}

impl BmpView {
    pub const ALL: [BmpView; 4] = [
        BmpView::PrePolicy,
        BmpView::PostPolicy,
        BmpView::LocRib,
        BmpView::OutPost,
    ];

    /// The name the view has in the configuration.
    pub fn as_str(self) -> &'static str {
        match self {
            BmpView::PrePolicy => "adj-rib-in-pre",
            BmpView::PostPolicy => "adj-rib-in-post",
            BmpView::LocRib => "loc-rib",
            BmpView::OutPost => "adj-rib-out-post",
        }
    }
}

/// What of one family a target is shown. A flag per RIB; a family with
/// none set is not monitored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BmpViews {
    pub adj_rib_in_pre: bool,
    pub adj_rib_in_post: bool,
    pub loc_rib: bool,
    pub adj_rib_out_post: bool,
}

impl BmpViews {
    pub fn has(self, view: BmpView) -> bool {
        match view {
            BmpView::PrePolicy => self.adj_rib_in_pre,
            BmpView::PostPolicy => self.adj_rib_in_post,
            BmpView::LocRib => self.loc_rib,
            BmpView::OutPost => self.adj_rib_out_post,
        }
    }

    pub fn set(&mut self, view: BmpView, on: bool) {
        match view {
            BmpView::PrePolicy => self.adj_rib_in_pre = on,
            BmpView::PostPolicy => self.adj_rib_in_post = on,
            BmpView::LocRib => self.loc_rib = on,
            BmpView::OutPost => self.adj_rib_out_post = on,
        }
    }

    /// The views that are set, in the order they are sent.
    pub fn iter(self) -> impl Iterator<Item = BmpView> {
        BmpView::ALL.into_iter().filter(move |view| self.has(*view))
    }
}

/// One `target`, as configured.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BmpTargetConfig {
    pub address: Option<IpAddr>,
    pub port: Option<u16>,
    pub source_address: Option<IpAddr>,
    /// Seconds.
    pub min_retry: u32,
    /// Seconds.
    pub max_retry: u32,
    /// Seconds between two rounds of Statistics Reports; 0: none are
    /// sent.
    pub stats_interval: u32,
    /// `afi-safi <name> { … }`.
    pub afi_safi: BTreeMap<BmpFamily, BmpViews>,
}

impl Default for BmpTargetConfig {
    fn default() -> Self {
        Self {
            address: None,
            port: None,
            source_address: None,
            min_retry: DEFAULT_MIN_RETRY,
            max_retry: DEFAULT_MAX_RETRY,
            stats_interval: 0,
            afi_safi: BTreeMap::new(),
        }
    }
}

impl BmpTargetConfig {
    /// Where to connect, once both halves are configured.
    pub fn remote(&self) -> Option<SocketAddr> {
        Some(SocketAddr::new(self.address?, self.port?))
    }

    /// Whether the target is to connect somewhere else: to another
    /// station, or from another address.
    pub fn endpoint_changed(&self, new: &Self) -> bool {
        self.address != new.address
            || self.port != new.port
            || self.source_address != new.source_address
    }

    /// Whether the target is shown `view` of `family`.
    pub fn shows(&self, family: BmpFamily, view: BmpView) -> bool {
        self.afi_safi
            .get(&family)
            .is_some_and(|views| views.has(view))
    }

    /// The families the target is shown `view` of, IPv4 first.
    pub fn families(&self, view: BmpView) -> Vec<BmpFamily> {
        self.afi_safi
            .iter()
            .filter(|(_, views)| views.has(view))
            .map(|(family, _)| *family)
            .collect()
    }

    /// The families whose Loc-RIB the target is shown, IPv4 first.
    pub fn loc_rib_families(&self) -> Vec<BmpFamily> {
        self.families(BmpView::LocRib)
    }

    /// What the target is shown: the families that have a view set, each
    /// with its views. A family named with none is as good as not named.
    pub fn monitored(&self) -> Vec<(BmpFamily, BmpViews)> {
        self.afi_safi
            .iter()
            .filter(|(_, views)| **views != BmpViews::default())
            .map(|(family, views)| (*family, *views))
            .collect()
    }

    /// [`Self::monitored`] as it is configured: by name, each name once
    /// — the two MUP families are one.
    pub fn monitored_names(&self) -> Vec<(&'static str, BmpViews)> {
        let mut named: Vec<(&'static str, BmpViews)> = Vec::new();
        for (family, views) in self.monitored() {
            if named.last().map(|(name, _)| *name) != Some(family.as_str()) {
                named.push((family.as_str(), views));
            }
        }
        named
    }

    /// Whether a session opened under `self` cannot go on under `new`:
    /// it would run to another station, or show it other RIBs. A station
    /// cannot be told that a RIB it was promised is no longer coming, so
    /// a change to what is monitored starts the session over.
    pub fn session_changed(&self, new: &Self) -> bool {
        self.endpoint_changed(new) || self.monitored() != new.monitored()
    }

    /// The time between two rounds of Statistics Reports, if any are
    /// sent.
    pub fn stats_interval(&self) -> Option<Duration> {
        (self.stats_interval > 0).then(|| Duration::from_secs(u64::from(self.stats_interval)))
    }

    pub fn min_retry(&self) -> Duration {
        Duration::from_secs(u64::from(self.min_retry.max(1)))
    }

    /// Never below [`Self::min_retry`], whatever the two leaves say.
    pub fn max_retry(&self) -> Duration {
        Duration::from_secs(u64::from(self.max_retry)).max(self.min_retry())
    }
}

/// `… bmp target <name>` — the list entry itself.
fn config_target(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let name = args.string()?;
    match op {
        ConfigOp::Set => {
            bgp.bmp.config.entry(name).or_default();
        }
        ConfigOp::Delete => {
            bgp.bmp.config.remove(&name);
        }
        _ => return None,
    }
    bgp.bmp.dirty = true;
    Some(())
}

/// Apply one leaf of a target. A `set` makes the target if its list entry
/// has not been seen yet; a `delete` for a target that is already gone (the
/// whole entry was deleted) must not bring it back.
fn stage(
    bgp: &mut Bgp,
    name: String,
    op: ConfigOp,
    apply: impl FnOnce(&mut BmpTargetConfig),
) -> Option<()> {
    let target = match op {
        ConfigOp::Set => bgp.bmp.config.entry(name).or_default(),
        ConfigOp::Delete => bgp.bmp.config.get_mut(&name)?,
        _ => return None,
    };
    apply(target);
    bgp.bmp.dirty = true;
    Some(())
}

/// `… bmp target <name> address <ip>`
fn config_target_address(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let name = args.string()?;
    let value = if op.is_set() {
        Some(args.addr()?)
    } else {
        None
    };
    stage(bgp, name, op, |t| t.address = value)
}

/// `… bmp target <name> port <1-65535>`
fn config_target_port(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let name = args.string()?;
    let value = if op.is_set() {
        Some(args.u16()?).filter(|port| *port != 0)
    } else {
        None
    };
    stage(bgp, name, op, |t| t.port = value)
}

/// `… bmp target <name> source-address <ip>`
fn config_target_source_address(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let name = args.string()?;
    let value = if op.is_set() {
        Some(args.addr()?)
    } else {
        None
    };
    stage(bgp, name, op, |t| t.source_address = value)
}

/// `… bmp target <name> min-retry <seconds>`
fn config_target_min_retry(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let name = args.string()?;
    let value = if op.is_set() {
        args.u32()?
    } else {
        DEFAULT_MIN_RETRY
    };
    stage(bgp, name, op, |t| t.min_retry = value)
}

/// `… bmp target <name> max-retry <seconds>`
fn config_target_max_retry(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let name = args.string()?;
    let value = if op.is_set() {
        args.u32()?
    } else {
        DEFAULT_MAX_RETRY
    };
    stage(bgp, name, op, |t| t.max_retry = value)
}

/// `… bmp target <name> stats-interval <seconds>`
fn config_target_stats_interval(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let name = args.string()?;
    let value = if op.is_set() { args.u32()? } else { 0 };
    stage(bgp, name, op, |t| t.stats_interval = value)
}

/// The target and the families a callback under `afi-safi <name>` is
/// for: one, or the two that `mup` names. The schema lists the families
/// that can be monitored, so another one does not get this far.
fn target_family(args: &mut Args) -> Option<(String, &'static [BmpFamily])> {
    let name = args.string()?;
    let family = BmpFamily::from_afi_safi(args.afi_safi()?)?;
    Some((name, family.named_with()))
}

/// `… bmp target <name> afi-safi <family>` — the list entry itself.
fn config_target_afi_safi(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let (name, families) = target_family(&mut args)?;
    let set = op.is_set();
    stage(bgp, name, op, |t| {
        for family in families {
            if set {
                t.afi_safi.entry(*family).or_default();
            } else {
                t.afi_safi.remove(family);
            }
        }
    })
}

/// One of the flags under `afi-safi <family>`.
fn stage_view(bgp: &mut Bgp, mut args: Args, op: ConfigOp, view: BmpView) -> Option<()> {
    let (name, families) = target_family(&mut args)?;
    let set = op.is_set();
    // The schema has the flag under every family; the Adj-RIB-Out of
    // most is not reported yet, and the flag is then not taken.
    if set
        && view == BmpView::OutPost
        && let Some(family) = families
            .iter()
            .find(|family| !adj_rib_out::reported(**family))
    {
        tracing::warn!(
            bmp_target = %name,
            afi_safi = family.as_str(),
            "bmp: adj-rib-out-post is not supported for the family; ignored",
        );
        return Some(());
    }
    stage(bgp, name, op, |t| {
        for family in families {
            if set {
                t.afi_safi.entry(*family).or_default().set(view, true);
            } else if let Some(views) = t.afi_safi.get_mut(family) {
                // The family's own entry may already be gone, deleted
                // whole.
                views.set(view, false);
            }
        }
    })
}

/// `… bmp target <name> afi-safi <family> adj-rib-in-pre`
fn config_target_adj_rib_in_pre(bgp: &mut Bgp, args: Args, op: ConfigOp) -> Option<()> {
    stage_view(bgp, args, op, BmpView::PrePolicy)
}

/// `… bmp target <name> afi-safi <family> adj-rib-in-post`
fn config_target_adj_rib_in_post(bgp: &mut Bgp, args: Args, op: ConfigOp) -> Option<()> {
    stage_view(bgp, args, op, BmpView::PostPolicy)
}

/// `… bmp target <name> afi-safi <family> loc-rib`
fn config_target_loc_rib(bgp: &mut Bgp, args: Args, op: ConfigOp) -> Option<()> {
    stage_view(bgp, args, op, BmpView::LocRib)
}

/// `… bmp target <name> afi-safi <family> adj-rib-out-post`
fn config_target_adj_rib_out_post(bgp: &mut Bgp, args: Args, op: ConfigOp) -> Option<()> {
    stage_view(bgp, args, op, BmpView::OutPost)
}

impl Bgp {
    pub(crate) fn bmp_callback_build(&mut self) {
        self.callback_add("/router/bgp/bmp/target/afi-safi", config_target_afi_safi);
        self.callback_add(
            "/router/bgp/bmp/target/afi-safi/adj-rib-in-pre",
            config_target_adj_rib_in_pre,
        );
        self.callback_add(
            "/router/bgp/bmp/target/afi-safi/adj-rib-in-post",
            config_target_adj_rib_in_post,
        );
        self.callback_add(
            "/router/bgp/bmp/target/afi-safi/loc-rib",
            config_target_loc_rib,
        );
        self.callback_add(
            "/router/bgp/bmp/target/afi-safi/adj-rib-out-post",
            config_target_adj_rib_out_post,
        );
        self.callback_add("/router/bgp/bmp/target", config_target);
        self.callback_add("/router/bgp/bmp/target/address", config_target_address);
        self.callback_add("/router/bgp/bmp/target/port", config_target_port);
        self.callback_add(
            "/router/bgp/bmp/target/source-address",
            config_target_source_address,
        );
        self.callback_add("/router/bgp/bmp/target/min-retry", config_target_min_retry);
        self.callback_add("/router/bgp/bmp/target/max-retry", config_target_max_retry);
        self.callback_add(
            "/router/bgp/bmp/target/stats-interval",
            config_target_stats_interval,
        );
    }

    /// What every Initiation says about this router.
    pub(crate) fn bmp_sys_info(&self) -> SysInfo {
        SysInfo {
            name: self.hostname().unwrap_or_default(),
            descr: crate::version::VersionInfo::current().short_version(),
        }
    }

    /// Bring the running targets in step with the staged configuration, at
    /// every `CommitEnd`: stop the ones deleted, start the new ones, tell
    /// the others what changed. Then the VRFs, when the targets changed
    /// or what a VRF reports to did: each task is told the targets it
    /// follows.
    pub(crate) fn apply_bmp_commit_diff(&mut self) {
        if std::mem::take(&mut self.bmp.dirty) {
            self.bmp_apply_targets();
            self.bmp.vrfs_dirty = true;
        }
        if std::mem::take(&mut self.bmp.vrfs_dirty) {
            self.bmp_tell_vrfs();
        }
    }

    fn bmp_apply_targets(&mut self) {
        let was_active = self.bmp.is_active();

        let deleted: Vec<String> = self
            .bmp
            .targets
            .keys()
            .filter(|name| !self.bmp.config.contains_key(*name))
            .cloned()
            .collect();
        for name in deleted {
            if let Some(target) = self.bmp.targets.remove(&name) {
                target.stop();
            }
        }

        let sys = self.bmp_sys_info();
        for (name, config) in &self.bmp.config {
            match self.bmp.targets.get_mut(name) {
                Some(target) => target.reconfig(config),
                None => {
                    let target = TargetHandle::spawn(
                        name.clone(),
                        config.clone(),
                        sys.clone(),
                        self.tx.clone(),
                        self.ctx.clone(),
                    );
                    self.bmp.targets.insert(name.clone(), target);
                }
            }
        }

        // The record of what each Established peer's Peer Up says is kept
        // only while there is somebody to send it to.
        match (was_active, self.bmp.is_active()) {
            (false, true) => self.bmp_collect_peers(),
            (true, false) => self.bmp.forget_peers(),
            _ => {}
        }

        // The tables note what changes in them only while a target is
        // shown it ([`Bmp::watch_ribs`], further down).
        let monitored = |family, view| {
            self.bmp
                .targets
                .values()
                .any(|t| t.config.shows(family, view))
        };
        let v4 = BmpFamily::Ipv4;
        let pre_v4 = monitored(v4, BmpView::PrePolicy);

        // With shard workers the IPv4 Adj-RIBs-In are theirs, and so is
        // the noting of what changes in them: each hands what it noted
        // over with its answers, and it is taken into the log here. They
        // are told when that begins — a run of its own each time — and
        // when it ends.
        if let Some(pool) = &self.shards
            && self.shard.bmp_received.is_enabled(v4) != pre_v4
        {
            let run = pre_v4.then(|| self.bmp.received_run_starts());
            pool.broadcast(|| ShardMsg::BmpReceivedV4 { run });
        }
        // The tables that are here — the Loc-RIB and the Adj-RIBs-In —
        // as the task of a VRF does for its own; and the Adj-RIBs-Out.
        self.bmp.watch_ribs(&mut self.shard, &mut self.local_rib);
        self.bmp.watch_sent(&mut self.peers);
    }

    /// Record the Peer Up of every session that is Established now.
    fn bmp_collect_peers(&mut self) {
        for (ident, epoch) in self.bmp.collect_peers(&self.peers) {
            // The shard workers mark what they say of the neighbor with
            // it.
            if let Some(pool) = &self.shards {
                pool.broadcast(|| ShardMsg::BmpPeer { ident, epoch });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A family has one name: the one it is configured under is the one
    /// `show bgp bmp` says it by, for every family a target can be
    /// shown. A name stands for one family, but for `mup`, which is the
    /// two MUP families wherever it is a name. A name the configuration
    /// has for another family is none of them.
    #[test]
    fn a_family_is_shown_by_the_name_it_is_configured_under() {
        let named = |name: &str| {
            let mut args = Args(std::collections::VecDeque::from([
                "c1".to_string(),
                name.to_string(),
            ]));
            target_family(&mut args).map(|(_, families)| families)
        };
        let names = [
            "ipv4",
            "ipv6",
            "label-v4",
            "label-v6",
            "vpnv4",
            "vpnv6",
            "evpn",
            "mup",
            "mup",
            "flowspec-ipv4",
            "flowspec-ipv6",
            "link-state",
        ];
        assert_eq!(names.len(), BmpFamily::ALL.len());
        for (name, family) in names.into_iter().zip(BmpFamily::ALL) {
            let families = named(name).unwrap();
            assert!(families.contains(&family), "{name}");
            assert_eq!(families, family.named_with());
            for other in families {
                assert_eq!(other.as_str(), name);
            }
            assert_eq!(family.as_str(), name);
            assert_eq!(BmpFamily::ALL[family.index()], family);
            assert_eq!(BmpFamily::from_afi_safi(family.afi_safi()), Some(family));
        }
        // One family each, but for the two of `mup`.
        for family in BmpFamily::ALL {
            let twins = matches!(family, BmpFamily::MupV4 | BmpFamily::MupV6);
            assert_eq!(family.named_with().len(), if twins { 2 } else { 1 });
        }
        assert_eq!(
            named("mup"),
            Some(&[BmpFamily::MupV4, BmpFamily::MupV6][..])
        );
        // Route target membership and SR Policy are not reported: what
        // the router keeps of them is no table of routes.
        for name in ["rtcv4", "rtcv6", "sr-policy-v4", "sr-policy-v6"] {
            assert_eq!(named(name), None, "{name}");
        }
    }

    #[test]
    fn remote_needs_address_and_port() {
        let mut config = BmpTargetConfig::default();
        assert_eq!(config.remote(), None);
        config.address = Some("192.0.2.10".parse().unwrap());
        assert_eq!(config.remote(), None);
        config.port = Some(5000);
        assert_eq!(config.remote(), Some("192.0.2.10:5000".parse().unwrap()));
    }

    #[test]
    fn only_the_endpoint_restarts_a_session() {
        let base = BmpTargetConfig {
            address: Some("192.0.2.10".parse().unwrap()),
            port: Some(5000),
            ..Default::default()
        };
        let retry = BmpTargetConfig {
            min_retry: 1,
            max_retry: 2,
            ..base.clone()
        };
        assert!(!base.endpoint_changed(&retry));
        for changed in [
            BmpTargetConfig {
                address: Some("192.0.2.11".parse().unwrap()),
                ..base.clone()
            },
            BmpTargetConfig {
                port: Some(5001),
                ..base.clone()
            },
            BmpTargetConfig {
                source_address: Some("192.0.2.1".parse().unwrap()),
                ..base.clone()
            },
        ] {
            assert!(base.endpoint_changed(&changed), "{changed:?}");
        }
    }

    #[test]
    fn max_retry_is_never_below_min_retry() {
        let config = BmpTargetConfig {
            min_retry: 60,
            max_retry: 10,
            ..Default::default()
        };
        assert_eq!(config.min_retry(), Duration::from_secs(60));
        assert_eq!(config.max_retry(), Duration::from_secs(60));
    }
}
