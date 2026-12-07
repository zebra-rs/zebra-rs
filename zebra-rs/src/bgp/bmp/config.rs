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
use crate::config::{Args, ConfigOp};

use super::target::{SysInfo, TargetHandle};

/// RFC 7854 §3.2 suggests these two.
pub const DEFAULT_MIN_RETRY: u32 = 30;
pub const DEFAULT_MAX_RETRY: u32 = 720;

/// A family whose routes a target can be shown: `afi-safi <name>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BmpFamily {
    /// IPv4 unicast.
    Ipv4,
    /// IPv6 unicast.
    Ipv6,
}

impl BmpFamily {
    pub fn from_afi_safi(afi_safi: AfiSafi) -> Option<Self> {
        match (afi_safi.afi, afi_safi.safi) {
            (Afi::Ip, Safi::Unicast) => Some(BmpFamily::Ipv4),
            (Afi::Ip6, Safi::Unicast) => Some(BmpFamily::Ipv6),
            _ => None,
        }
    }

    pub fn afi_safi(self) -> AfiSafi {
        match self {
            BmpFamily::Ipv4 => AfiSafi::new(Afi::Ip, Safi::Unicast),
            BmpFamily::Ipv6 => AfiSafi::new(Afi::Ip6, Safi::Unicast),
        }
    }

    /// The name the family has in the configuration.
    pub fn as_str(self) -> &'static str {
        match self {
            BmpFamily::Ipv4 => "ipv4",
            BmpFamily::Ipv6 => "ipv6",
        }
    }
}

/// What of one family a target is shown. A flag per RIB; a family with
/// none set is not monitored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BmpViews {
    /// `loc-rib`: the path selected for each prefix (RFC 9069).
    pub loc_rib: bool,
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

    /// The families whose Loc-RIB the target is shown, IPv4 first.
    pub fn loc_rib_families(&self) -> Vec<BmpFamily> {
        self.afi_safi
            .iter()
            .filter(|(_, views)| views.loc_rib)
            .map(|(family, _)| *family)
            .collect()
    }

    /// Whether the target is shown a Loc-RIB at all.
    pub fn has_loc_rib(&self) -> bool {
        self.afi_safi.values().any(|views| views.loc_rib)
    }

    /// Whether a session opened under `self` cannot go on under `new`:
    /// it would run to another station, or show it other RIBs. A station
    /// cannot be told that a RIB it was promised is no longer coming, so
    /// a change to what is monitored starts the session over.
    pub fn session_changed(&self, new: &Self) -> bool {
        self.endpoint_changed(new) || self.loc_rib_families() != new.loc_rib_families()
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

/// The target and the family a callback under `afi-safi <name>` is for.
/// The schema lists the families that can be monitored, so another one
/// does not get this far.
fn target_family(args: &mut Args) -> Option<(String, BmpFamily)> {
    let name = args.string()?;
    let family = BmpFamily::from_afi_safi(args.afi_safi()?)?;
    Some((name, family))
}

/// `… bmp target <name> afi-safi <family>` — the list entry itself.
fn config_target_afi_safi(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let (name, family) = target_family(&mut args)?;
    let set = op.is_set();
    stage(bgp, name, op, |t| {
        if set {
            t.afi_safi.entry(family).or_default();
        } else {
            t.afi_safi.remove(&family);
        }
    })
}

/// `… bmp target <name> afi-safi <family> loc-rib`
fn config_target_loc_rib(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let (name, family) = target_family(&mut args)?;
    let set = op.is_set();
    stage(bgp, name, op, |t| {
        if set {
            t.afi_safi.entry(family).or_default().loc_rib = true;
        } else if let Some(views) = t.afi_safi.get_mut(&family) {
            // The family's own entry may already be gone, deleted whole.
            views.loc_rib = false;
        }
    })
}

impl Bgp {
    pub(crate) fn bmp_callback_build(&mut self) {
        self.callback_add("/router/bgp/bmp/target/afi-safi", config_target_afi_safi);
        self.callback_add(
            "/router/bgp/bmp/target/afi-safi/loc-rib",
            config_target_loc_rib,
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
    /// the others what changed.
    pub(crate) fn apply_bmp_commit_diff(&mut self) {
        if !std::mem::take(&mut self.bmp.dirty) {
            return;
        }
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
            (true, false) => self.bmp.peers.clear(),
            _ => {}
        }

        // The Loc-RIB tables note which prefixes change only while a
        // target is shown them.
        let monitored = |family| {
            self.bmp
                .targets
                .values()
                .any(|t| t.config.loc_rib_families().contains(&family))
        };
        let (v4, v6) = (monitored(BmpFamily::Ipv4), monitored(BmpFamily::Ipv6));
        self.shard.v4.4.set_enabled(v4);
        self.shard.v6.4.set_enabled(v6);
    }

    /// Record the Peer Up of every session that is Established now. A
    /// neighbor on an interface has no address to be listed under, hence
    /// `iter_all`.
    fn bmp_collect_peers(&mut self) {
        for (_, peer) in self.peers.iter_all() {
            if peer.state.is_established()
                && let Some(up) = super::event::peer_up(peer)
            {
                self.bmp.record_peer(peer.ident, up);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
