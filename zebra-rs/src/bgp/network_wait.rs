//! The prefixes of `router bgp afi-safi <name> network`, and `wait-for`:
//! a network that is announced only while this router has the routes of
//! another family.
//!
//! A router that comes back announces its networks as its sessions come up,
//! before it has received the routes it needs to forward what they attract.
//! A gateway between a fabric and an SRv6 core drops the core's traffic
//! until the fabric's EVPN routes have arrived, while another gateway with
//! the same locator could have carried it. `network <locator> wait-for evpn`
//! holds the locator back until then.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::time::{Duration, Instant};

use bgp_packet::{Afi, AfiSafi, Safi};
use ipnet::IpNet;
use serde::Serialize;

use crate::config::{Args, ConfigOp};

use super::inst::{Bgp, Message};
use super::peer::Peer;

/// A session that has sent no End-of-RIB counts as one that has delivered
/// its routes after this long: a speaker need not send the marker (RFC 4724).
pub const WITHOUT_END_OF_RIB: Duration = Duration::from_secs(30);

type Key = (AfiSafi, IpNet);

#[derive(Debug, Default)]
pub struct Networks {
    /// Every `network` configured, and the family it waits for.
    pub(super) configured: BTreeMap<Key, Option<AfiSafi>>,
    /// Those originated now.
    announced: BTreeSet<Key>,
    /// When the wake-up for a session without End-of-RIB is due.
    pub(super) wake: Option<Instant>,
}

impl Networks {
    /// Whether a network waits for a family: without one, no event of a
    /// session is of interest here.
    pub fn any_waits(&self) -> bool {
        self.configured.values().any(Option::is_some)
    }
}

/// Whether the routes of a family are here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Readiness {
    /// A session has delivered its initial routes.
    Ready,
    /// A session is up and has not; without End-of-RIB it counts from then.
    Receiving(Instant),
    /// No session with the family is up.
    NoSession,
}

/// The readiness of one session, `None` where it is not up or is without
/// the family.
fn peer_readiness(peer: &Peer, family: AfiSafi, now: Instant) -> Option<Readiness> {
    if !peer.state.is_established() || !peer.is_afi_safi(family.afi, family.safi) {
        return None;
    }
    if peer.eor_received.contains(&family) {
        return Some(Readiness::Ready);
    }
    let due = peer.instant.unwrap_or(now) + WITHOUT_END_OF_RIB;
    Some(if due <= now {
        Readiness::Ready
    } else {
        Readiness::Receiving(due)
    })
}

/// One session that has delivered its routes is enough: to wait for all
/// would hold the network back for as long as one neighbor is down.
fn readiness(bgp: &Bgp, family: AfiSafi, now: Instant) -> Readiness {
    let mut result = Readiness::NoSession;
    for (_, peer) in bgp.peers.iter_all() {
        result = match (peer_readiness(peer, family, now), result) {
            (Some(Readiness::Ready), _) => return Readiness::Ready,
            (Some(Readiness::Receiving(a)), Readiness::Receiving(b)) => {
                Readiness::Receiving(a.min(b))
            }
            (Some(other), _) => other,
            (None, held) => held,
        };
    }
    result
}

/// The families `wait-for` takes, by their names in the schema.
fn wait_family(name: &str) -> Option<AfiSafi> {
    match name {
        "evpn" => Some(AfiSafi::new(Afi::L2vpn, Safi::Evpn)),
        "vpnv4" => Some(AfiSafi::new(Afi::Ip, Safi::MplsVpn)),
        "vpnv6" => Some(AfiSafi::new(Afi::Ip6, Safi::MplsVpn)),
        _ => None,
    }
}

fn wait_family_name(family: AfiSafi) -> &'static str {
    match (family.afi, family.safi) {
        (Afi::Ip, _) => "vpnv4",
        (Afi::Ip6, _) => "vpnv6",
        _ => "evpn",
    }
}

fn network_family_name(family: AfiSafi) -> &'static str {
    match (family.afi, family.safi) {
        (Afi::Ip, Safi::MplsLabel) => "label-v4",
        (Afi::Ip6, Safi::MplsLabel) => "label-v6",
        (Afi::Ip6, _) => "ipv6",
        _ => "ipv4",
    }
}

/// The family and the prefix of a `network` statement. The key is a union of
/// ipv4-prefix and ipv6-prefix: one that is not of the family is refused.
fn network_key(args: &mut Args) -> Option<Key> {
    let family: AfiSafi = args.afi_safi()?;
    let prefix = match (family.afi, family.safi) {
        (Afi::Ip, Safi::Unicast | Safi::MplsLabel) => IpNet::V4(args.v4net()?),
        (Afi::Ip6, Safi::Unicast | Safi::MplsLabel) => IpNet::V6(args.v6net()?),
        _ => return None,
    };
    Some((family, prefix))
}

/// `router bgp afi-safi <name> network <prefix>`. A network and its `wait-for`
/// are two statements of one commit: they take effect at its end, so that the
/// network is not announced between them.
pub(super) fn config_network(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let key = network_key(&mut args)?;
    if op.is_set() {
        bgp.networks.configured.entry(key).or_default();
    } else {
        bgp.networks.configured.remove(&key);
    }
    Some(())
}

/// `router bgp afi-safi <name> network <prefix> wait-for <family>`
pub(super) fn config_network_wait_for(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let key = network_key(&mut args)?;
    if op.is_set() {
        let family = wait_family(&args.string()?)?;
        bgp.networks.configured.insert(key, Some(family));
    } else if let Some(wait) = bgp.networks.configured.get_mut(&key) {
        *wait = None;
    }
    Some(())
}

impl Bgp {
    /// Announce the networks that are due and withdraw those that are not: at
    /// the end of a commit, and when a session that may count comes or goes.
    pub(super) fn networks_reconcile(&mut self) {
        let now = Instant::now();
        let families: BTreeSet<AfiSafi> = self
            .networks
            .configured
            .values()
            .flatten()
            .copied()
            .collect();
        let ready: BTreeMap<AfiSafi, Readiness> = families
            .into_iter()
            .map(|family| (family, readiness(self, family, now)))
            .collect();

        let due: BTreeSet<Key> = self
            .networks
            .configured
            .iter()
            .filter(|(_, wait)| wait.is_none_or(|f| ready[&f] == Readiness::Ready))
            .map(|(key, _)| *key)
            .collect();
        let withdraw: Vec<Key> = self.networks.announced.difference(&due).copied().collect();
        let announce: Vec<Key> = due.difference(&self.networks.announced).copied().collect();
        self.networks.announced = due;

        for key in withdraw {
            self.network_log(key, "withdrawn");
            self.network_originate(key, false);
        }
        for key in announce {
            self.network_log(key, "announced");
            self.network_originate(key, true);
        }

        let wake = ready
            .values()
            .filter_map(|r| match r {
                Readiness::Receiving(due) => Some(*due),
                _ => None,
            })
            .min();
        self.networks_wake_at(wake);
    }

    /// Without `wait-for` it is the configuration that says so.
    fn network_log(&self, key: Key, what: &str) {
        if let Some(Some(family)) = self.networks.configured.get(&key) {
            tracing::info!(
                proto = "bgp",
                category = "network",
                prefix = %key.1,
                wait_for = wait_family_name(*family),
                "bgp: network {what}",
            );
        }
    }

    fn network_originate(&mut self, (family, prefix): Key, announce: bool) {
        let labeled = family.safi == Safi::MplsLabel;
        match (prefix, labeled, announce) {
            (IpNet::V4(p), false, true) => self.route_add(p),
            (IpNet::V4(p), false, false) => self.route_del(p),
            (IpNet::V4(p), true, true) => self.route_add_label_v4(p),
            (IpNet::V4(p), true, false) => self.route_del_label_v4(p),
            (IpNet::V6(p), false, true) => self.route_add_v6(p),
            (IpNet::V6(p), false, false) => self.route_del_v6(p),
            (IpNet::V6(p), true, true) => self.route_add_label_v6(p),
            (IpNet::V6(p), true, false) => self.route_del_label_v6(p),
        }
    }

    /// Look again at `due`, unless a wake-up comes by then already.
    fn networks_wake_at(&mut self, due: Option<Instant>) {
        let Some(due) = due else {
            self.networks.wake = None;
            return;
        };
        if self.networks.wake.is_some_and(|wake| wake <= due) {
            return;
        }
        self.networks.wake = Some(due);
        // A unit test may have no runtime.
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let tx = self.tx.clone();
            handle.spawn(async move {
                tokio::time::sleep_until(tokio::time::Instant::from_std(due)).await;
                let _ = tx.send(Message::NetworksWake { due }).await;
            });
        }
    }

    /// The wake-up of [`Self::networks_wake_at`]; one that is not the last
    /// asked for is ignored. The end of an open commit looks again itself.
    pub(super) fn networks_wake(&mut self, due: Instant) {
        if self.networks.wake == Some(due) {
            self.networks.wake = None;
            if !self.commit_open {
                self.networks_reconcile();
            }
        }
    }
}

#[derive(Debug, Serialize, PartialEq, Eq)]
struct NetworkJson {
    afi_safi: &'static str,
    prefix: String,
    announced: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    wait_for: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

/// `show bgp network`
pub(super) fn show_bgp_network(
    bgp: &Bgp,
    _args: Args,
    json: bool,
) -> Result<String, std::fmt::Error> {
    let now = Instant::now();
    let rows: Vec<NetworkJson> = bgp
        .networks
        .configured
        .iter()
        .map(|(key, wait)| {
            let announced = bgp.networks.announced.contains(key);
            let reason =
                wait.filter(|_| !announced)
                    .map(|family| match readiness(bgp, family, now) {
                        Readiness::NoSession => {
                            format!("no {} session is up", wait_family_name(family))
                        }
                        _ => format!(
                            "waiting for the {} routes (End-of-RIB)",
                            wait_family_name(family)
                        ),
                    });
            NetworkJson {
                afi_safi: network_family_name(key.0),
                prefix: key.1.to_string(),
                announced,
                wait_for: wait.map(wait_family_name),
                reason,
            }
        })
        .collect();
    if json {
        return Ok(serde_json::to_string_pretty(&rows)
            .unwrap_or_else(|e| format!("{{\"error\": \"{e}\"}}")));
    }
    let mut out = String::new();
    if rows.is_empty() {
        return Ok(out);
    }
    writeln!(
        out,
        "{:<9} {:<43} {:<9} State",
        "Family", "Network", "Wait for"
    )?;
    for row in rows {
        let state = match row.reason {
            Some(reason) => format!("withheld: {reason}"),
            None if row.announced => "announced".to_string(),
            None => "withheld".to_string(),
        };
        writeln!(
            out,
            "{:<9} {:<43} {:<9} {state}",
            row.afi_safi,
            row.prefix,
            row.wait_for.unwrap_or("-"),
        )?;
    }
    Ok(out)
}
