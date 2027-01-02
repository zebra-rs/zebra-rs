//! The VRFs follow the VPN routes of the global instance: what each VRF
//! is told when one changes, whatever changed it — a path received,
//! withdrawn or exported by a VRF, or the next hop of one.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::net::IpAddr;

use bgp_packet::RouteDistinguisher;
use ipnet::{IpNet, Ipv4Net};

use super::inst::VrfImportDispatcher;
use super::msg::{BgpVrfMsg, ImportOrigin, ImportSource, ReceivedVpn};
use crate::bgp::inst::{import_targets, import_targets_v6, local_leak_label};
use crate::bgp::nht::{NexthopCache, nht_target, nht_tracked_target};
use crate::bgp::route::{BgpRib, LocalRibTable, MedPolicy, pinned_vpn_transport};
use crate::rib::nht::ResolvedNexthop;

/// A change of the VPN route `(rd, prefix)`, as it is after it.
pub struct VpnRouteChange<'a> {
    pub rd: RouteDistinguisher,
    pub source: ImportSource,
    pub prefix: IpNet,
    /// The best path, if there is one. A Type-5 route has one without a next
    /// hop that resolves too, for the peers.
    pub winner: Option<&'a BgpRib>,
    /// All paths there are, the best one too.
    pub candidates: &'a [BgpRib],
    /// The paths replaced or removed.
    pub gone: &'a [BgpRib],
    /// The VRF whose export this is. It is told nothing: it has the route
    /// itself, and an Inter-AS Option AB one would export it again.
    pub exporter: Option<&'a str>,
}

/// The service label and the resolved transport a VRF forwards by when it
/// imports `path`: those of that path, whichever path or next hop changed.
///
/// A route a local VRF exported has no transport, and no label but the one
/// its transposed SID needs ([`local_leak_label`]). A path pinned to its
/// link has its neighbor there, and any other what its next hop resolves
/// to: nothing while it does not, or without a `cache`.
pub fn vpn_import_transport<'a>(
    cache: Option<&'a NexthopCache>,
    path: &BgpRib,
) -> (u32, Cow<'a, [ResolvedNexthop]>) {
    if path.is_originated() {
        return (local_leak_label(&path.attr, path.label), Cow::Borrowed(&[]));
    }
    let label = path.label.map(|l| l.label).unwrap_or(0);
    if let Some(pinned) = pinned_vpn_transport(path) {
        return (label, Cow::Owned(vec![pinned]));
    }
    let transport = match (cache, nht_target(&path.attr)) {
        (Some(cache), Some(nh)) => cache.transport_for(0, nh),
        _ => &[],
    };
    (label, Cow::Borrowed(transport))
}

/// Whether what `nh` resolves to can matter to a VRF while the best path
/// stays the same: it is the next hop of that path, or the best path is a
/// VRF's own, and the VRF has another one to fall back to.
pub fn vpn_import_uses(winner: Option<&BgpRib>, nh: IpAddr) -> bool {
    winner.is_some_and(|path| path.is_originated() || nht_tracked_target(path) == Some(nh))
}

/// The best of the paths that were received and can be used.
pub(in crate::bgp) fn best_received(candidates: &[BgpRib]) -> Option<&BgpRib> {
    received_index(candidates, MedPolicy::current()).map(|index| &candidates[index])
}

fn received_index(candidates: &[BgpRib], med: MedPolicy) -> Option<usize> {
    // The comparison does not look at the prefix.
    LocalRibTable::<Ipv4Net>::best_matching(candidates, med, |path| {
        !path.is_originated() && path.nexthop_reachable
    })
    .map(|(index, _)| index)
}

/// Return the unchanged local winner for VRF dispatch only when the
/// received path behind it moved. VPN peers still have the same route, but
/// those that are not sent the winner ([`LocalRibTable::beside_changes`]).
pub(in crate::bgp) fn changed_alternate<P: prefix_trie::Prefix + Copy>(
    table: &LocalRibTable<P>,
    prefix: P,
    previous: MedPolicy,
    current: MedPolicy,
) -> Option<&BgpRib> {
    let winner = table.1.get(&prefix)?;
    received_changes(winner, table.candidates(prefix), previous, current).then_some(winner)
}

/// Whether the local route `winner` is the best one, and the MED policy moves
/// the best received one of `paths`.
pub(in crate::bgp) fn received_changes(
    winner: &BgpRib,
    paths: &[BgpRib],
    previous: MedPolicy,
    current: MedPolicy,
) -> bool {
    winner.is_originated()
        && paths.len() > 2
        && previous != current
        && received_index(paths, previous) != received_index(paths, current)
}

impl ImportOrigin {
    /// Match the received path independently of the sibling's RTs.
    /// Only one-hop publication may use this alternative.
    pub(in crate::bgp) fn sibling(
        cache: Option<&NexthopCache>,
        known: &crate::bgp::inst::RibKnownVrf,
        prefix: IpNet,
        received: Option<&BgpRib>,
    ) -> Self {
        let afi = match prefix {
            IpNet::V4(_) => bgp_packet::Afi::Ip,
            IpNet::V6(_) => bgp_packet::Afi::Ip6,
        };
        let received = received.filter(|path| {
            !known
                .import_rts(afi, ImportSource::Vpn)
                .is_disjoint(&crate::bgp::inst::route_rts_from_ecom(&path.attr.ecom))
        });
        Self::Sibling(received.map(|path| {
            let (label, transport) = vpn_import_transport(cache, path);
            Box::new(ReceivedVpn {
                via_ibgp: path.learned_from_ibgp(),
                attr: (*path.attr).clone(),
                label,
                transport: transport.into_owned(),
            })
        }))
    }
}

/// The path a VRF imports of a VPN route, before its route-targets are
/// looked at. It is the best one, `winner`, or for one the VRF does not
/// import (`own`: a route of its own, or a Type-5 this PE originated) the
/// best one received, which [`VrfImportDispatcher::follow`] sends it too.
///
/// This and `follow` have to agree: a route the VRF was sent, and that is
/// left out here, would stay in the VRF when its policy denies it.
pub fn vpn_import_path<'a>(
    winner: &'a BgpRib,
    own: bool,
    candidates: &[BgpRib],
) -> Option<Cow<'a, BgpRib>> {
    if own {
        return best_received(candidates).cloned().map(Cow::Owned);
    }
    winner.nexthop_reachable.then_some(Cow::Borrowed(winner))
}

impl VrfImportDispatcher<'_> {
    /// Tell the VRFs of `change`. Those that import the best path are sent
    /// it, with its own label and transport. Those that match only another
    /// path, which may have been the best one before, are told to drop the
    /// route; a VRF that does not have it ignores that.
    ///
    /// A path whose next hop does not resolve is imported by none.
    ///
    /// A VRF never imports its own route. When that is the best path, the
    /// VRF is sent the best one received under its RD, which it falls back
    /// to when its own goes. EVPN Type-5 routes of a local VRF are imported
    /// by none: the VPNv4 or VPNv6 route is.
    pub fn follow(&self, cache: Option<&NexthopCache>, change: &VpnRouteChange) {
        let mut received = None;
        let mut winner = change.winner.filter(|path| path.nexthop_reachable);
        let mut owner = None;
        if winner.is_some_and(|path| path.is_originated()) {
            received = best_received(change.candidates);
            if change.source == ImportSource::Evpn {
                winner = received;
            } else {
                owner = self
                    .vrf_registry
                    .iter()
                    .find(|(_, handle)| handle.rd == Some(change.rd))
                    .map(|(name, _)| name.as_str())
                    .filter(|name| Some(*name) != change.exporter);
            }
        }

        let mut left = BTreeSet::new();
        for path in change.gone.iter().chain(change.candidates) {
            // The usual case, which costs no look-up: the route-targets of
            // the best path. Only the owner may lose the route by them.
            if winner.is_none_or(|winner| winner.attr.ecom != path.attr.ecom) {
                left.extend(self.targets(change, path));
            } else if let Some(owner) = owner
                && !path.is_originated()
            {
                left.insert(owner.to_string());
            }
        }
        if let Some(winner) = winner {
            for name in self.targets(change, winner) {
                if Some(name.as_str()) != owner {
                    left.remove(&name);
                    self.send_import(cache, change, &name, winner, received);
                }
            }
        }
        if let Some(owner) = owner
            && let Some(path) = received
            && self.targets(change, path).iter().any(|name| name == owner)
        {
            left.remove(owner);
            self.send_import(cache, change, owner, path, None);
        }
        for name in left {
            // A received path with different RTs can match even when the
            // winning sibling does not. The owner was handled above.
            if winner.is_some_and(BgpRib::is_originated)
                && Some(name.as_str()) != owner
                && let Some(known) = self.rib_known_vrfs.get(&name)
                && let ImportOrigin::Sibling(Some(received)) =
                    ImportOrigin::sibling(cache, known, change.prefix, received)
            {
                if let Some(handle) = self.vrf_registry.get(&name) {
                    let _ = handle.inbox.send(BgpVrfMsg::PublicationOnly {
                        rd: change.rd,
                        prefix: change.prefix,
                        received,
                    });
                }
            } else {
                self.send_withdraw(change, &name);
            }
        }
    }

    /// The VRFs that import `path` by its route-targets.
    fn targets(&self, change: &VpnRouteChange, path: &BgpRib) -> Vec<String> {
        let matching = match change.prefix {
            IpNet::V4(_) => import_targets,
            IpNet::V6(_) => import_targets_v6,
        };
        matching(
            self.rib_known_vrfs,
            change.source,
            &path.attr.ecom,
            change.exporter,
        )
    }

    fn send_import(
        &self,
        cache: Option<&NexthopCache>,
        change: &VpnRouteChange,
        name: &str,
        path: &BgpRib,
        received: Option<&BgpRib>,
    ) {
        let Some(handle) = self.vrf_registry.get(name) else {
            return;
        };
        let (rd, source) = (change.rd, change.source);
        let origin = if path.is_originated() {
            ImportOrigin::sibling(cache, &self.rib_known_vrfs[name], change.prefix, received)
        } else {
            ImportOrigin::Received
        };
        let attr = (*path.attr).clone();
        let (label, transport) = vpn_import_transport(cache, path);
        let transport = transport.into_owned();
        let via_ibgp = path.learned_from_ibgp();
        let _ = handle.inbox.send(match change.prefix {
            IpNet::V4(prefix) => BgpVrfMsg::ImportV4 {
                origin,
                rd,
                source,
                prefix,
                attr,
                label,
                transport,
                via_ibgp,
            },
            IpNet::V6(prefix) => BgpVrfMsg::ImportV6 {
                origin,
                rd,
                source,
                prefix,
                attr,
                label,
                transport,
                via_ibgp,
            },
        });
    }

    fn send_withdraw(&self, change: &VpnRouteChange, name: &str) {
        let Some(handle) = self.vrf_registry.get(name) else {
            return;
        };
        let (rd, source) = (change.rd, change.source);
        let _ = handle.inbox.send(match change.prefix {
            IpNet::V4(prefix) => BgpVrfMsg::WithdrawImport { rd, source, prefix },
            IpNet::V6(prefix) => BgpVrfMsg::WithdrawImportV6 { rd, source, prefix },
        });
    }
}
