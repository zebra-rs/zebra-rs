//! Local unicast imports. The global task is the only writer to destination
//! inboxes. A source sends its snapshot and subsequent changes on one FIFO.
//! A new source task or a restarted feed gets a fresh generation.
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use ipnet::IpNet;

use super::inst::{BgpVrf, BgpVrfInbox};
use super::msg::{BgpGlobalMsg, BgpVrfMsg};
use super::policy::{PolicyRoute, VrfPolicyDir, VrfPolicyTable, VrfPolicyUse};
use crate::bgp::inst::Bgp;
use crate::bgp::route::{BgpRib, BgpRibType, LocalRibTable, ORIGINATED_PEER, same_candidate};
use crate::rib::nht::ResolvedNexthop;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Family {
    V4,
    V6,
}

impl Family {
    fn of(prefix: IpNet) -> Self {
        match prefix {
            IpNet::V4(_) => Self::V4,
            IpNet::V6(_) => Self::V6,
        }
    }

    fn table(self) -> VrfPolicyTable {
        match self {
            Self::V4 => VrfPolicyTable::Ipv4,
            Self::V6 => VrfPolicyTable::Ipv6,
        }
    }
}

/// The original winner and its forwarding reference, shared by subscribers.
/// A local candidate is never itself a source, so these cannot form a chain.
#[derive(Debug)]
pub struct LocalPath {
    pub source: String,
    pub table_id: u32,
    pub generation: u64,
    pub revision: u64,
    pub winner: BgpRib,
    pub transport: Vec<ResolvedNexthop>,
}

/// Installation belongs to one destination and one immutable publication.
/// Replacing the publication always starts with a fresh pending candidate.
#[derive(Debug)]
pub struct LocalCandidate {
    pub path: Arc<LocalPath>,
    pub installed: bool,
}

impl LocalPath {
    fn unchanged(&self, next: &Self) -> bool {
        let (a, b) = (&self.winner, &next.winner);
        same_candidate(a, b)
            && a.learned_from_ibgp() == b.learned_from_ibgp()
            && a.vxlan_vtep == b.vxlan_vtep
            && a.tag == b.tag
            && a.rpki == b.rpki
            && a.igp_metric == b.igp_metric
            && a.router_id == b.router_id
            && a.peer_addr == b.peer_addr
            && a.local_id == b.local_id
            && a.weight == b.weight
            && self.transport == next.transport
    }
}

#[derive(Debug)]
pub struct Publication {
    source: String,
    generation: u64,
    revision: u64,
    prefix: IpNet,
    pub(in crate::bgp) path: Option<Arc<LocalPath>>,
}

struct Feed {
    generation: u64,
    revision: u64,
    publisher: BgpVrfInbox,
    subscribers: BTreeMap<String, BgpVrfInbox>,
    // Keep the unfiltered paths, including those every policy denied.
    paths: BTreeMap<IpNet, Arc<LocalPath>>,
}

impl Feed {
    fn replay(&self, destination: &BgpVrfInbox) {
        for (&prefix, path) in &self.paths {
            let _ = destination.send(BgpVrfMsg::LocalImport {
                source: path.source.clone(),
                prefix,
                path: Some(path.clone()),
            });
        }
    }

    fn clear(&self, destination: &BgpVrfInbox) {
        for (&prefix, path) in &self.paths {
            let _ = destination.send(BgpVrfMsg::LocalImport {
                source: path.source.clone(),
                prefix,
                path: None,
            });
        }
    }
}

#[derive(Default)]
pub struct LocalImports {
    generation: u64,
    feeds: BTreeMap<(String, Family), Feed>,
}

impl Bgp {
    /// Reconcile bindings at commit and whenever a task is replaced outside
    /// a commit. Channel identity distinguishes successive tasks of one name.
    pub(in crate::bgp) fn reconcile_local_imports(&mut self) {
        let mut wanted = BTreeMap::<_, BTreeMap<_, _>>::new();
        let active = |name: &str| {
            self.rib_known_vrfs.get(name).filter(|v| !v.going)?;
            self.vrf_registry.get(name).map(|h| &h.inbox)
        };
        for (name, cfg) in &self.vrfs {
            let Some(dest) = active(name) else { continue };
            for (family, sources) in [
                (
                    Family::V4,
                    cfg.ipv4_unicast.as_ref().map(|af| &af.import_vrfs),
                ),
                (
                    Family::V6,
                    cfg.ipv6_unicast.as_ref().map(|af| &af.import_vrfs),
                ),
            ] {
                for source in sources.into_iter().flatten() {
                    if source != name && active(source).is_some() {
                        wanted
                            .entry((source.clone(), family))
                            .or_default()
                            .insert(name.clone(), dest.clone());
                    }
                }
            }
        }
        let local = &mut self.local_imports;
        local.feeds.retain(|key, feed| {
            let keep = wanted.contains_key(key)
                && active(&key.0).is_some_and(|tx| tx.same_channel(&feed.publisher));
            for (name, dest) in &feed.subscribers {
                // A departing or replaced task drops its entire table.
                // Never put per-prefix withdrawals in its shutdown queue.
                if (!keep || !wanted[key].contains_key(name))
                    && active(name).is_some_and(|current| current.same_channel(dest))
                {
                    feed.clear(dest);
                }
            }
            if !keep {
                let _ = feed.publisher.send(BgpVrfMsg::LocalWatch {
                    family: key.1,
                    generation: None,
                });
            }
            keep
        });
        for (key, subscribers) in wanted {
            if let Some(feed) = local.feeds.get_mut(&key) {
                for (name, dest) in &subscribers {
                    if !feed
                        .subscribers
                        .get(name)
                        .is_some_and(|old| old.same_channel(dest))
                    {
                        feed.replay(dest);
                    }
                }
                feed.subscribers = subscribers;
            } else {
                local.generation += 1;
                let generation = local.generation;
                let publisher = self.vrf_registry[&key.0].inbox.clone();
                let _ = publisher.send(BgpVrfMsg::LocalWatch {
                    family: key.1,
                    generation: Some(generation),
                });
                local.feeds.insert(
                    key,
                    Feed {
                        generation,
                        revision: 0,
                        publisher,
                        subscribers,
                        paths: BTreeMap::new(),
                    },
                );
            }
        }
    }
}

impl LocalImports {
    pub(in crate::bgp) fn publish(&mut self, update: Publication) {
        let Publication {
            source,
            generation,
            revision,
            prefix,
            path,
        } = update;
        let Some(feed) = self.feeds.get_mut(&(source.clone(), Family::of(prefix))) else {
            return;
        };
        if generation != feed.generation || revision <= feed.revision {
            return;
        }
        feed.revision = revision;
        match &path {
            Some(next) => {
                if feed
                    .paths
                    .get(&prefix)
                    .is_some_and(|old| old.unchanged(next))
                {
                    return;
                }
                feed.paths.insert(prefix, next.clone());
            }
            None => {
                if feed.paths.remove(&prefix).is_none() {
                    return;
                }
            }
        }
        for dest in feed.subscribers.values() {
            let _ = dest.send(BgpVrfMsg::LocalImport {
                source: source.clone(),
                prefix,
                path: path.clone(),
            });
        }
    }

    pub(in crate::bgp) fn replay(&self, destination: &str, table: VrfPolicyTable) {
        for ((_, family), feed) in &self.feeds {
            if family.table() == table
                && let Some(dest) = feed.subscribers.get(destination)
            {
                feed.replay(dest);
            }
        }
    }
}

type ReceivedAlternates = BTreeMap<u32, (BgpRib, Vec<ResolvedNexthop>)>;

#[derive(Default)]
pub struct LocalState {
    watches: BTreeMap<Family, u64>,
    revision: u64,
    // A locally originated VPN row uses the same RD slot as a received
    // replacement. Track provenance per prefix, never infer it from the RD.
    pub(super) siblings: BTreeSet<(IpNet, u32)>,
    /// Received VPN paths hidden by a sibling with the same RD. Only
    /// publication sees these rows, never the FIB or peer export paths.
    pub(super) alternates: BTreeMap<IpNet, ReceivedAlternates>,
    pub(super) sources: BTreeMap<String, u32>,
}

impl LocalState {
    /// Rank independently of the installed winner. A VRF preferring a
    /// sibling or explicit import must keep publishing its own alternatives.
    fn publication<P: prefix_trie::Prefix + Copy + Into<IpNet>>(
        &self,
        table: &LocalRibTable<P>,
        prefix: P,
    ) -> Option<BgpRib> {
        let cands = table.candidates(prefix);
        let eligible = |row: &BgpRib| {
            row.nexthop_reachable
                && row.local_import.is_none()
                && !(row.vrf_imported && self.siblings.contains(&(prefix.into(), row.remote_id)))
        };
        if let Some(alternates) = self.alternates.get(&prefix.into()) {
            // A received copy occupies a separate publication slot. Keep
            // the sibling itself out of the MED comparison.
            let mut rows: Vec<_> = cands
                .iter()
                .filter(|r| eligible(r))
                .chain(alternates.values().map(|(row, _)| row))
                .cloned()
                .collect();
            let (index, _) = LocalRibTable::<P>::best_candidate_with(&rows, table.med_policy());
            return Some(rows.swap_remove(index));
        }
        match cands {
            [] => None,
            [only] => eligible(only).then_some(only),
            _ => LocalRibTable::<P>::best_matching(cands, table.med_policy(), eligible)
                .map(|(index, _)| &cands[index]),
        }
        .cloned()
    }
}

impl BgpVrf {
    pub(super) fn local_watch(&mut self, family: Family, generation: Option<u64>) {
        let on = generation.is_some();
        match family {
            Family::V4 => self.shard.v4.6.set_enabled(on),
            Family::V6 => self.shard.v6.6.set_enabled(on),
        }
        let Some(generation) = generation else {
            self.local.watches.remove(&family);
            return;
        };
        self.local.watches.insert(family, generation);
        for &prefix in self.local.alternates.keys() {
            match (family, prefix) {
                (Family::V4, IpNet::V4(p)) => self.shard.v4.6.record(p),
                (Family::V6, IpNet::V6(p)) => self.shard.v6.6.record(p),
                _ => {}
            }
        }
        match family {
            Family::V4 => {
                for (p, _) in self.shard.v4.0.iter() {
                    self.shard.v4.6.record(p);
                }
            }
            Family::V6 => {
                for (p, _) in self.shard.v6.0.iter() {
                    self.shard.v6.6.record(p);
                }
            }
        }
    }

    pub(in crate::bgp) fn publish_local_changes(&mut self) {
        if self.local.watches.is_empty() {
            return;
        }
        let changed = self
            .shard
            .v4
            .6
            .take()
            .into_iter()
            .map(IpNet::V4)
            .chain(self.shard.v6.6.take().into_iter().map(IpNet::V6))
            .collect::<BTreeSet<_>>();
        for prefix in changed {
            let generation = self.local.watches[&Family::of(prefix)];
            self.local.revision += 1;
            let revision = self.local.revision;
            let winner = match prefix {
                IpNet::V4(p) => self.local.publication(&self.shard.v4, p),
                IpNet::V6(p) => self.local.publication(&self.shard.v6, p),
            };
            let path = winner.map(|winner| {
                let transport = if winner.vrf_imported {
                    self.local
                        .alternates
                        .get(&prefix)
                        .and_then(|rows| rows.get(&winner.remote_id))
                        .map(|(_, transport)| transport)
                        .or_else(|| match prefix {
                            IpNet::V4(p) => self.import_transport_v4.get(&(p, winner.remote_id)),
                            IpNet::V6(p) => self.import_transport_v6.get(&(p, winner.remote_id)),
                        })
                } else {
                    None
                };
                Arc::new(LocalPath {
                    source: self.name.clone(),
                    generation,
                    revision,
                    table_id: self.ctx.vrf_id(),
                    winner,
                    transport: transport.cloned().unwrap_or_default(),
                })
            });
            let _ = self.global_tx.send(BgpGlobalMsg::Local(Publication {
                source: self.name.clone(),
                generation,
                revision,
                prefix,
                path,
            }));
        }
    }

    pub(super) fn local_import(
        &mut self,
        source: String,
        prefix: IpNet,
        path: Option<Arc<LocalPath>>,
    ) {
        if source == self.name {
            return;
        }
        let at = VrfPolicyUse::new(Family::of(prefix).table(), VrfPolicyDir::Import);
        let candidate = path.and_then(|path| {
            let winner = &path.winner;
            if path.source != source || winner.local_import.is_some() {
                return None;
            }
            let decision = self.policies.apply(
                at,
                prefix,
                PolicyRoute {
                    source_vrf: Some(&source),
                    attr: (*winner.attr).clone(),
                    weight: 0,
                    tag: winner.tag,
                    rpki: winner.rpki,
                },
            )?;
            // Independent of RD allocation, even for sources sharing an RD.
            let next = super::inst::LOCAL_ID_BASE + self.local.sources.len() as u32;
            let id = *self.local.sources.entry(source.clone()).or_insert(next);
            let mut attr = decision.attr;
            attr.nexthop = None;
            let mut rib = BgpRib::new_arc(
                ORIGINATED_PEER,
                self.router_id,
                BgpRibType::Originated,
                id,
                decision.weight,
                self.shard.intern(attr),
                None,
                None,
                winner.stale,
            );
            rib.tag = decision.tag;
            rib.rpki = winner.rpki;
            rib.vrf_imported = true;
            // A local import has no usable forwarding action until the
            // destination can install the source's resolved next hop.
            rib.nexthop_reachable = false;
            rib.local_import = Some(Arc::new(LocalCandidate {
                path,
                installed: false,
            }));
            Some(rib)
        });
        let Some(&id) = self.local.sources.get(&source) else {
            return;
        };
        let reselect = match prefix {
            IpNet::V4(p) => self.shard.v4.set_local_import(p, id, candidate),
            IpNet::V6(p) => self.shard.v6.set_local_import(p, id, candidate),
        };
        if reselect {
            self.reselect_unicast(prefix, BTreeSet::new());
        }
    }
}

#[cfg(test)]
#[path = "tests/local.rs"]
mod tests;
