//! The import and export policies of a VRF.
//!
//! `router bgp vrf <name> afi-safi {ipv4|ipv6} policy {import|export}` is
//! for the VPNv4 / VPNv6 routes and `afi-safi evpn policy {import|export}`
//! for the EVPN Type-5 ones, IPv4 and IPv6 alike. Neither stands in for the other.
//!
//! The VRF's task holds the policies and applies them: to a route as it is
//! imported, before it is a path of the VRF, and to a route as it is
//! exported, before the default instance adds the export route targets and
//! the encapsulation. A name that is bound and has no policy denies
//! everything, as for a neighbor.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use bgp_packet::BgpAttr;
use ipnet::IpNet;

use super::super::route::{PolicyDecision, policy_list_apply_where};
use super::msg::ImportSource;
use crate::policy::{EvpnRouteType, PolicyEntry, PolicyList, PolicyType};
use crate::rpki::Validity;

/// The routes a policy of a VRF is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum VrfPolicyTable {
    /// The VPNv4 routes.
    Ipv4,
    /// The VPNv6 routes.
    Ipv6,
    /// The EVPN Type-5 routes of both families.
    Evpn,
}

impl VrfPolicyTable {
    /// The table a route to `prefix` is in on the side of `source`.
    pub fn of(prefix: IpNet, source: ImportSource) -> Self {
        match (source, prefix) {
            (ImportSource::Evpn, _) => Self::Evpn,
            (ImportSource::Vpn, IpNet::V4(_)) => Self::Ipv4,
            (ImportSource::Vpn, IpNet::V6(_)) => Self::Ipv6,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum VrfPolicyDir {
    Import,
    Export,
}

/// One of the six places a policy can be bound to in a VRF.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct VrfPolicyUse {
    pub table: VrfPolicyTable,
    pub dir: VrfPolicyDir,
}

impl VrfPolicyUse {
    pub fn new(table: VrfPolicyTable, dir: VrfPolicyDir) -> Self {
        Self { table, dir }
    }

    /// The `(ident, policy_type)` of the watch on the policy's name.
    pub fn watch(self) -> (usize, PolicyType) {
        let policy_type = match self.dir {
            VrfPolicyDir::Import => PolicyType::VrfImport,
            VrfPolicyDir::Export => PolicyType::VrfExport,
        };
        (self.table as usize, policy_type)
    }

    /// Inverse of [`Self::watch`]. `None` for the watch of something else.
    pub fn of_watch(ident: usize, policy_type: PolicyType) -> Option<Self> {
        let dir = match policy_type {
            PolicyType::VrfImport => VrfPolicyDir::Import,
            PolicyType::VrfExport => VrfPolicyDir::Export,
            _ => return None,
        };
        let table = [
            VrfPolicyTable::Ipv4,
            VrfPolicyTable::Ipv6,
            VrfPolicyTable::Evpn,
        ]
        .into_iter()
        .find(|table| *table as usize == ident)?;
        Some(Self { table, dir })
    }
}

/// The names bound in a VRF's configuration.
pub type VrfPolicyNames = BTreeMap<VrfPolicyUse, String>;

#[derive(Debug, Clone)]
struct Bound {
    name: String,
    /// `None` until the policy actor answers, and when there is no policy
    /// of the name.
    list: Option<PolicyList>,
}

/// A route as a policy sees it.
pub struct PolicyRoute<'a> {
    /// Present only for an explicit local unicast import. Never derived from RTs.
    pub source_vrf: Option<&'a str>,
    pub attr: BgpAttr,
    pub weight: u32,
    pub tag: u32,
    pub rpki: Validity,
}

/// The policies bound in a VRF, resolved.
#[derive(Debug, Clone, Default)]
pub struct VrfPolicies(BTreeMap<VrfPolicyUse, Bound>);

impl VrfPolicies {
    /// Bind `names` in place of what is bound: the bindings that went and
    /// those that came, each with its name. A place bound to another name is
    /// in both, and keeps the policy it had until the answer about the new
    /// one ([`Self::resolve`]).
    pub fn bind(&mut self, names: &VrfPolicyNames) -> (VrfPolicyNames, VrfPolicyNames) {
        let (mut gone, mut new) = (VrfPolicyNames::new(), VrfPolicyNames::new());
        self.0.retain(|at, bound| {
            if names.get(at) != Some(&bound.name) {
                gone.insert(*at, bound.name.clone());
            }
            names.contains_key(at)
        });
        for (at, name) in names {
            let bound = self.0.entry(*at).or_insert_with(|| Bound {
                name: String::new(),
                list: None,
            });
            if bound.name != *name {
                bound.name = name.clone();
                new.insert(*at, name.clone());
            }
        }
        (gone, new)
    }

    pub fn is_bound(&self, at: VrfPolicyUse) -> bool {
        self.0.contains_key(&at)
    }

    pub fn any_export(&self) -> bool {
        self.0.keys().any(|at| at.dir == VrfPolicyDir::Export)
    }

    /// The tables whose export policy is one that `reads` says it of.
    pub fn exports_reading(&self, reads: fn(&PolicyList) -> bool) -> Vec<VrfPolicyTable> {
        self.0
            .iter()
            .filter(|(at, bound)| {
                at.dir == VrfPolicyDir::Export && bound.list.as_ref().is_some_and(reads)
            })
            .map(|(at, _)| at.table)
            .collect()
    }

    /// The policy actor's answer about `name`. Returns whether the routes
    /// have to go through the policy again. An answer about a name that is
    /// not bound there any more is not for this binding.
    pub fn resolve(&mut self, at: VrfPolicyUse, name: &str, list: Option<PolicyList>) -> bool {
        let Some(bound) = self.0.get_mut(&at).filter(|bound| bound.name == name) else {
            return false;
        };
        if list.is_some() && bound.list == list {
            return false;
        }
        bound.list = list;
        true
    }

    /// `route` to `prefix` through the policy bound at `at`: what is left of
    /// it, or `None` when it is denied. Without a policy it passes as it is.
    ///
    /// What the route is forwarded by is not the policy's: the next hop, the
    /// Prefix-SID attribute with the SRv6 SIDs, and the communities that say
    /// how a Type-5 is read (Encapsulation, Router's MAC) stay.
    pub fn apply(
        &self,
        at: VrfPolicyUse,
        prefix: IpNet,
        route: PolicyRoute<'_>,
    ) -> Option<PolicyDecision> {
        let PolicyRoute {
            source_vrf,
            attr,
            weight,
            tag,
            rpki,
        } = route;
        let Some(bound) = self.0.get(&at) else {
            return Some(PolicyDecision { attr, weight, tag });
        };
        let list = bound.list.as_ref()?;
        let nexthop = attr.nexthop.clone();
        let prefix_sid = attr.prefix_sid.clone();
        let signalling: Vec<_> = attr
            .ecom
            .iter()
            .flat_map(|ecom| ecom.0.iter())
            .filter(|v| v.is_evpn_signalling())
            .cloned()
            .collect();
        let clause = |entry: &PolicyEntry| evpn_clauses_match(entry, at.table);
        let source_vrf = match (at.dir, at.table) {
            (VrfPolicyDir::Import, VrfPolicyTable::Ipv4 | VrfPolicyTable::Ipv6) => source_vrf,
            _ => None,
        };
        let local_addr = Ipv4Addr::UNSPECIFIED;
        let mut decision = policy_list_apply_where(
            list, prefix, attr, weight, tag, rpki, local_addr, source_vrf, &clause,
        )?;
        decision.attr.nexthop = nexthop;
        decision.attr.prefix_sid = prefix_sid;
        if !signalling.is_empty() {
            let ecom = decision.attr.ecom.get_or_insert_with(Default::default);
            ecom.0.extend(signalling);
        }
        Some(decision)
    }
}

/// The `match evpn` clauses of an entry: `route-type prefix` is a Type-5
/// route, any other type is not, and a Type-5 has no VNI to match, as in the
/// policy of an EVPN neighbor. None of them holds for a VPNv4 / VPNv6 route.
fn evpn_clauses_match(entry: &PolicyEntry, table: VrfPolicyTable) -> bool {
    let route_type = table == VrfPolicyTable::Evpn;
    entry
        .match_evpn_route_type
        .is_none_or(|want| route_type && want == EvpnRouteType::Prefix)
        && entry.match_evpn_vni.is_none()
}
