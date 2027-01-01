//! A policy as the filter of an IGP's `redistribute`: `route-map` in
//! OSPF, `policy` in IS-IS.

use ipnet::IpNet;

use super::{PolicyAction, PolicyList};

/// Run one redistributed prefix through `list`. Returns the metric to
/// advertise it with (`base_metric`, unless an entry's `set med` changes
/// it), or `None` when the policy denies it.
///
/// The entries run in sequence order. One without a prefix-set matches
/// every prefix, one that names a prefix-set nothing defines matches none,
/// and a prefix no entry matches is denied.
///
/// A redistributed route has none of the attributes of a BGP route, so an
/// entry with a clause about one (communities, AS path, MED, origin, ...)
/// is not its entry. Its tag is 0, as the RIB does not carry one, until an
/// entry's `set tag` gives it another for the entries after it.
///
/// `call` is what it is for a BGP route: the policy an entry calls runs
/// once the entry matches, its deny is the entry's, and what it sets is
/// kept. A call that does not resolve denies.
pub fn redist_policy_eval(list: &PolicyList, prefix: IpNet, base_metric: u32) -> Option<u32> {
    eval(list, prefix, base_metric, 0).map(|(metric, _)| metric)
}

/// The metric and the tag `list` leaves the prefix with.
fn eval(list: &PolicyList, prefix: IpNet, mut metric: u32, mut tag: u32) -> Option<(u32, u32)> {
    for entry in list.entry.values() {
        if entry.community_set_name.is_some()
            || entry.ext_community_set_name.is_some()
            || entry.large_community_set_name.is_some()
            || entry.as_path_set_name.is_some()
            || entry.match_next_hop.is_some()
            || entry.match_med.is_some()
            || entry.match_as_path_len.is_some()
            || entry.match_as_path_len_uniq.is_some()
            || entry.match_local_pref.is_some()
            || entry.match_weight.is_some()
            || entry.match_origin.is_some()
            || entry.match_source_vrf.is_some()
            || entry.match_evpn_route_type.is_some()
            || entry.match_evpn_vni.is_some()
            || entry.match_color.is_some()
            || entry.match_tag.is_some_and(|want| want != tag)
            || entry.match_rpki.is_some()
            || entry.match_aspa.is_some()
        {
            continue;
        }
        let matched = match (&entry.prefix_set_name, &entry.prefix_set) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(_), Some(set)) => set.matches(prefix),
        };
        if !matched {
            continue;
        }
        if entry.call_name.is_some() {
            (metric, tag) = eval(entry.call_policy.as_deref()?, prefix, metric, tag)?;
        }
        if let Some(set) = entry.set_tag {
            tag = set;
        }
        // `set med` doubles as FRR's `set metric`.
        if let Some(med) = &entry.med {
            metric = med.apply(metric);
        }
        match entry.action {
            PolicyAction::Permit => return Some((metric, tag)),
            PolicyAction::Deny => return None,
            PolicyAction::Next => continue,
        }
    }
    None
}

#[cfg(test)]
#[path = "tests/redist.rs"]
mod redist_tests;
