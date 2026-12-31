use super::*;
use crate::policy::{EvpnRouteType, PolicyAction, PolicyList};

fn permitted(list: &PolicyList, prefix: &str) -> bool {
    policy_list_apply_net(
        list,
        prefix.parse().unwrap(),
        BgpAttr::new(),
        0,
        0,
        Validity::default(),
        Ipv4Addr::UNSPECIFIED,
    )
    .is_some()
}

/// A neighbor has one policy for all its families. An entry with a `match
/// evpn` clause is not the entry of an IPv4, IPv6 or VPN route, whether it
/// permits or denies.
#[test]
fn an_evpn_clause_does_not_hold_for_an_ip_route() {
    let clauses: [fn(&mut crate::policy::PolicyEntry); 2] = [
        |entry| entry.match_evpn_route_type = Some(EvpnRouteType::Prefix),
        |entry| entry.match_evpn_vni = Some(100),
    ];
    for clause in clauses {
        for prefix in ["10.0.0.0/24", "2001:db8::/32"] {
            let mut list = PolicyList::default();
            clause(list.entry(10));
            list.entry(10).action = PolicyAction::Permit;
            assert!(!permitted(&list, prefix), "{prefix}");

            list.entry(10).action = PolicyAction::Deny;
            list.entry(20).action = PolicyAction::Permit;
            assert!(permitted(&list, prefix), "{prefix}");
        }
    }
}
