//! The outbound policy runs before this router's AS is prepended, as in
//! FRR, where the prepend happens when the UPDATE is encoded
//! (`bgp_packet_attribute`). So toward an eBGP neighbor:
//!
//! * `match as-path ^$` is "originated here", and
//! * `set as-path-prepend` goes behind this router's AS, which stays the
//!   first AS the neighbor sees (its RFC 4271 first-AS check).

use std::str::FromStr;

use super::*;
use crate::policy::{AsPathMatcher, AsPathPrependConfig, AsPathSet, PolicyAction, PolicyList};

const PREFIX: &str = "192.0.2.0/24";

/// `SyncCtx::for_test` is eBGP from AS 65000 to AS 65001.
fn ctx(list: PolicyList) -> SyncCtx {
    let mut ctx = SyncCtx::for_test();
    ctx.out_policy = Arc::new(super::super::policy::OutPolicy {
        prefix_set: Default::default(),
        policy_list: super::super::policy::PolicyListValue {
            name: Some("OUT".to_string()),
            policy_list: Some(list),
        },
    });
    ctx
}

fn rib(path: &str) -> BgpRib {
    let attr = BgpAttr {
        aspath: Some(As4Path::from_str(path).unwrap()),
        ..Default::default()
    };
    BgpRib::new(
        2,
        Ipv4Addr::UNSPECIFIED,
        BgpRibType::Originated,
        0,
        0,
        &attr,
        None,
        None,
        false,
    )
}

/// Permit what matches `pattern`, deny the rest — FRR's
/// `bgp as-path access-list SELF permit ^$` + `route-map … permit 10 /
/// match as-path SELF`.
fn only(pattern: &str) -> PolicyList {
    let mut set = AsPathSet::default();
    set.vals.insert(AsPathMatcher::from_str(pattern).unwrap());
    let mut list = PolicyList::default();
    list.entry(10).action = PolicyAction::Permit;
    list.entry(10).as_path_set_name = Some("SELF".to_string());
    list.entry(10).as_path_set = Some(set);
    list.entry(99).action = PolicyAction::Deny;
    list
}

/// The AS_PATH the neighbor is sent, or `None` when the policy denies.
fn sent(ctx: &SyncCtx, path: &str) -> Option<String> {
    let rib = rib(path);
    let prefix = PREFIX.parse().unwrap();
    let (nlri, attr) = route_update_ipv4(ctx, &prefix, &rib, false)?;
    let decision = route_apply_policy_out(ctx, &nlri, attr, 0, 0, Default::default())?;
    Some(decision.attr.aspath.unwrap().to_string())
}

#[test]
fn empty_as_path_matches_a_route_originated_here() {
    let ctx = ctx(only("^$"));
    assert_eq!(sent(&ctx, "").as_deref(), Some("65000"));
    assert_eq!(sent(&ctx, "65010"), None, "a learned route is not ours");
}

#[test]
fn own_as_is_not_in_the_path_the_policy_matches() {
    let ctx = ctx(only("^65000$"));
    assert_eq!(sent(&ctx, ""), None);
}

#[test]
fn policy_prepend_goes_behind_the_own_as() {
    let mut list = PolicyList::default();
    list.entry(10).action = PolicyAction::Permit;
    list.entry(10).set_as_path_prepend = Some(AsPathPrependConfig {
        asn: 65099,
        repeat: 2,
    });
    let ctx = ctx(list);
    assert_eq!(
        sent(&ctx, "65010").as_deref(),
        Some("65000 65099 65099 65010")
    );
}

#[test]
fn ibgp_gets_no_prepend() {
    let mut ctx = ctx(only("^$"));
    ctx.peer_type = super::super::peer::PeerType::IBGP;
    ctx.egress_as.is_ebgp = false;
    assert_eq!(sent(&ctx, "").as_deref(), Some(""));
}
