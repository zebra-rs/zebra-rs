//! `set ext-community` on an EVPN route: replace changes the route targets,
//! not the communities the receiver reads the route by.

use std::str::FromStr;

use super::*;
use crate::policy::{
    ExtCommunityMatcher, ExtCommunitySet, PolicyList, SetCommunityMode, SetExtCommunityConfig,
};

fn ec(high_type: u8, low_type: u8, val: [u8; 6]) -> ExtCommunityValue {
    ExtCommunityValue {
        high_type,
        low_type,
        val,
    }
}

fn text(s: &str) -> ExtCommunityValue {
    ExtCommunity::from_str(s)
        .unwrap()
        .0
        .first()
        .unwrap()
        .clone()
}

/// Encapsulation VXLAN, Default Gateway, Router's MAC, MAC Mobility.
fn signalling() -> Vec<ExtCommunityValue> {
    vec![
        ec(0x03, 0x0c, [0, 0, 0, 0, 0, 8]),
        ec(0x03, 0x0d, [0; 6]),
        ec(0x06, 0x03, [2, 0, 0, 0, 0, 1]),
        ec(0x06, 0x00, [0, 0, 0, 0, 0, 7]),
    ]
}

fn route() -> EvpnRoute {
    EvpnRoute::Multicast(EvpnMulticast {
        id: 0,
        rd: RouteDistinguisher::from_str("65001:1").unwrap(),
        ether_tag: 0,
        addr: "192.0.2.1".parse().unwrap(),
    })
}

/// The route's communities after a policy with one `set ext-community`.
fn apply(
    members: Option<&[&str]>,
    mode: SetCommunityMode,
    have: Vec<ExtCommunityValue>,
) -> Option<ExtCommunity> {
    let mut list = PolicyList::default();
    list.entry(10).set_ext_community = Some(SetExtCommunityConfig {
        name: "test".into(),
        mode,
        resolved: members.map(|m| ExtCommunitySet {
            vals: m
                .iter()
                .map(|m| ExtCommunityMatcher::from_str(m).unwrap())
                .collect(),
            ..Default::default()
        }),
    });
    let attr = BgpAttr {
        ecom: Some(have.into_iter().collect()),
        ..Default::default()
    };
    policy_list_apply_evpn(&list, &route(), attr, 0, Ipv4Addr::UNSPECIFIED)
        .unwrap()
        .attr
        .ecom
}

fn set(values: Vec<ExtCommunityValue>) -> Option<ExtCommunity> {
    Some(values.into_iter().collect())
}

#[test]
fn replace_keeps_the_signalling_and_drops_the_rest() {
    let color = ExtCommunityValue::from_color(0, 100);
    let have = [
        signalling(),
        vec![text("rt:65001:1"), text("soo:65001:2"), color],
    ]
    .concat();
    let want = [signalling(), vec![text("rt:65001:9")]].concat();
    let got = apply(Some(&["rt:65001:9"]), SetCommunityMode::Replace, have);
    assert_eq!(got, set(want));
}

/// A set of regex members has no value to put on the route.
#[test]
fn replace_with_no_value_keeps_the_signalling() {
    let have = [signalling(), vec![text("rt:65001:1")]].concat();
    let members: Option<&[&str]> = Some(&["rt:^65001:.*"]);
    let got = apply(members, SetCommunityMode::Replace, have);
    assert_eq!(got, set(signalling()));
    let got = apply(members, SetCommunityMode::Replace, vec![text("rt:65001:1")]);
    assert_eq!(got, None, "nothing to keep: no empty attribute");
}

#[test]
fn the_other_modes_and_an_unresolved_set_are_as_before() {
    let have = [signalling(), vec![text("rt:65001:1")]].concat();
    let got = apply(
        Some(&["rt:65001:9"]),
        SetCommunityMode::Additive,
        have.clone(),
    );
    let want = [have.clone(), vec![text("rt:65001:9")]].concat();
    assert_eq!(got, set(want));
    let got = apply(
        Some(&["rt:65001:1"]),
        SetCommunityMode::Delete,
        have.clone(),
    );
    assert_eq!(got, set(signalling()));
    let got = apply(None, SetCommunityMode::Replace, have.clone());
    assert_eq!(got, set(have));
}
