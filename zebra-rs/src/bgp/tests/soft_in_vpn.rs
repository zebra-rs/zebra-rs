//! `soft-reconfiguration inbound`: a change of a neighbor's inbound policy
//! is applied to the VPNv4, VPNv6 and IPv6 unicast routes it has sent, each
//! by the policy of its own family, and the VRFs follow. A VRF also follows
//! a route whose route-targets change, whatever changed them.

use super::v6_link_local_pin_tests::{RibRx, add_unnumbered_on, bgp};
use super::vrf_rt_change_review_tests::{Rts, VrfRx, add_vrf, told};
use super::*;
use crate::bgp::config::peer_policy_ident;
use crate::policy::{ExtCommunityMatcher, ExtCommunitySet};
use crate::policy::{
    PolicyAction, PolicyList, PolicyRx, PolicyType, SetCommunityMode, SetExtCommunityConfig,
};
use bgp_packet::{
    Afi, AfiSafi, As4Path, BgpAttr, BgpNexthop, Ipv4Nlri, Ipv6Nlri, Label, MpReachAttr, Origin,
    RouteDistinguisher, Safi, UpdatePacket, Vpnv4Nexthop, Vpnv4Nlri, Vpnv4Reach, Vpnv6Nexthop,
    Vpnv6Nlri, Vpnv6Reach,
};
use std::net::Ipv6Addr;
use std::str::FromStr;

const VPNV4: AfiSafi = AfiSafi {
    afi: Afi::Ip,
    safi: Safi::MplsVpn,
};
const VPNV6: AfiSafi = AfiSafi {
    afi: Afi::Ip6,
    safi: Safi::MplsVpn,
};
const V6: AfiSafi = AfiSafi {
    afi: Afi::Ip6,
    safi: Safi::Unicast,
};
const V4: AfiSafi = AfiSafi {
    afi: Afi::Ip,
    safi: Safi::Unicast,
};
const PREFIX_V4: &str = "10.1.0.0/24";
const PREFIX_V6: &str = "2001:db8:1::/64";

fn ll(last: u16) -> Ipv6Addr {
    Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, last)
}

fn rd() -> RouteDistinguisher {
    "65000:1".parse().unwrap()
}

struct Lab {
    bgp: Bgp,
    _rib: RibRx,
    /// Imports route-target 65000:1, and 65000:2.
    red: VrfRx,
    blue: VrfRx,
    near: usize,
    far: usize,
}

impl Lab {
    /// Two neighbors on a link each, so that no next-hop is waited for.
    fn new() -> Self {
        let (mut bgp, rib) = bgp();
        let [red, blue] = [("red", "65000:1"), ("blue", "65000:2")].map(|(name, target)| {
            let rts = Rts {
                import_v4: &[target],
                import_v6: &[target],
                ..Default::default()
            };
            add_vrf(&mut bgp, name, &format!("{target}0"), rts)
        });
        let [near, far] = [2u16, 3].map(|n| {
            let id = add_unnumbered_on(&mut bgp, ll(n), n.into());
            bgp.peers
                .get_mut_by_idx(id)
                .unwrap()
                .config
                .soft_reconfig_in = true;
            id
        });
        Lab {
            bgp,
            _rib: rib,
            red,
            blue,
            near,
            far,
        }
    }

    fn receive(&mut self, id: usize, attr: BgpAttr, reach: MpReachAttr) {
        let mut packet = UpdatePacket::new();
        packet.bgp_attr = Some(attr);
        packet.mp_update = Some(reach);
        self.bgp
            .process_msg(Message::Event(id, Event::UpdateMsg(packet)));
    }

    /// The neighbor announces the VPNv4 and the VPNv6 prefix.
    fn announce(&mut self, id: usize, path: &str, target: &str) {
        let nhop = ll(if id == self.near { 2 } else { 3 });
        let label = Label::new(24, 0, true);
        let v4 = Vpnv4Reach {
            snpa: 0,
            nhop: Vpnv4Nexthop {
                rd: RouteDistinguisher::default(),
                nhop: nhop.into(),
            },
            updates: vec![Vpnv4Nlri {
                label,
                rd: rd(),
                nlri: Ipv4Nlri {
                    id: 0,
                    prefix: PREFIX_V4.parse().unwrap(),
                },
            }],
        };
        let v6 = Vpnv6Reach {
            snpa: 0,
            nhop: Vpnv6Nexthop {
                rd: RouteDistinguisher::default(),
                nhop,
            },
            updates: vec![Vpnv6Nlri {
                label,
                rd: rd(),
                nlri: Ipv6Nlri {
                    id: 0,
                    prefix: PREFIX_V6.parse().unwrap(),
                },
            }],
        };
        let mut attr = attr(path, target);
        self.receive(id, attr.clone(), MpReachAttr::Vpnv6(v6));
        // As the parser does.
        attr.nexthop = Some(BgpNexthop::Vpnv4(v4.nhop.clone()));
        self.receive(id, attr, MpReachAttr::Vpnv4(v4));
    }

    /// The policy actor answers for the inbound policy of `family`.
    async fn policy(&mut self, id: usize, family: AfiSafi, list: PolicyList) {
        self.bgp
            .peers
            .get_mut_by_idx(id)
            .unwrap()
            .policy_list_slot(family, InOut::Input)
            .name = Some("IN".to_string());
        self.bgp
            .process_policy_msg(PolicyRx::PolicyList {
                name: "IN".to_string(),
                ident: peer_policy_ident(id, Some(family)),
                policy_type: PolicyType::PolicyListIn,
                policy_list: Some(list),
            })
            .await;
    }

    /// What the VRFs red and blue were told since the last look.
    fn told(&mut self) -> [Vec<(&'static str, String)>; 2] {
        [&mut self.red, &mut self.blue].map(|rx| {
            told(rx)
                .into_iter()
                .map(|(what, _, prefix)| (what, prefix))
                .collect()
        })
    }
}

fn attr(path: &str, target: &str) -> BgpAttr {
    tag_attr_with_export_rts(
        BgpAttr {
            origin: Some(Origin::Igp),
            aspath: Some(As4Path::from_str(path).unwrap()),
            ..Default::default()
        },
        &[target.parse().unwrap()].into(),
    )
}

fn action(action: PolicyAction) -> PolicyList {
    let mut list = PolicyList::default();
    list.entry(10).action = action;
    list
}

/// Permits all, and gives it this route-target for those it has.
fn set_target(target: &str) -> PolicyList {
    let mut set = ExtCommunitySet::default();
    set.vals
        .insert(ExtCommunityMatcher::from_str(&format!("rt:{target}")).unwrap());
    let mut list = action(PolicyAction::Permit);
    list.entry(10).set_ext_community = Some(SetExtCommunityConfig {
        name: "RT".to_string(),
        mode: SetCommunityMode::Replace,
        resolved: Some(set),
    });
    list
}

/// `what` for one of the prefixes, or for both.
fn on(what: &'static str, prefixes: &[&str]) -> Vec<(&'static str, String)> {
    prefixes.iter().map(|p| (what, p.to_string())).collect()
}

/// Each VPN family is run through its own policy, and the VRF loses the
/// route the policy denies now and has it back when it permits it again.
#[tokio::test]
async fn a_changed_policy_reaches_the_vpn_routes_and_the_vrf() {
    let mut lab = Lab::new();
    lab.announce(lab.near, "65002", "65000:1");
    assert_eq!(lab.told(), [on("import", &[PREFIX_V4, PREFIX_V6]), vec![]]);
    for (family, prefix) in [(VPNV4, PREFIX_V4), (VPNV6, PREFIX_V6)] {
        lab.policy(lab.near, family, action(PolicyAction::Deny))
            .await;
        let [red, blue] = lab.told();
        assert!(red.contains(&("withdraw", prefix.to_string())), "{red:?}");
        assert_eq!(blue, []);
        let held = |bgp: &Bgp| match family.afi {
            Afi::Ip => bgp
                .shard
                .v4vpn
                .get(&rd())
                .is_some_and(|table| !table.0.is_empty()),
            _ => bgp
                .shard
                .v6vpn
                .get(&rd())
                .is_some_and(|table| !table.0.is_empty()),
        };
        assert!(!held(&lab.bgp));

        lab.policy(lab.near, family, action(PolicyAction::Permit))
            .await;
        let [red, _] = lab.told();
        assert!(red.contains(&("import", prefix.to_string())), "{red:?}");
        assert!(held(&lab.bgp));
    }
}

/// The policy of a unicast family says nothing about VPN routes. That of a
/// VPN family keeps denying its routes when another one is replayed.
#[tokio::test]
async fn the_unicast_policy_does_not_decide_on_vpn_routes() {
    let mut lab = Lab::new();
    lab.announce(lab.near, "65002", "65000:1");
    lab.told();
    for family in [V4, V6] {
        lab.policy(lab.near, family, action(PolicyAction::Deny))
            .await;
    }
    let [red, _] = lab.told();
    assert!(red.iter().all(|(what, _)| *what == "import"), "{red:?}");

    for family in [VPNV4, VPNV6] {
        lab.policy(lab.near, family, action(PolicyAction::Deny))
            .await;
    }
    lab.told();
    for family in [V4, V6] {
        lab.policy(lab.near, family, action(PolicyAction::Permit))
            .await;
    }
    assert_eq!(lab.told(), [vec![], vec![]]);
    assert!(!lab.bgp.shard.v4vpn.contains_key(&rd()));
    assert!(!lab.bgp.shard.v6vpn.contains_key(&rd()));
}

/// A policy moves the routes from one VRF to the other by their
/// route-target, and back.
#[tokio::test]
async fn a_policy_that_sets_a_route_target_moves_the_routes() {
    let mut lab = Lab::new();
    lab.announce(lab.near, "65002", "65000:1");
    lab.told();
    for (family, prefix) in [(VPNV4, PREFIX_V4), (VPNV6, PREFIX_V6)] {
        lab.policy(lab.near, family, set_target("65000:2")).await;
        let [red, blue] = lab.told();
        assert!(red.contains(&("withdraw", prefix.to_string())), "{red:?}");
        assert!(blue.contains(&("import", prefix.to_string())), "{blue:?}");

        // Denied: it is blue that has it, by a target it did not come with.
        lab.policy(lab.near, family, action(PolicyAction::Deny))
            .await;
        let [_, blue] = lab.told();
        assert!(blue.contains(&("withdraw", prefix.to_string())), "{blue:?}");
        lab.policy(lab.near, family, action(PolicyAction::Permit))
            .await;
        lab.told();
    }
}

/// The neighbor announces the routes again with another route-target.
#[tokio::test]
async fn a_route_that_comes_with_another_route_target_leaves_the_vrf() {
    let mut lab = Lab::new();
    let both = [PREFIX_V4, PREFIX_V6];
    lab.announce(lab.near, "65002", "65000:1");
    lab.told();
    lab.announce(lab.near, "65002", "65000:2");
    assert_eq!(lab.told(), [on("withdraw", &both), on("import", &both)]);
    // Nothing to take back when the targets are the same.
    lab.announce(lab.near, "65002 65009", "65000:2");
    assert_eq!(lab.told(), [vec![], on("import", &both)]);
}

/// Another neighbor has a better path with another route-target, and takes
/// it away again.
#[tokio::test]
async fn the_vrf_follows_the_best_path_to_another_route_target() {
    let mut lab = Lab::new();
    let both = [PREFIX_V4, PREFIX_V6];
    lab.announce(lab.near, "65002 65009", "65000:1");
    lab.told();
    lab.announce(lab.far, "65002", "65000:2");
    assert_eq!(lab.told(), [on("withdraw", &both), on("import", &both)]);
    for family in [VPNV4, VPNV6] {
        lab.policy(lab.far, family, action(PolicyAction::Deny))
            .await;
    }
    let [red, blue] = lab.told();
    for prefix in both {
        assert!(red.contains(&("import", prefix.to_string())), "{red:?}");
        assert!(blue.contains(&("withdraw", prefix.to_string())), "{blue:?}");
    }
}

/// IPv6 unicast is run through its policy too, and leaves the Loc-RIB.
#[tokio::test]
async fn a_changed_policy_reaches_the_ipv6_unicast_routes() {
    let mut lab = Lab::new();
    let reach = MpReachAttr::Ipv6 {
        snpa: 0,
        nhop: ll(2).into(),
        updates: vec![Ipv6Nlri {
            id: 0,
            prefix: PREFIX_V6.parse().unwrap(),
        }],
    };
    lab.receive(lab.near, attr("65002", "65000:1"), reach);
    let held = |lab: &Lab| {
        lab.bgp
            .shard
            .v6
            .candidates(PREFIX_V6.parse().unwrap())
            .len()
    };
    assert_eq!(held(&lab), 1);
    lab.policy(lab.near, V6, action(PolicyAction::Deny)).await;
    assert_eq!(held(&lab), 0);
    lab.policy(lab.near, V6, action(PolicyAction::Permit)).await;
    assert_eq!(held(&lab), 1);
}
