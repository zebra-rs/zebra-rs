//! The RFC 8097 origin validation state extended community, on receipt
//! and on the way out, without any setting: dropped from an eBGP
//! neighbor, one instance kept from an iBGP one, not sent to an eBGP
//! neighbor.
//!
//! On the lab of `bgp/rpki_tests.rs`, at one shard and with a pool.

use super::*;
use crate::bgp::route::origin_validation_state_ingress;
use bgp_packet::{ExtCommunity, ExtCommunityValue};

fn ovs(state: u8) -> ExtCommunityValue {
    ExtCommunityValue::origin_validation_state(state)
}

/// A route target, which no rule here touches.
fn rt() -> ExtCommunityValue {
    ExtCommunityValue {
        high_type: 0x00,
        low_type: 0x02,
        val: [0xfd, 0xe8, 0, 0, 0, 1],
    }
}

fn with(values: &[ExtCommunityValue]) -> impl FnOnce(&mut BgpAttr) + '_ {
    move |attr| attr.ecom = Some(values.iter().cloned().collect())
}

/// The extended communities of the row `from` sent for `prefix`, as stored.
async fn stored(lab: &Lab, prefix: &str, from: usize) -> Vec<String> {
    let row = lab.received(prefix, from).await.expect("stored");
    row.attr
        .ecom
        .as_ref()
        .map(|ecom| ecom.0.iter().map(|v| v.to_string()).collect())
        .unwrap_or_default()
}

/// The extended communities `to` was sent `prefix` with.
fn sent(lab: &Lab, prefix: &str, to: usize) -> Vec<String> {
    let peer = lab.bgp.peers.get_by_idx(to).unwrap();
    let rows = match prefix.parse::<IpNet>().unwrap() {
        IpNet::V4(p) => peer.adj_out.v4.0.get(&p),
        IpNet::V6(p) => peer.adj_out.v6.0.get(&p),
    };
    rows.expect("sent")[0]
        .attr
        .ecom
        .as_ref()
        .map(|ecom| ecom.0.iter().map(|v| v.to_string()).collect())
        .unwrap_or_default()
}

/// From an eBGP neighbor the community is dropped, and nothing else; a
/// route that carried it alone has no extended communities left.
#[tokio::test]
async fn an_ebgp_neighbors_state_community_is_dropped() {
    for n in SHARDS {
        let mut lab = Lab::new(n);
        let a = lab.peer(NH4, 65002, |_| {});
        for (prefix, nh) in [(P4, NH4), (P6, NH6)] {
            lab.announce_with(a, prefix, "65002", nh, with(&[ovs(0), ovs(2), rt()]));
            lab.settle().await;
            assert_eq!(
                stored(&lab, prefix, a).await,
                ["rt:65000:1"],
                "{prefix} at N={n}"
            );
        }
        lab.announce_with(a, "192.0.2.128/25", "65002", NH4, with(&[ovs(2)]));
        lab.settle().await;
        let row = lab.received("192.0.2.128/25", a).await.expect("stored");
        assert!(row.attr.ecom.is_none(), "N={n}");
    }
}

/// From an iBGP neighbor one instance is kept: the greatest of those
/// with a defined state, and nothing of one with an undefined state.
#[tokio::test]
async fn an_ibgp_neighbors_state_community_keeps_the_greatest() {
    for n in SHARDS {
        let mut lab = Lab::new(n);
        let a = lab.peer(NH4, 65000, |_| {});
        for (prefix, nh) in [(P4, NH4), (P6, NH6)] {
            lab.announce_with(a, prefix, "", nh, with(&[ovs(0), ovs(1), ovs(7), rt()]));
            lab.settle().await;
            assert_eq!(
                stored(&lab, prefix, a).await,
                ["rt:65000:1", "rpki-state:not-found"],
                "{prefix} at N={n}"
            );
        }
        lab.announce_with(a, "192.0.2.128/25", "", NH4, with(&[ovs(9)]));
        lab.settle().await;
        let row = lab.received("192.0.2.128/25", a).await.expect("stored");
        assert!(row.attr.ecom.is_none(), "N={n}");
    }
}

/// A route from an iBGP neighbor that carries the community is sent to
/// an eBGP neighbor without it, and with the other extended communities.
#[tokio::test]
async fn the_state_community_is_not_sent_to_an_ebgp_neighbor() {
    for n in SHARDS {
        let mut lab = Lab::new(n);
        let a = lab.peer(NH4, 65000, |_| {});
        let e = lab.peer("10.0.0.4", 65004, |_| {});
        for (prefix, nh) in [(P4, NH4), (P6, NH6)] {
            lab.announce_with(a, prefix, "", nh, with(&[ovs(2), rt()]));
            lab.settle().await;
            lab.resolve(nh, true).await;
            assert!(lab.advertised(prefix, e), "{prefix} at N={n}");
            assert_eq!(sent(&lab, prefix, e), ["rt:65000:1"], "{prefix} at N={n}");
        }
    }
}

/// The rule itself: out-of-range values are returned for the log, the
/// reserved octets of the kept one are zero, and an attribute without
/// the community is left as it is.
#[test]
fn the_receive_rule() {
    let reserved = ExtCommunityValue {
        high_type: 0x43,
        low_type: 0x00,
        val: [9, 9, 9, 9, 9, 1],
    };
    let mut attr = BgpAttr {
        ecom: Some(ExtCommunity::from([reserved, ovs(5), ovs(0)])),
        ..Default::default()
    };
    assert_eq!(origin_validation_state_ingress(false, &mut attr), [5]);
    assert_eq!(attr.ecom, Some(ExtCommunity::from([ovs(1)])));

    // Invalid is the greatest defined state, and is kept.
    let mut attr = BgpAttr {
        ecom: Some(ExtCommunity::from([ovs(0), ovs(2), ovs(1)])),
        ..Default::default()
    };
    assert!(origin_validation_state_ingress(false, &mut attr).is_empty());
    assert_eq!(attr.ecom, Some(ExtCommunity::from([ovs(2)])));

    let mut attr = BgpAttr {
        ecom: Some(ExtCommunity::from([ovs(5), ovs(2)])),
        ..Default::default()
    };
    assert!(
        origin_validation_state_ingress(true, &mut attr).is_empty(),
        "not looked at"
    );
    assert_eq!(attr.ecom, None);

    let mut attr = BgpAttr {
        ecom: Some(ExtCommunity::from([rt()])),
        ..Default::default()
    };
    assert!(origin_validation_state_ingress(true, &mut attr).is_empty());
    assert_eq!(attr.ecom, Some(ExtCommunity::from([rt()])));
}

/// `rpki accept-state-community` on a neighbor.
fn accept(peer: &mut Peer) {
    peer.config.rpki_accept_state_community = true;
}

/// On a router without VRPs, a route from a neighbor with `rpki
/// accept-state-community` has the state its community says, and
/// not-found without one; a route from another neighbor is not-found
/// whatever its community says. An inbound `match rpki` reads it, and
/// the state is shown.
#[tokio::test]
async fn an_accepting_neighbors_route_has_the_state_its_community_says() {
    use crate::bgp::show::BgpShowView;
    for n in SHARDS {
        let mut lab = Lab::new(n);
        let b = lab.peer("10.0.0.3", 65000, |_| {});
        assert!(!lab.bgp.rpki_shown(), "N={n}");
        let a = lab.peer(NH4, 65000, accept);
        assert!(lab.bgp.rpki_shown(), "N={n}");
        for (prefix, nh, nh_b) in [(P4, NH4, "10.0.0.3"), (P6, NH6, "2001:db8:ffff::3")] {
            lab.announce_with(a, prefix, "", nh, with(&[ovs(2)]));
            lab.announce_with(b, prefix, "", nh_b, with(&[ovs(2)]));
            lab.settle().await;
            assert_eq!(lab.state(prefix, a), Some(Invalid), "{prefix} at N={n}");
            assert_eq!(lab.state(prefix, b), Some(NotFound), "{prefix} at N={n}");
        }
        lab.announce_with(a, "192.0.2.128/25", "", NH4, with(&[ovs(0)]));
        lab.announce_with(a, "198.51.100.0/24", "", NH4, |_| {});
        lab.settle().await;
        assert_eq!(lab.state("192.0.2.128/25", a), Some(Valid), "N={n}");
        assert_eq!(lab.state("198.51.100.0/24", a), Some(NotFound), "N={n}");
    }
}

/// An inbound `match rpki invalid` deny turns away the route its
/// community says is invalid.
#[tokio::test]
async fn an_inbound_policy_reads_the_state_the_community_says() {
    for n in SHARDS {
        let mut lab = Lab::new(n);
        let a = lab.peer(NH4, 65000, |peer| {
            accept(peer);
            bind(peer, V4U, InOut::Input, deny(Invalid));
            bind(peer, V6U, InOut::Input, deny(Invalid));
        });
        for (prefix, nh) in [(P4, NH4), (P6, NH6)] {
            lab.announce_with(a, prefix, "", nh, with(&[ovs(2)]));
            lab.settle().await;
            lab.resolve(nh, true).await;
            assert_eq!(lab.best_state(prefix), None, "{prefix} at N={n}");
        }
        lab.announce_with(a, "192.0.2.128/25", "", NH4, with(&[ovs(1)]));
        lab.settle().await;
        assert_eq!(lab.best_state("192.0.2.128/25"), Some(NotFound), "N={n}");
    }
}

/// A router with VRPs validates the route itself: the community is not
/// read. When the VRPs go, the community's state is the route's again.
#[tokio::test]
async fn the_routers_own_vrps_win_over_the_community() {
    for n in SHARDS {
        let mut lab = Lab::new(n);
        let a = lab.peer(NH4, 65000, accept);
        for (prefix, nh) in [(P4, NH4), (P6, NH6)] {
            lab.announce_with(a, prefix, "", nh, with(&[ovs(2)]));
            lab.settle().await;
        }
        // The origin of an iBGP route with an empty path is this AS.
        lab.vrps(&[("192.0.2.0/24", 24, 65000), ("2001:db8:1::/48", 48, 65000)])
            .await;
        for prefix in [P4, P6] {
            assert_eq!(lab.state(prefix, a), Some(Valid), "{prefix} at N={n}");
        }
        lab.vrps(&[]).await;
        for prefix in [P4, P6] {
            assert_eq!(lab.state(prefix, a), Some(Invalid), "{prefix} at N={n}");
        }
    }
}

/// From an eBGP neighbor with the setting the community is kept, and its
/// state is the route's.
#[tokio::test]
async fn an_accepting_ebgp_neighbors_community_is_kept_and_read() {
    for n in SHARDS {
        let mut lab = Lab::new(n);
        let a = lab.peer(NH4, 65002, accept);
        for (prefix, nh) in [(P4, NH4), (P6, NH6)] {
            lab.announce_with(a, prefix, "65002", nh, with(&[ovs(0), ovs(2), rt()]));
            lab.settle().await;
            assert_eq!(
                stored(&lab, prefix, a).await,
                ["rt:65000:1", "rpki-state:invalid"],
                "{prefix} at N={n}"
            );
            assert_eq!(lab.state(prefix, a), Some(Invalid), "{prefix} at N={n}");
        }
    }
}

/// The setting is read as a route is received: a route the neighbor
/// sends again after it changed — as a Route Refresh asks it to — takes
/// the state under the new setting.
#[tokio::test]
async fn a_route_sent_again_after_the_setting_changes_follows_it() {
    for n in SHARDS {
        let mut lab = Lab::new(n);
        let a = lab.peer(NH4, 65000, |_| {});
        let send = |lab: &mut Lab| {
            for (prefix, nh) in [(P4, NH4), (P6, NH6)] {
                lab.announce_with(a, prefix, "", nh, with(&[ovs(2)]));
            }
        };
        send(&mut lab);
        lab.settle().await;
        for prefix in [P4, P6] {
            assert_eq!(lab.state(prefix, a), Some(NotFound), "{prefix} at N={n}");
        }
        lab.bgp
            .peers
            .get_mut_by_idx(a)
            .unwrap()
            .config
            .rpki_accept_state_community = true;
        send(&mut lab);
        lab.settle().await;
        for prefix in [P4, P6] {
            assert_eq!(lab.state(prefix, a), Some(Invalid), "{prefix} at N={n}");
        }
        lab.bgp
            .peers
            .get_mut_by_idx(a)
            .unwrap()
            .config
            .rpki_accept_state_community = false;
        send(&mut lab);
        lab.settle().await;
        for prefix in [P4, P6] {
            assert_eq!(lab.state(prefix, a), Some(NotFound), "{prefix} at N={n}");
        }
    }
}
