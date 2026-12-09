//! The state an outbound policy reads is that of the route as the
//! neighbor is sent it (RFC 8893): the origin AS of the AS_PATH after
//! the egress rewrite, the *effective* origin AS. It differs from the
//! stored one only toward a neighbor whose egress can make the path end
//! in another AS: `local-as … replace-as`, `remove-private-as`,
//! `as-override`.
//!
//! On the lab of `bgp/rpki_tests.rs`, at one shard and with a pool.

use super::*;
use crate::bgp::peer::{LocalAs, RemovePrivateAs};

/// The AS_PATH `to` was sent `prefix` with.
fn sent_path(lab: &Lab, prefix: &str, to: usize) -> String {
    let peer = lab.bgp.peers.get_by_idx(to).unwrap();
    let rows = match prefix.parse::<IpNet>().unwrap() {
        IpNet::V4(p) => peer.adj_out.v4.0.get(&p),
        IpNet::V6(p) => peer.adj_out.v6.0.get(&p),
    };
    let row = &rows.expect("sent")[0];
    row.attr
        .aspath
        .as_ref()
        .map(|path| path.to_string())
        .unwrap_or_default()
}

/// `local-as 65100 replace-as`, and the outbound policy that turns an
/// invalid route away, in both families.
fn replace_as(peer: &mut Peer) {
    peer.config.local_as = Some(LocalAs {
        as_number: 65100,
        no_prepend: false,
        replace_as: true,
        dual_as: false,
    });
    bind(peer, V4U, InOut::Output, deny(Invalid));
    bind(peer, V6U, InOut::Output, deny(Invalid));
}

/// The outbound policy that turns an invalid route away, in both
/// families, and nothing that changes the AS_PATH.
fn strict(peer: &mut Peer) {
    bind(peer, V4U, InOut::Output, deny(Invalid));
    bind(peer, V6U, InOut::Output, deny(Invalid));
}

/// A route this router originates has no AS_PATH: its stored origin is
/// this router's AS. To a neighbor with `local-as … replace-as` it is
/// sent with the substitute AS alone, which is its origin there. The
/// state that neighbor's outbound policy reads is that of the
/// substitute, and it follows a change of the VRPs that leaves the
/// stored state as it was.
#[tokio::test]
async fn local_as_replace_as_makes_the_substitute_the_origin_of_an_originated_route() {
    for n in SHARDS {
        let mut lab = Lab::with_addresses(n);
        let ours = [("192.0.2.0/24", 24, 65000), ("2001:db8:1::/48", 48, 65000)];
        lab.vrps(&ours).await;
        let s = lab.peer("10.0.0.4", 65004, replace_as);
        let t = lab.peer("10.0.0.5", 65005, strict);
        for prefix in [P4, P6] {
            lab.network(prefix).await;
            assert_eq!(lab.own_state(prefix, 0), Some(Valid), "{prefix} at N={n}");
            assert!(lab.advertised(prefix, t), "{prefix} at N={n}");
            assert!(!lab.advertised(prefix, s), "{prefix} at N={n}");
        }

        // A VRP for the substitute: the stored state does not change,
        // the one S's policy reads does.
        let both = [
            ("192.0.2.0/24", 24, 65000),
            ("192.0.2.0/24", 24, 65100),
            ("2001:db8:1::/48", 48, 65000),
            ("2001:db8:1::/48", 48, 65100),
        ];
        lab.vrps(&both).await;
        for prefix in [P4, P6] {
            assert_eq!(lab.own_state(prefix, 0), Some(Valid), "{prefix} at N={n}");
            assert!(lab.advertised(prefix, s), "{prefix} is sent at N={n}");
            assert_eq!(sent_path(&lab, prefix, s), "65100", "{prefix} at N={n}");
            assert!(lab.advertised(prefix, t), "{prefix} at N={n}");
        }

        // A neighbor whose session comes up now is sent what its state
        // lets out.
        let late = lab.peer("10.0.0.6", 65006, replace_as);
        lab.sync(late);
        lab.settle().await;
        for prefix in [P4, P6] {
            assert!(lab.advertised(prefix, late), "{prefix} at N={n}");
        }

        lab.vrps(&ours).await;
        for prefix in [P4, P6] {
            assert!(!lab.advertised(prefix, s), "{prefix} is withdrawn at N={n}");
            assert!(!lab.advertised(prefix, late), "{prefix} at N={n}");
            assert!(lab.advertised(prefix, t), "{prefix} at N={n}");
        }

        let late = lab.peer("10.0.0.7", 65007, replace_as);
        lab.sync(late);
        lab.settle().await;
        for prefix in [P4, P6] {
            assert!(!lab.advertised(prefix, late), "{prefix} at N={n}");
        }
    }
}

/// `remove-private-as` takes the private ASes out of an all-private
/// path: a route whose stored origin is private is sent with this
/// router's AS as its origin, and judged by it.
#[tokio::test]
async fn remove_private_as_judges_the_path_without_the_private_ases() {
    for n in SHARDS {
        let mut lab = Lab::new(n);
        let a = lab.peer(NH4, 64600, |_| {});
        for (prefix, nh) in [(P4, NH4), (P6, NH6)] {
            lab.announce(a, prefix, "64600 64512", nh).await;
            lab.resolve(nh, true).await;
        }
        let s = lab.peer("10.0.0.4", 65004, |peer| {
            peer.config.remove_private_as = Some(RemovePrivateAs::default());
            strict(peer);
        });
        let t = lab.peer("10.0.0.5", 65005, strict);
        lab.vrps(&[("192.0.2.0/24", 24, 65000), ("2001:db8:1::/48", 48, 65000)])
            .await;
        for prefix in [P4, P6] {
            assert_eq!(lab.state(prefix, a), Some(Invalid), "{prefix} at N={n}");
            assert!(lab.advertised(prefix, s), "{prefix} at N={n}");
            assert_eq!(sent_path(&lab, prefix, s), "65000", "{prefix} at N={n}");
            assert!(!lab.advertised(prefix, t), "{prefix} at N={n}");
        }

        // A VRP for the private origin: valid as stored, invalid as S
        // is sent it.
        lab.vrps(&[("192.0.2.0/24", 24, 64512), ("2001:db8:1::/48", 48, 64512)])
            .await;
        for prefix in [P4, P6] {
            assert_eq!(lab.state(prefix, a), Some(Valid), "{prefix} at N={n}");
            assert!(!lab.advertised(prefix, s), "{prefix} at N={n}");
            assert!(lab.advertised(prefix, t), "{prefix} at N={n}");
        }
    }
}

/// `as-override` puts this router's AS where the neighbor's own is on
/// the path: a route that neighbor's AS originated is sent with this
/// router's AS as its origin.
#[tokio::test]
async fn as_override_judges_the_path_with_the_neighbors_as_replaced() {
    for n in SHARDS {
        let mut lab = Lab::new(n);
        let a = lab.peer(NH4, 65002, |_| {});
        for (prefix, nh) in [(P4, NH4), (P6, NH6)] {
            lab.announce(a, prefix, "65002 65004", nh).await;
            lab.resolve(nh, true).await;
        }
        let s = lab.peer("10.0.0.4", 65004, |peer| {
            peer.config.as_override = true;
            strict(peer);
        });
        let t = lab.peer("10.0.0.5", 65005, strict);
        let theirs = [("192.0.2.0/24", 24, 65004), ("2001:db8:1::/48", 48, 65004)];
        lab.vrps(&theirs).await;
        for prefix in [P4, P6] {
            assert_eq!(lab.state(prefix, a), Some(Valid), "{prefix} at N={n}");
            assert!(lab.advertised(prefix, t), "{prefix} at N={n}");
            assert!(!lab.advertised(prefix, s), "{prefix} at N={n}");
        }

        // A VRP for this router's AS as well: the stored state stays
        // valid; the one S's policy reads becomes valid.
        lab.vrps(&[
            ("192.0.2.0/24", 24, 65004),
            ("192.0.2.0/24", 24, 65000),
            ("2001:db8:1::/48", 48, 65004),
            ("2001:db8:1::/48", 48, 65000),
        ])
        .await;
        for prefix in [P4, P6] {
            assert_eq!(lab.state(prefix, a), Some(Valid), "{prefix} at N={n}");
            assert!(lab.advertised(prefix, s), "{prefix} at N={n}");
            assert_eq!(
                sent_path(&lab, prefix, s),
                "65000 65002 65000",
                "{prefix} at N={n}"
            );
        }
    }
}

/// The state of the route as sent is read only where a policy reads a
/// state: a neighbor with `local-as … replace-as` and no `match rpki`
/// is sent every route, and so is one whose policy reads the state of
/// another family.
#[tokio::test]
async fn without_match_rpki_the_effective_origin_turns_nothing_away() {
    for n in SHARDS {
        let mut lab = Lab::with_addresses(n);
        lab.vrps(&[("192.0.2.0/24", 24, 65000), ("2001:db8:1::/48", 48, 65000)])
            .await;
        let open = lab.peer("10.0.0.4", 65004, |peer| {
            peer.config.local_as = Some(LocalAs {
                as_number: 65100,
                no_prepend: false,
                replace_as: true,
                dual_as: false,
            });
        });
        let v6_only = lab.peer("10.0.0.5", 65005, |peer| {
            peer.config.local_as = Some(LocalAs {
                as_number: 65100,
                no_prepend: false,
                replace_as: true,
                dual_as: false,
            });
            bind(peer, V6U, InOut::Output, deny(Invalid));
        });
        for prefix in [P4, P6] {
            lab.network(prefix).await;
            assert!(lab.advertised(prefix, open), "{prefix} at N={n}");
        }
        assert!(lab.advertised(P4, v6_only), "N={n}");
        assert!(!lab.advertised(P6, v6_only), "N={n}");
    }
}

/// Without `replace-as` the router's own AS stays on the path behind
/// the substitute, and is still the origin of a route it originates.
#[tokio::test]
async fn local_as_without_replace_as_keeps_the_routers_as_the_origin() {
    for n in SHARDS {
        let mut lab = Lab::with_addresses(n);
        lab.vrps(&[("192.0.2.0/24", 24, 65000), ("2001:db8:1::/48", 48, 65000)])
            .await;
        let s = lab.peer("10.0.0.4", 65004, |peer| {
            replace_as(peer);
            peer.config.local_as.as_mut().unwrap().replace_as = false;
        });
        for prefix in [P4, P6] {
            lab.network(prefix).await;
            assert!(lab.advertised(prefix, s), "{prefix} at N={n}");
            assert_eq!(sent_path(&lab, prefix, s), "65100 65000", "{prefix}");
        }
    }
}

/// What `to` is sent from now on, straight to its socket: the neighbor's
/// channel, taken over. A soft-out writes there; a route that waits in
/// the update group's queue does not, in the lab.
pub(super) fn tap(
    lab: &mut Lab,
    to: usize,
) -> tokio::sync::mpsc::UnboundedReceiver<bytes::BytesMut> {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    lab.bgp.peers.get_mut_by_idx(to).unwrap().packet_tx = Some(tx);
    rx
}

pub(super) fn count(rx: &mut tokio::sync::mpsc::UnboundedReceiver<bytes::BytesMut>) -> usize {
    let mut n = 0;
    while rx.try_recv().is_ok() {
        n += 1;
    }
    n
}

/// A change of the VRPs is sent again to the neighbors whose policy
/// reads the state of the route as sent, for the prefixes it changed
/// and no other — not to a neighbor whose policy reads the stored
/// state, nor to one with `replace-as` and no `match rpki`.
#[tokio::test]
async fn a_change_of_vrps_is_sent_again_where_the_state_as_sent_is_read() {
    for n in SHARDS {
        let mut lab = Lab::with_addresses(n);
        let ours = [("192.0.2.0/24", 24, 65000), ("2001:db8:1::/48", 48, 65000)];
        lab.vrps(&ours).await;
        let s = lab.peer("10.0.0.4", 65004, replace_as);
        let t = lab.peer("10.0.0.5", 65005, strict);
        let u = lab.peer("10.0.0.6", 65006, |peer| {
            peer.config.local_as = Some(LocalAs {
                as_number: 65100,
                no_prepend: false,
                replace_as: true,
                dual_as: false,
            });
        });
        // Two prefixes a family, with attributes of their own: each would
        // go out in an UPDATE of its own.
        for prefix in [P4, P6] {
            lab.network(prefix).await;
        }
        for prefix in ["198.51.100.0/24", "2001:db8:2::/48"] {
            lab.redistribute(prefix).await;
        }
        for prefix in ["198.51.100.0/24", "2001:db8:2::/48"] {
            assert!(lab.advertised(prefix, s), "{prefix} at N={n}");
        }
        for prefix in [P4, P6] {
            assert!(!lab.advertised(prefix, s), "{prefix} at N={n}");
            assert!(lab.advertised(prefix, t), "{prefix} at N={n}");
        }
        let mut sent: Vec<_> = [s, t, u].map(|to| tap(&mut lab, to)).into();

        // Inside P4 and P6 alone, and the stored states stay valid.
        lab.vrps(&[
            ("192.0.2.0/24", 24, 65000),
            ("192.0.2.0/24", 24, 65100),
            ("2001:db8:1::/48", 48, 65000),
            ("2001:db8:1::/48", 48, 65100),
        ])
        .await;
        for prefix in [P4, P6] {
            assert_eq!(lab.own_state(prefix, 0), Some(Valid), "{prefix} at N={n}");
            assert!(lab.advertised(prefix, s), "{prefix} at N={n}");
        }
        assert_eq!(count(&mut sent[0]), 2, "S: P4 and P6, at N={n}");
        assert_eq!(count(&mut sent[1]), 0, "T at N={n}");
        assert_eq!(count(&mut sent[2]), 0, "U at N={n}");
    }
}

/// The state as sent is that of IPv4 and IPv6 unicast: a labeled IPv6
/// route, whose state is not-found (PR 8d), is judged by that, toward a
/// neighbor with `replace-as` too.
#[tokio::test]
async fn a_labeled_route_keeps_the_state_it_has() {
    use crate::bgp::route::route_apply_policy_out_v6;
    use crate::rpki::Validity;
    const LABEL_V6: AfiSafi = AfiSafi {
        afi: Afi::Ip6,
        safi: Safi::MplsLabel,
    };
    let mut lab = Lab::new(1);
    lab.vrps(&[("2001:db8:1::/48", 48, 65000)]).await;
    let s = lab.peer("10.0.0.4", 65004, |peer| {
        replace_as(peer);
        bind(peer, LABEL_V6, InOut::Output, deny(Invalid));
    });
    let peer = lab.bgp.peers.get_by_idx(s).unwrap();
    let nlri = Ipv6Nlri {
        id: 0,
        prefix: P6.parse().unwrap(),
    };
    let sent = BgpAttr {
        aspath: Some("65100".parse().unwrap()),
        ..Default::default()
    };
    let out =
        |fam| route_apply_policy_out_v6(peer, fam, &nlri, sent.clone(), 0, 0, Validity::default());
    assert!(out(V6U).is_none(), "unicast: invalid as sent");
    assert!(out(LABEL_V6).is_some(), "labeled: not-found");
}

/// A neighbor whose session is not up is sent nothing when the VRPs
/// change: it holds nothing, and is given what it should have when its
/// session comes up.
#[tokio::test]
async fn a_neighbor_whose_session_is_down_is_not_sent_a_change_of_vrps() {
    for n in SHARDS {
        let mut lab = Lab::with_addresses(n);
        lab.vrps(&[("192.0.2.0/24", 24, 65000), ("2001:db8:1::/48", 48, 65000)])
            .await;
        let s = lab.peer("10.0.0.4", 65004, replace_as);
        for prefix in [P4, P6] {
            lab.network(prefix).await;
            assert!(!lab.advertised(prefix, s), "{prefix} at N={n}");
        }
        lab.bgp.peers.get_mut_by_idx(s).unwrap().state = State::Active;
        lab.vrps(&[
            ("192.0.2.0/24", 24, 65000),
            ("192.0.2.0/24", 24, 65100),
            ("2001:db8:1::/48", 48, 65000),
            ("2001:db8:1::/48", 48, 65100),
        ])
        .await;
        for prefix in [P4, P6] {
            assert!(!lab.advertised(prefix, s), "{prefix} at N={n}");
        }
    }
}
