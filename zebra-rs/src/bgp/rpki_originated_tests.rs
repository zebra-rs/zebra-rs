//! Origin validation of the routes this router originates itself: a
//! `network`, a redistributed route (RFC 8481 section 4).
//!
//! Such a route has no AS_PATH, so its origin is the router's own AS.
//! It is in the Loc-RIB alone: it gets its state where it is put in,
//! and a change of the VRPs finds it there. Its state has one reader,
//! outbound policy.
//!
//! On the lab of `bgp/rpki_tests.rs`, at one shard and with a pool.

use super::*;
use crate::bgp::route::ORIGINATED_PEER;
use crate::rib::RibType;

/// The path-id a redistributed static route is stored under, beside
/// the 0 of a `network`.
const STATIC: u32 = 2;

impl Lab {
    /// A lab whose sessions leave from an interface that has an IPv6
    /// address beside the IPv4 one. An originated route has no next
    /// hop of its own, and an IPv6 one goes to a neighbor only with
    /// this router's address of that family as its next hop.
    pub(super) fn with_addresses(n: usize) -> Self {
        let mut lab = Self::new(n);
        for addr in ["10.0.0.99/24", "2001:db8:ffff::99/64"] {
            lab.bgp.interface_addrs.record(&crate::rib::link::LinkAddr {
                addr: addr.parse().unwrap(),
                ifindex: 5,
                fib: true,
                ..Default::default()
            });
        }
        lab
    }

    /// `network <prefix>`.
    pub(super) async fn network(&mut self, prefix: &str) {
        match prefix.parse::<IpNet>().unwrap() {
            IpNet::V4(p) => self.bgp.route_add(p),
            IpNet::V6(p) => self.bgp.route_add_v6(p),
        }
        self.settle().await;
    }

    /// `no network <prefix>`.
    async fn no_network(&mut self, prefix: &str) {
        match prefix.parse::<IpNet>().unwrap() {
            IpNet::V4(p) => self.bgp.route_del(p),
            IpNet::V6(p) => self.bgp.route_del_v6(p),
        }
        self.settle().await;
    }

    /// A static route to `prefix` comes in by `redistribute static`.
    pub(super) async fn redistribute(&mut self, prefix: &str) {
        match prefix.parse::<IpNet>().unwrap() {
            IpNet::V4(p) => self.bgp.route_redist_inject(RibType::Static, p, 10),
            IpNet::V6(p) => self.bgp.route_redist_inject_v6(RibType::Static, p, 10),
        }
        self.settle().await;
    }

    /// The Loc-RIB row of `prefix` this router originated under
    /// path-id `id`, in the table main reads.
    fn own(&self, prefix: &str, id: u32) -> Option<BgpRib> {
        let rows = match prefix.parse::<IpNet>().unwrap() {
            IpNet::V4(p) => self.bgp.shard.v4.0.get(&p),
            IpNet::V6(p) => self.bgp.shard.v6.0.get(&p),
        };
        rows.and_then(|rows| {
            rows.iter()
                .find(|row| row.ident == ORIGINATED_PEER && row.remote_id == id)
                .cloned()
        })
    }

    /// The IPv4 and IPv6 unicast routes queued to go out to the
    /// update groups since the last call. The queue is sent when the
    /// group's timer fires, which it does not in the lab: it is emptied
    /// here.
    pub(super) fn queued(&mut self) -> usize {
        let mut queued = 0;
        for groups in self.bgp.update_groups.values_mut() {
            for group in groups.groups.values_mut() {
                queued += group.cache_ipv4.values().map(|b| b.len()).sum::<usize>();
                queued += group.cache_ipv6.values().map(|b| b.len()).sum::<usize>();
                group.cache_ipv4.clear();
                group.cache_ipv4_rev.clear();
                group.cache_ipv6.clear();
                group.cache_ipv6_rev.clear();
            }
        }
        queued
    }

    /// The state of that row.
    pub(super) fn own_state(&self, prefix: &str, id: u32) -> Option<RpkiState> {
        self.own(prefix, id).map(|row| row.rpki.origin)
    }
}

/// A route this router originates is validated as it is put into the
/// Loc-RIB, with the router's own AS as its origin: valid where a VRP
/// names that AS, invalid where the VRPs that cover it name another,
/// not-found where none covers it. A `network` and a redistributed
/// route alike, in both families.
#[tokio::test]
async fn an_originated_route_is_validated_against_the_routers_own_as() {
    for n in SHARDS {
        let mut lab = Lab::with_addresses(n);
        lab.vrps(&[
            ("192.0.2.0/24", 24, 65000),
            ("198.51.100.0/24", 24, 65009),
            ("10.20.0.0/16", 24, 65000),
            ("10.30.0.0/16", 16, 65000),
            ("2001:db8:1::/48", 48, 65000),
            ("2001:db8:2::/48", 48, 65009),
            ("2001:db8:20::/48", 64, 65000),
        ])
        .await;
        for (prefix, state) in [
            ("192.0.2.0/24", Valid),
            ("198.51.100.0/24", Invalid),
            ("203.0.113.0/24", NotFound),
            ("2001:db8:1::/48", Valid),
            ("2001:db8:2::/48", Invalid),
            ("2001:db8:3::/48", NotFound),
        ] {
            lab.network(prefix).await;
            assert_eq!(lab.own_state(prefix, 0), Some(state), "{prefix} at N={n}");
            assert_eq!(lab.best_state(prefix), Some(state), "{prefix} at N={n}");
        }
        for (prefix, state) in [
            ("10.20.1.0/24", Valid),
            // Longer than the VRP lets its AS announce.
            ("10.30.1.0/24", Invalid),
            ("10.40.1.0/24", NotFound),
            ("2001:db8:20:1::/64", Valid),
            ("2001:db8:2:1::/64", Invalid),
        ] {
            lab.redistribute(prefix).await;
            assert_eq!(
                lab.own_state(prefix, STATIC),
                Some(state),
                "{prefix} at N={n}"
            );
        }
        // No neighbor sent these: there is no AS_PATH to verify.
        let row = lab.own("192.0.2.0/24", 0).unwrap();
        assert_eq!(row.rpki.aspa, crate::rpki::AspaState::Unverified, "N={n}");
    }
}

/// The origin is the AS of `router bgp`, as it is for a received route
/// with an empty AS_PATH.
#[tokio::test]
async fn the_configured_as_is_the_origin_of_an_originated_route() {
    for n in SHARDS {
        let mut lab = Lab::with_addresses(n);
        let line = |asn: &str| crate::config::Args([asn.to_string()].into());
        crate::bgp::config::config_global_asn_for_test(&mut lab.bgp, line("65010"));
        lab.vrps(&[("192.0.2.0/24", 24, 65010), ("2001:db8:1::/48", 48, 65010)])
            .await;
        for prefix in [P4, P6] {
            lab.network(prefix).await;
            assert_eq!(lab.own_state(prefix, 0), Some(Valid), "{prefix} at N={n}");
        }
    }
}

/// Without `rpki` nothing is looked up for an originated route either.
#[tokio::test]
async fn without_rpki_an_originated_route_is_not_found() {
    for n in SHARDS {
        let mut lab = Lab::with_addresses(n);
        for prefix in [P4, P6] {
            lab.network(prefix).await;
            assert_eq!(
                lab.own_state(prefix, 0),
                Some(NotFound),
                "{prefix} at N={n}"
            );
        }
    }
}

/// A change of the VRPs reaches a route that was originated before it.
/// Where no outbound policy reads the state, the row is the one that
/// was there with another state on it: nothing is selected again,
/// nothing goes to the RIB, nothing is advertised.
#[tokio::test]
async fn a_change_of_vrps_reaches_an_originated_route_where_it_lies() {
    for n in SHARDS {
        let mut lab = Lab::with_addresses(n);
        let c = lab.peer("10.0.0.4", 65004, |_| {});
        for prefix in [P4, P6] {
            lab.network(prefix).await;
            assert_eq!(lab.own_state(prefix, 0), Some(NotFound), "{prefix}");
            assert!(lab.advertised(prefix, c), "{prefix} at N={n}");
        }
        let before: Vec<BgpRib> = [P4, P6].map(|p| lab.own(p, 0).unwrap()).to_vec();
        // Drain what the RIB was sent so far.
        lab.installed(P4);
        // An originated route that wins is taken out of the FIB each
        // time it is put into the Loc-RIB: a route originated again
        // shows there.
        assert!(lab.rib.try_recv().is_err());
        assert!(lab.queued() > 0, "N={n}");

        for (asn, state) in [(65000, Valid), (65009, Invalid)] {
            lab.vrps(&[("192.0.2.0/24", 24, asn), ("2001:db8:1::/48", 48, asn)])
                .await;
            for (prefix, old) in [P4, P6].iter().zip(&before) {
                let row = lab.own(prefix, 0).unwrap();
                assert_eq!(row.rpki.origin, state, "{prefix} at N={n}");
                assert_eq!(lab.best_state(prefix), Some(state), "{prefix} at N={n}");
                assert!(std::sync::Arc::ptr_eq(&row.attr, &old.attr), "{prefix}");
                assert_eq!(row.local_id, old.local_id, "{prefix}");
                assert!(row.best_path, "{prefix}");
                assert!(lab.advertised(prefix, c), "{prefix} at N={n}");
            }
        }
        lab.vrps(&[]).await;
        for prefix in [P4, P6] {
            assert_eq!(lab.own_state(prefix, 0), Some(NotFound), "{prefix}");
        }
        assert!(
            lab.rib.try_recv().is_err(),
            "nothing was sent to the RIB at N={n}"
        );
        assert_eq!(lab.queued(), 0, "nothing is to go to C at N={n}");
        // A route that is to go out shows there.
        for prefix in ["198.51.100.0/24", "2001:db8:2::/48"] {
            lab.network(prefix).await;
            assert_eq!(lab.queued(), 1, "{prefix} is to go out at N={n}");
        }
    }
}

/// `match rpki` on an outbound policy reads the state of an originated
/// route as it reads that of a received one, and follows it: the route
/// is withdrawn from the neighbor whose policy turns an invalid one
/// away when the VRPs make it invalid, and advertised again when they
/// no longer do. The outbound policies that count are those of the
/// route's own address family.
#[tokio::test]
async fn outbound_policy_follows_the_state_of_an_originated_route() {
    for n in SHARDS {
        for (bound, follows, other) in [(V4U, P4, P6), (V6U, P6, P4)] {
            let at = format!("N={n}, the policy on {follows}'s family");
            let mut lab = Lab::with_addresses(n);
            let strict = lab.peer("10.0.0.4", 65004, |peer| {
                bind(peer, bound, InOut::Output, deny(Invalid));
            });
            let open = lab.peer("10.0.0.5", 65005, |_| {});
            for prefix in [P4, P6] {
                lab.network(prefix).await;
                assert!(lab.advertised(prefix, strict), "{prefix} at {at}");
                assert!(lab.advertised(prefix, open), "{prefix} at {at}");
            }
            let ids = [P4, P6].map(|p| lab.own(p, 0).unwrap().local_id);

            lab.vrps(&[("192.0.2.0/24", 24, 65009), ("2001:db8:1::/48", 48, 65009)])
                .await;
            for prefix in [P4, P6] {
                assert_eq!(lab.own_state(prefix, 0), Some(Invalid), "{prefix} at {at}");
                assert_eq!(lab.best_state(prefix), Some(Invalid), "{prefix} at {at}");
                assert!(lab.advertised(prefix, open), "{prefix} at {at}");
            }
            assert!(!lab.advertised(follows, strict), "withdrawn at {at}");
            assert!(lab.advertised(other, strict), "{other} stays at {at}");

            lab.vrps(&[]).await;
            for (prefix, id) in [P4, P6].iter().zip(ids) {
                assert_eq!(lab.own_state(prefix, 0), Some(NotFound), "{prefix} at {at}");
                assert!(lab.advertised(prefix, strict), "{prefix} is back at {at}");
                // The route is the one it was to an ADD-PATH neighbor.
                assert_eq!(lab.own(prefix, 0).unwrap().local_id, id, "{prefix} at {at}");
            }
        }
    }
}

/// A neighbor whose policy turns an invalid route away is not sent an
/// originated one that is invalid when it is originated, nor when the
/// session comes up later.
#[tokio::test]
async fn an_invalid_originated_route_is_not_sent_where_policy_turns_it_away() {
    for n in SHARDS {
        let mut lab = Lab::with_addresses(n);
        lab.vrps(&[
            ("192.0.2.0/24", 24, 65009),
            ("2001:db8:1::/48", 48, 65009),
            ("198.51.100.0/24", 24, 65000),
            ("2001:db8:2::/48", 48, 65000),
        ])
        .await;
        let strict = lab.peer("10.0.0.4", 65004, |peer| {
            bind(peer, V4U, InOut::Output, deny(Invalid));
            bind(peer, V6U, InOut::Output, deny(Invalid));
        });
        for prefix in [P4, P6, "198.51.100.0/24", "2001:db8:2::/48"] {
            lab.network(prefix).await;
        }
        let late = lab.peer("10.0.0.6", 65006, |peer| {
            bind(peer, V4U, InOut::Output, deny(Invalid));
            bind(peer, V6U, InOut::Output, deny(Invalid));
        });
        lab.sync(late);
        lab.settle().await;
        for to in [strict, late] {
            for prefix in [P4, P6] {
                assert!(!lab.advertised(prefix, to), "{prefix} at N={n}");
            }
            for prefix in ["198.51.100.0/24", "2001:db8:2::/48"] {
                assert!(lab.advertised(prefix, to), "{prefix} at N={n}");
            }
        }
    }
}

/// A `network` and a redistributed route to one prefix are two rows,
/// and each is brought up to date: in place, and where a policy reads
/// the state.
#[tokio::test]
async fn a_network_and_a_redistributed_route_to_one_prefix_both_follow() {
    for n in SHARDS {
        for read in [false, true] {
            let at = format!("N={n}, read by a policy: {read}");
            let mut lab = Lab::with_addresses(n);
            lab.peer("10.0.0.4", 65004, |peer| {
                if read {
                    bind(peer, V4U, InOut::Output, deny(Invalid));
                    bind(peer, V6U, InOut::Output, deny(Invalid));
                }
            });
            for prefix in [P4, P6] {
                lab.network(prefix).await;
                lab.redistribute(prefix).await;
            }
            lab.vrps(&[("192.0.2.0/24", 24, 65000), ("2001:db8:1::/48", 48, 65000)])
                .await;
            for prefix in [P4, P6] {
                assert_eq!(lab.own_state(prefix, 0), Some(Valid), "{prefix} at {at}");
                assert_eq!(
                    lab.own_state(prefix, STATIC),
                    Some(Valid),
                    "{prefix} at {at}"
                );
                // The redistributed row keeps what it carries.
                let row = lab.own(prefix, STATIC).unwrap();
                assert_eq!(row.attr.med.as_ref().map(|m| m.med), Some(10), "{at}");
            }
        }
    }
}

/// Only the originated routes inside a changed VRP's prefix are looked
/// at: one outside keeps the state it has.
#[tokio::test]
async fn only_the_originated_routes_inside_a_changed_prefix_are_looked_at() {
    for n in SHARDS {
        for read in [false, true] {
            let at = format!("N={n}, read by a policy: {read}");
            let mut lab = Lab::with_addresses(n);
            lab.peer("10.0.0.4", 65004, |peer| {
                if read {
                    bind(peer, V4U, InOut::Output, deny(Invalid));
                    bind(peer, V6U, InOut::Output, deny(Invalid));
                }
            });
            let all = [
                "192.0.2.0/24",
                "192.0.2.128/25",
                "198.51.100.0/24",
                P6,
                "2001:db8:2::/48",
            ];
            for prefix in all {
                lab.network(prefix).await;
            }
            // VRPs the instance is not told of, for every prefix; then
            // it is told of a change inside two of them.
            lab.rpki.set_statics_for_test(&[
                ("192.0.2.0/24", 24, 65000),
                ("198.51.100.0/24", 24, 65000),
                ("2001:db8:1::/48", 48, 65009),
                ("2001:db8:2::/48", 48, 65009),
            ]);
            while lab.bgp.rpki_rx.try_recv().is_ok() {}
            for prefix in all {
                assert_eq!(lab.own_state(prefix, 0), Some(NotFound), "stale, {at}");
            }
            lab.bgp.process_rpki_msg(crate::rpki::RpkiRx::Changed {
                v4: vec!["192.0.2.0/24".parse::<Ipv4Net>().unwrap()].into(),
                v6: vec![P6.parse::<Ipv6Net>().unwrap()].into(),
            });
            lab.settle().await;
            assert_eq!(lab.own_state("192.0.2.0/24", 0), Some(Valid), "{at}");
            // Longer than the VRP's max-length.
            assert_eq!(lab.own_state("192.0.2.128/25", 0), Some(Invalid), "{at}");
            assert_eq!(lab.own_state(P6, 0), Some(Invalid), "{at}");
            assert_eq!(
                lab.own_state("198.51.100.0/24", 0),
                Some(NotFound),
                "outside, {at}"
            );
            assert_eq!(
                lab.own_state("2001:db8:2::/48", 0),
                Some(NotFound),
                "outside, {at}"
            );

            // "Anything may have changed" looks at all of them.
            lab.bgp.process_rpki_msg(crate::rpki::RpkiRx::ChangedAll);
            lab.settle().await;
            assert_eq!(lab.own_state("198.51.100.0/24", 0), Some(Valid), "{at}");
            assert_eq!(lab.own_state("2001:db8:2::/48", 0), Some(Invalid), "{at}");
        }
    }
}

/// A received route to the same prefix has its own row and its own
/// state, by its own AS_PATH: the walk of the originated routes does
/// not touch it, and the walk of the Adj-RIB-In does not touch the
/// originated one.
#[tokio::test]
async fn a_received_route_to_the_same_prefix_keeps_its_own_state() {
    for n in SHARDS {
        let mut lab = Lab::with_addresses(n);
        let a = lab.peer(NH4, 65002, |_| {});
        for (prefix, nh) in [(P4, NH4), (P6, NH6)] {
            lab.announce(a, prefix, "65002 65001", nh).await;
            lab.resolve(nh, true).await;
            lab.network(prefix).await;
        }
        lab.vrps(&[("192.0.2.0/24", 24, 65000), ("2001:db8:1::/48", 48, 65000)])
            .await;
        for prefix in [P4, P6] {
            assert_eq!(lab.own_state(prefix, 0), Some(Valid), "{prefix} at N={n}");
            assert_eq!(lab.state(prefix, a), Some(Invalid), "{prefix} at N={n}");
        }
        lab.vrps(&[("192.0.2.0/24", 24, 65001), ("2001:db8:1::/48", 48, 65001)])
            .await;
        for prefix in [P4, P6] {
            assert_eq!(lab.own_state(prefix, 0), Some(Invalid), "{prefix} at N={n}");
            assert_eq!(lab.state(prefix, a), Some(Valid), "{prefix} at N={n}");
        }
    }
}

/// A `network` taken out is not put back by a change of the VRPs that
/// cover it.
#[tokio::test]
async fn a_network_taken_out_is_not_brought_back() {
    for n in SHARDS {
        let mut lab = Lab::with_addresses(n);
        let strict = lab.peer("10.0.0.4", 65004, |peer| {
            bind(peer, V4U, InOut::Output, deny(Invalid));
            bind(peer, V6U, InOut::Output, deny(Invalid));
        });
        for prefix in [P4, P6] {
            lab.network(prefix).await;
            lab.no_network(prefix).await;
            assert!(!lab.advertised(prefix, strict), "{prefix} at N={n}");
        }
        lab.vrps(&[("192.0.2.0/24", 24, 65000), ("2001:db8:1::/48", 48, 65000)])
            .await;
        for prefix in [P4, P6] {
            assert!(lab.own(prefix, 0).is_none(), "{prefix} at N={n}");
            assert!(!lab.advertised(prefix, strict), "{prefix} at N={n}");
        }
    }
}

/// `show bgp` has the state of an originated route in its column, and
/// `show bgp rpki <state>` lists it.
#[tokio::test]
async fn show_bgp_has_the_state_of_an_originated_route() {
    use crate::config::Args;
    for n in SHARDS {
        let mut lab = Lab::with_addresses(n);
        lab.vrps(&[("192.0.2.0/24", 24, 65000), ("2001:db8:1::/48", 48, 65009)])
            .await;
        lab.network(P4).await;
        lab.network(P6).await;
        let show = |lab: &Lab, path: &str, state: &str| {
            let f = lab.bgp.show_cb[path];
            f(&lab.bgp, Args([state.to_string()].into()), false).unwrap()
        };
        let out = show(&lab, "/show/bgp/rpki/ipv4", "valid");
        assert!(out.contains("192.0.2.0/24"), "N={n}:\n{out}");
        let out = show(&lab, "/show/bgp/rpki/ipv4", "not-found");
        assert!(!out.contains("192.0.2.0/24"), "N={n}:\n{out}");
        let out = show(&lab, "/show/bgp/rpki/ipv6", "invalid");
        assert!(out.contains("2001:db8:1::/48"), "N={n}:\n{out}");
        let table = lab.bgp.show_cb["/show/bgp/ipv4"];
        let out = table(&lab.bgp, Args(Default::default()), false).unwrap();
        assert!(out.contains("\nV"), "N={n}:\n{out}");
    }
}
