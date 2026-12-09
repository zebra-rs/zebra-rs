//! Origin validation of labeled-unicast routes (SAFI 4, `label-v4` and
//! `label-v6`): the received and the originated ones are given their
//! state, `match rpki` acts on it in the policies of the family, and a
//! change of the VRPs is followed. The family has tables of its own,
//! main's at every shard count; the AS_PATH is not verified against the
//! ASPA records (aspa-verification §5: IPv4 and IPv6 unicast only).
//!
//! On the lab of `bgp/rpki_tests.rs`, at one shard and with a pool.

use super::*;
use crate::bgp::route::{BgpRibType, ORIGINATED_PEER};
use crate::rib::RibType;
use bgp_packet::{Label, Labelv4Nlri, Labelv6Nlri};

const V4L: AfiSafi = AfiSafi {
    afi: Afi::Ip,
    safi: Safi::MplsLabel,
};
const V6L: AfiSafi = AfiSafi {
    afi: Afi::Ip6,
    safi: Safi::MplsLabel,
};

/// The VRPs of the scenarios: `P4` / `P6` valid from AS 65001,
/// `198.51.100.0/24` / `2001:db8:2::/48` invalid from it, anything
/// else not-found.
const VRPS: [(&str, u8, u32); 4] = [
    ("192.0.2.0/24", 24, 65001),
    ("198.51.100.0/24", 24, 65009),
    ("2001:db8:1::/48", 48, 65001),
    ("2001:db8:2::/48", 48, 65009),
];

/// The VRPs that make `P4` and `P6` invalid from AS 65001.
const INVALID: [(&str, u8, u32); 2] = [("192.0.2.0/24", 24, 65009), ("2001:db8:1::/48", 48, 65009)];

impl Lab {
    /// [`Lab::peer`] with labeled unicast of both families as well.
    fn labeled_peer(
        &mut self,
        addr: &str,
        remote_as: u32,
        policy: impl FnOnce(&mut Peer),
    ) -> usize {
        self.peer(addr, remote_as, |peer| {
            for fam in [V4L, V6L] {
                let entry = peer
                    .cap_map
                    .entries
                    .entry(CapMultiProtocol::new(&fam.afi, &fam.safi))
                    .or_default();
                entry.send = true;
                entry.recv = true;
            }
            policy(peer);
        })
    }

    /// `from` sends `prefix` as a labeled-unicast route, with AS_PATH
    /// `path`, next hop `nh`, and the attribute changed by `edit`.
    async fn announce_labeled_with(
        &mut self,
        from: usize,
        prefix: &str,
        path: &str,
        nh: &str,
        edit: impl FnOnce(&mut BgpAttr),
    ) {
        let mut attr = BgpAttr {
            origin: Some(Origin::Igp),
            aspath: Some(As4Path::from_str(path).unwrap()),
            ..Default::default()
        };
        edit(&mut attr);
        let label = Label::new(16000, 0, true);
        let mut packet = UpdatePacket::new();
        packet.mp_update = Some(match prefix.parse::<IpNet>().unwrap() {
            IpNet::V4(prefix) => MpReachAttr::Labelv4 {
                snpa: 0,
                nhop: nh.parse().unwrap(),
                updates: vec![Labelv4Nlri {
                    label,
                    nlri: Ipv4Nlri { id: 0, prefix },
                }],
            },
            IpNet::V6(prefix) => MpReachAttr::Labelv6 {
                snpa: 0,
                nhop: nh.parse().unwrap(),
                updates: vec![Labelv6Nlri {
                    label,
                    nlri: Ipv6Nlri { id: 0, prefix },
                }],
            },
        });
        packet.bgp_attr = Some(attr);
        self.receive(from, packet);
        self.settle().await;
    }

    /// [`Self::announce_labeled_with`], the attribute as it is.
    async fn announce_labeled(&mut self, from: usize, prefix: &str, path: &str, nh: &str) {
        self.announce_labeled_with(from, prefix, path, nh, |_| {})
            .await;
    }

    /// The labeled-unicast Loc-RIB row of `prefix` from `from`; `None`
    /// when inbound policy kept the route out.
    fn labeled_row(&self, prefix: &str, from: usize) -> Option<BgpRib> {
        let rows = match prefix.parse::<IpNet>().unwrap() {
            IpNet::V4(p) => self.bgp.shard.v4lu.0.get(&p),
            IpNet::V6(p) => self.bgp.shard.v6lu.0.get(&p),
        };
        rows.and_then(|rows| rows.iter().find(|row| row.ident == from).cloned())
    }

    /// The state on that row.
    fn labeled_state(&self, prefix: &str, from: usize) -> Option<RpkiState> {
        self.labeled_row(prefix, from).map(|row| row.rpki.origin)
    }

    /// The state on the selected labeled-unicast row of `prefix`.
    fn labeled_best_state(&self, prefix: &str) -> Option<RpkiState> {
        match prefix.parse::<IpNet>().unwrap() {
            IpNet::V4(p) => self.bgp.shard.v4lu.1.get(&p).map(|row| row.rpki.origin),
            IpNet::V6(p) => self.bgp.shard.v6lu.1.get(&p).map(|row| row.rpki.origin),
        }
    }

    /// The state on the labeled-unicast Adj-RIB-In row of `prefix` from
    /// `from`.
    fn labeled_received(&self, prefix: &str, from: usize) -> Option<RpkiState> {
        let adj_in = self.bgp.shard.adj_in(from)?;
        let rows = match prefix.parse::<IpNet>().unwrap() {
            IpNet::V4(p) => adj_in.v4lu.0.get(&p),
            IpNet::V6(p) => adj_in.v6lu.0.get(&p),
        };
        rows.and_then(|rows| rows.first())
            .map(|row| row.rpki.origin)
    }

    /// Whether `to` holds `prefix` in its labeled-unicast Adj-RIB-Out.
    fn labeled_advertised(&self, prefix: &str, to: usize) -> bool {
        let peer = self.bgp.peers.get_by_idx(to).unwrap();
        match prefix.parse::<IpNet>().unwrap() {
            IpNet::V4(p) => peer.adj_out.v4lu.0.contains_key(&p),
            IpNet::V6(p) => peer.adj_out.v6lu.0.contains_key(&p),
        }
    }

    /// The labeled-unicast routes the neighbor was sent, as they were
    /// sent: their count in both families.
    fn labeled_sent(&self, to: usize) -> usize {
        let peer = self.bgp.peers.get_by_idx(to).unwrap();
        peer.adj_out.v4lu.0.len() + peer.adj_out.v6lu.0.len()
    }
}

/// The next hop a labeled route of `prefix` is sent with in the lab.
fn nh(prefix: &str) -> &'static str {
    if prefix.contains(':') { NH6 } else { NH4 }
}

/// A received labeled-unicast route is given its state on receipt, on
/// the Adj-RIB-In row and on the Loc-RIB row, in both families — and
/// nothing but a policy acts on it: an invalid route is selected and
/// advertised like any other (RFC 8481 section 5).
#[tokio::test]
async fn a_received_labeled_route_is_given_its_state() {
    for n in SHARDS {
        let mut lab = Lab::new(n);
        let a = lab.labeled_peer(NH4, 65002, |_| {});
        let c = lab.labeled_peer("10.0.0.4", 65004, |_| {});
        lab.vrps(&VRPS).await;
        for (prefix, want) in [
            (P4, Valid),
            ("198.51.100.0/24", Invalid),
            ("203.0.113.0/24", NotFound),
            (P6, Valid),
            ("2001:db8:2::/48", Invalid),
            ("2001:db8:3::/48", NotFound),
        ] {
            lab.announce_labeled(a, prefix, "65002 65001", nh(prefix))
                .await;
            lab.resolve(nh(prefix), true).await;
            assert_eq!(
                lab.labeled_state(prefix, a),
                Some(want),
                "{prefix} at N={n}"
            );
            assert_eq!(
                lab.labeled_best_state(prefix),
                Some(want),
                "{prefix} at N={n}"
            );
            assert_eq!(
                lab.labeled_received(prefix, a),
                Some(want),
                "Adj-RIB-In row of {prefix} at N={n}"
            );
            assert!(lab.labeled_advertised(prefix, c), "{prefix} at N={n}");
            // The unicast tables are not where it went.
            assert_eq!(lab.state(prefix, a), None, "{prefix} at N={n}");
        }
        // Not verified against the ASPA records.
        let row = lab.labeled_row(P4, a).unwrap();
        assert_eq!(row.rpki.aspa, crate::rpki::AspaState::Unverified);
    }
}

/// `match rpki` on the inbound policy of the labeled family: what it
/// denies is kept out, and a change of VRPs runs the policy again from
/// the Adj-RIB-In — in, out, and in again — without a Route Refresh.
/// The inbound policy of the unicast family is not the one read.
#[tokio::test]
async fn a_change_of_vrps_runs_labeled_inbound_policy_again() {
    for n in SHARDS {
        let mut lab = Lab::new(n);
        let a = lab.labeled_peer(NH4, 65002, |peer| {
            bind(peer, V4L, InOut::Input, deny(Invalid));
            bind(peer, V6L, InOut::Input, deny(Invalid));
        });
        let c = lab.labeled_peer("10.0.0.4", 65004, |_| {});
        let unicast = lab.labeled_peer("10.0.0.5", 65005, |peer| {
            bind(peer, V4U, InOut::Input, deny(Invalid));
            bind(peer, V6U, InOut::Input, deny(Invalid));
        });
        lab.vrps(&INVALID).await;
        for prefix in [P4, P6] {
            lab.announce_labeled(a, prefix, "65002 65001", nh(prefix))
                .await;
            lab.announce_labeled(unicast, prefix, "65005 65001", nh(prefix))
                .await;
            lab.resolve(nh(prefix), true).await;
            assert_eq!(lab.labeled_state(prefix, a), None, "{prefix} at N={n}");
            assert_eq!(lab.labeled_received(prefix, a), Some(Invalid), "{prefix}");
            assert_eq!(
                lab.labeled_state(prefix, unicast),
                Some(Invalid),
                "{prefix} at N={n}"
            );
        }

        // The VRPs go: not-found, permitted.
        lab.vrps(&[]).await;
        lab.resolve(NH4, true).await;
        lab.resolve(NH6, true).await;
        for prefix in [P4, P6] {
            assert_eq!(
                lab.labeled_state(prefix, a),
                Some(NotFound),
                "{prefix} at N={n}"
            );
            assert!(lab.labeled_advertised(prefix, c), "{prefix} at N={n}");
        }

        // Valid, still permitted; then invalid again, withdrawn.
        lab.vrps(&VRPS).await;
        for prefix in [P4, P6] {
            assert_eq!(
                lab.labeled_state(prefix, a),
                Some(Valid),
                "{prefix} at N={n}"
            );
        }
        lab.vrps(&INVALID).await;
        for prefix in [P4, P6] {
            assert_eq!(
                lab.labeled_state(prefix, a),
                None,
                "{prefix} is out at N={n}"
            );
            assert_eq!(
                lab.labeled_state(prefix, unicast),
                Some(Invalid),
                "{prefix} at N={n}"
            );
        }

        let peer = lab.bgp.peers.get_by_idx(a).unwrap();
        assert_eq!(
            peer.counter[bgp_packet::BgpType::RouteRefresh as usize].sent,
            0,
            "no Route Refresh was sent at N={n}"
        );
    }
}

/// Where no policy of the family looks at the state, a change of it is
/// written on the rows and nothing else happens: the row is the one that
/// was there, and nothing is sent again — though a policy of the unicast
/// family looks.
#[tokio::test]
async fn a_labeled_state_no_policy_reads_is_set_in_place() {
    for n in SHARDS {
        let mut lab = Lab::new(n);
        let a = lab.labeled_peer(NH4, 65002, |peer| {
            bind(peer, V4U, InOut::Input, deny(Invalid));
            bind(peer, V6U, InOut::Input, deny(Invalid));
        });
        let c = lab.labeled_peer("10.0.0.4", 65004, |peer| {
            bind(peer, V4U, InOut::Output, deny(Invalid));
            bind(peer, V6U, InOut::Output, deny(Invalid));
        });
        for prefix in [P4, P6] {
            lab.announce_labeled(a, prefix, "65002 65001", nh(prefix))
                .await;
            lab.resolve(nh(prefix), true).await;
            assert!(lab.labeled_advertised(prefix, c), "{prefix} at N={n}");
        }
        let before: Vec<BgpRib> = [P4, P6].map(|p| lab.labeled_row(p, a).unwrap()).to_vec();
        while lab.rib.try_recv().is_ok() {}
        // What the neighbor was sent, as it was sent.
        let sent: Vec<BgpRib> = {
            let peer = lab.bgp.peers.get_by_idx(c).unwrap();
            [P4, P6]
                .map(|p| match p.parse::<IpNet>().unwrap() {
                    IpNet::V4(p) => peer.adj_out.v4lu.0[&p][0].clone(),
                    IpNet::V6(p) => peer.adj_out.v6lu.0[&p][0].clone(),
                })
                .to_vec()
        };

        lab.vrps(&INVALID).await;
        for (prefix, old) in [P4, P6].iter().zip(&before) {
            let row = lab.labeled_row(prefix, a).unwrap();
            assert_eq!(row.rpki.origin, Invalid, "{prefix} at N={n}");
            assert_eq!(lab.labeled_best_state(prefix), Some(Invalid), "{prefix}");
            assert_eq!(lab.labeled_received(prefix, a), Some(Invalid), "{prefix}");
            assert!(std::sync::Arc::ptr_eq(&row.attr, &old.attr), "{prefix}");
            assert_eq!(row.local_id, old.local_id, "{prefix}");
            assert!(row.best_path, "{prefix}");
        }
        assert!(
            lab.rib.try_recv().is_err(),
            "nothing was sent to the RIB at N={n}"
        );
        let peer = lab.bgp.peers.get_by_idx(c).unwrap();
        for (prefix, was) in [P4, P6].iter().zip(&sent) {
            let now = match prefix.parse::<IpNet>().unwrap() {
                IpNet::V4(p) => peer.adj_out.v4lu.0[&p][0].clone(),
                IpNet::V6(p) => peer.adj_out.v6lu.0[&p][0].clone(),
            };
            // The row of the Adj-RIB-Out holds the state it was sent
            // with: not sent again, it keeps the old one.
            assert_eq!(now.rpki.origin, was.rpki.origin, "{prefix} at N={n}");
            assert_eq!(now.rpki.origin, NotFound, "{prefix} at N={n}");
        }
    }
}

/// `match rpki` on the outbound policy of the labeled family: the route
/// stays in the Loc-RIB whatever its state, and is advertised or
/// withdrawn as the state changes — to the neighbor whose policy looks.
#[tokio::test]
async fn labeled_outbound_policy_follows_a_change_of_state() {
    for n in SHARDS {
        let mut lab = Lab::new(n);
        let a = lab.labeled_peer(NH4, 65002, |_| {});
        let strict = lab.labeled_peer("10.0.0.4", 65004, |peer| {
            bind(peer, V4L, InOut::Output, deny(Invalid));
            bind(peer, V6L, InOut::Output, deny(Invalid));
        });
        let open = lab.labeled_peer("10.0.0.5", 65005, |_| {});
        for prefix in [P4, P6] {
            lab.announce_labeled(a, prefix, "65002 65001", nh(prefix))
                .await;
            lab.resolve(nh(prefix), true).await;
            assert!(lab.labeled_advertised(prefix, strict), "{prefix} at N={n}");
            assert!(lab.labeled_advertised(prefix, open), "{prefix} at N={n}");
        }

        lab.vrps(&INVALID).await;
        for prefix in [P4, P6] {
            assert_eq!(
                lab.labeled_state(prefix, a),
                Some(Invalid),
                "{prefix} at N={n}"
            );
            assert!(!lab.labeled_advertised(prefix, strict), "{prefix} at N={n}");
            assert!(lab.labeled_advertised(prefix, open), "{prefix} at N={n}");
        }

        lab.vrps(&[]).await;
        for prefix in [P4, P6] {
            assert_eq!(
                lab.labeled_state(prefix, a),
                Some(NotFound),
                "{prefix} at N={n}"
            );
            assert!(
                lab.labeled_advertised(prefix, strict),
                "{prefix} is back at N={n}"
            );
        }

        // A neighbor that comes up later is sent what its policy lets
        // out: the session-up dump reads the state too.
        lab.vrps(&INVALID).await;
        let late = lab.labeled_peer("10.0.0.6", 65006, |peer| {
            bind(peer, V4L, InOut::Output, deny(Invalid));
            bind(peer, V6L, InOut::Output, deny(Invalid));
        });
        let (mut top, peers, _) = split(&mut lab.bgp);
        let peer = peers.get_mut_by_idx(late).unwrap();
        crate::bgp::route::route_sync_labelv4(peer, &mut top);
        crate::bgp::route::route_sync_labelv6(peer, &mut top);
        assert_eq!(lab.labeled_sent(late), 0, "N={n}");
    }
}

/// A route the router originates into the labeled family — `network`
/// under `label-v4` / `label-v6`, or redistributed — is validated
/// against the router's own AS (RFC 8481 section 4), and follows a
/// change of VRPs: in place while no outbound policy of the family reads
/// it, advertised or withdrawn where one does.
#[tokio::test]
async fn an_originated_labeled_route_is_validated() {
    for n in SHARDS {
        let mut lab = Lab::with_addresses(n);
        let strict = lab.labeled_peer("10.0.0.4", 65004, |peer| {
            bind(peer, V4L, InOut::Output, deny(Invalid));
            bind(peer, V6L, InOut::Output, deny(Invalid));
        });
        let open = lab.labeled_peer("10.0.0.5", 65005, |_| {});
        lab.vrps(&[
            ("192.0.2.0/24", 24, 65000),
            ("2001:db8:1::/48", 48, 65000),
            ("198.51.100.0/24", 24, 65009),
            ("2001:db8:2::/48", 48, 65009),
        ])
        .await;
        lab.bgp.route_add_label_v4(P4.parse().unwrap());
        lab.bgp.route_add_label_v6(P6.parse().unwrap());
        lab.bgp.route_redist_inject_labelv4(
            RibType::Static,
            "198.51.100.0/24".parse().unwrap(),
            10,
        );
        lab.bgp.route_redist_inject_labelv6(
            RibType::Static,
            "2001:db8:2::/48".parse().unwrap(),
            10,
        );
        lab.settle().await;
        for (prefix, want) in [
            (P4, Valid),
            (P6, Valid),
            ("198.51.100.0/24", Invalid),
            ("2001:db8:2::/48", Invalid),
        ] {
            let row = lab.labeled_row(prefix, ORIGINATED_PEER).unwrap();
            assert_eq!(row.typ, BgpRibType::Originated);
            assert_eq!(row.rpki.origin, want, "{prefix} at N={n}");
            assert_eq!(
                lab.labeled_advertised(prefix, strict),
                want == Valid,
                "{prefix} at N={n}"
            );
            assert!(lab.labeled_advertised(prefix, open), "{prefix} at N={n}");
        }

        // The VRPs turn: the valid ones invalid and the other way.
        lab.vrps(&[
            ("192.0.2.0/24", 24, 65009),
            ("2001:db8:1::/48", 48, 65009),
            ("198.51.100.0/24", 24, 65000),
            ("2001:db8:2::/48", 48, 65000),
        ])
        .await;
        for (prefix, want) in [
            (P4, Invalid),
            (P6, Invalid),
            ("198.51.100.0/24", Valid),
            ("2001:db8:2::/48", Valid),
        ] {
            let row = lab.labeled_row(prefix, ORIGINATED_PEER).unwrap();
            assert_eq!(row.rpki.origin, want, "{prefix} at N={n}");
            assert_eq!(lab.labeled_best_state(prefix), Some(want), "{prefix}");
            assert_eq!(
                lab.labeled_advertised(prefix, strict),
                want == Valid,
                "{prefix} at N={n}"
            );
            assert!(lab.labeled_advertised(prefix, open), "{prefix} at N={n}");
        }
    }
}

/// Without an outbound policy of the family that reads it, the state of
/// an originated labeled route changes in place: the row is the one that
/// was there, and nothing is sent again.
#[tokio::test]
async fn an_originated_labeled_state_no_policy_reads_is_set_in_place() {
    for n in SHARDS {
        let mut lab = Lab::with_addresses(n);
        let c = lab.labeled_peer("10.0.0.4", 65004, |peer| {
            bind(peer, V4U, InOut::Output, deny(Invalid));
            bind(peer, V6U, InOut::Output, deny(Invalid));
        });
        lab.bgp.route_add_label_v4(P4.parse().unwrap());
        lab.bgp.route_add_label_v6(P6.parse().unwrap());
        lab.settle().await;
        let before: Vec<BgpRib> = [P4, P6]
            .map(|p| lab.labeled_row(p, ORIGINATED_PEER).unwrap())
            .to_vec();
        assert!(before.iter().all(|row| row.rpki.origin == NotFound));

        lab.vrps(&[("192.0.2.0/24", 24, 65000), ("2001:db8:1::/48", 48, 65000)])
            .await;
        for (prefix, old) in [P4, P6].iter().zip(&before) {
            let row = lab.labeled_row(prefix, ORIGINATED_PEER).unwrap();
            assert_eq!(row.rpki.origin, Valid, "{prefix} at N={n}");
            assert_eq!(lab.labeled_best_state(prefix), Some(Valid), "{prefix}");
            assert_eq!(row.local_id, old.local_id, "{prefix}");
            assert!(lab.labeled_advertised(prefix, c), "{prefix} at N={n}");
        }
        let peer = lab.bgp.peers.get_by_idx(c).unwrap();
        assert_eq!(
            peer.adj_out.v4lu.0[&P4.parse::<Ipv4Net>().unwrap()][0]
                .rpki
                .origin,
            NotFound,
            "not sent again at N={n}"
        );
    }
}

/// A row of a neighbor whose session is down is given its state and not
/// received again: the receive path reads the live session.
#[tokio::test]
async fn a_labeled_row_of_a_neighbor_that_is_down_is_only_given_its_state() {
    let mut lab = Lab::new(1);
    let a = lab.labeled_peer(NH4, 65002, |peer| {
        bind(peer, V4L, InOut::Input, deny(Invalid));
        bind(peer, V6L, InOut::Input, deny(Invalid));
    });
    for prefix in [P4, P6] {
        lab.announce_labeled(a, prefix, "65002 65001", nh(prefix))
            .await;
        lab.resolve(nh(prefix), true).await;
        assert_eq!(lab.labeled_state(prefix, a), Some(NotFound));
    }

    lab.bgp.peers.get_mut_by_idx(a).unwrap().state = State::Active;
    lab.vrps(&INVALID).await;
    for prefix in [P4, P6] {
        assert_eq!(lab.labeled_state(prefix, a), Some(Invalid), "{prefix}");
        assert_eq!(lab.labeled_received(prefix, a), Some(Invalid), "{prefix}");
    }

    // Back up, and the route sent again: the policy sees it.
    lab.bgp.peers.get_mut_by_idx(a).unwrap().state = State::Established;
    for prefix in [P4, P6] {
        lab.announce_labeled(a, prefix, "65002 65001", nh(prefix))
            .await;
        assert_eq!(lab.labeled_state(prefix, a), None, "{prefix}");
    }
}

/// `rpki accept-state-community` holds for the labeled family too:
/// without VRPs the state is the one the route's community says, and
/// with them, this router's own. A change of VRPs that takes them all
/// away brings the said state back.
#[tokio::test]
async fn a_labeled_route_takes_its_state_from_the_community() {
    for n in SHARDS {
        let mut lab = Lab::new(n);
        let a = lab.labeled_peer("10.0.0.3", 65000, |peer| {
            peer.peer_type = PeerType::IBGP;
            peer.config.rpki_accept_state_community = true;
        });
        let invalid = |attr: &mut BgpAttr| {
            attr.ecom = Some(bgp_packet::ExtCommunity(
                [bgp_packet::ExtCommunityValue::origin_validation_state(2)].into(),
            ));
        };
        for prefix in [P4, P6] {
            let nh = if prefix == P4 { "10.0.0.3" } else { NH6 };
            lab.announce_labeled_with(a, prefix, "65001", nh, invalid)
                .await;
            assert_eq!(
                lab.labeled_state(prefix, a),
                Some(Invalid),
                "{prefix} at N={n}"
            );
        }
        lab.vrps(&VRPS).await;
        for prefix in [P4, P6] {
            assert_eq!(
                lab.labeled_state(prefix, a),
                Some(Valid),
                "{prefix} at N={n}"
            );
        }
        lab.vrps(&[]).await;
        for prefix in [P4, P6] {
            assert_eq!(
                lab.labeled_state(prefix, a),
                Some(Invalid),
                "{prefix} at N={n}"
            );
        }
    }
}

/// `show bgp labeled-unicast` has the column of validation codes and
/// the JSON key while `rpki` is in use, and neither before.
#[tokio::test]
async fn show_bgp_labeled_unicast_shows_the_state() {
    use crate::config::Args;
    let mut lab = Lab::new(1);
    let a = lab.labeled_peer(NH4, 65002, |_| {});
    for prefix in [P4, "198.51.100.0/24", P6] {
        lab.announce_labeled(a, prefix, "65002 65001", nh(prefix))
            .await;
    }
    let show = |lab: &Lab, json: bool| {
        lab.bgp.show_cb["/show/bgp/labeled-unicast"](&lab.bgp, Args(Default::default()), json)
            .unwrap()
    };
    let plain = show(&lab, false);
    assert!(plain.contains("\n    Network"), "{plain}");
    assert!(plain.contains("\n *>  192.0.2.0/24"), "{plain}");
    let json: serde_json::Value = serde_json::from_str(&show(&lab, true)).unwrap();
    assert!(json[0].get("rpki_validation_state").is_none(), "{json}");

    lab.vrps(&VRPS).await;
    let coded = show(&lab, false);
    assert!(coded.contains("\n     Network"), "{coded}");
    assert!(coded.contains("\nV *>  192.0.2.0/24"), "{coded}");
    assert!(coded.contains("\nI *>  198.51.100.0/24"), "{coded}");
    assert!(coded.contains("\nV *>  2001:db8:1::/48"), "{coded}");
    let json: serde_json::Value = serde_json::from_str(&show(&lab, true)).unwrap();
    let states: Vec<(&str, &str)> = json
        .as_array()
        .unwrap()
        .iter()
        .map(|route| {
            (
                route["prefix"].as_str().unwrap(),
                route["rpki_validation_state"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        states,
        [
            ("192.0.2.0/24", "valid"),
            ("198.51.100.0/24", "invalid"),
            ("2001:db8:1::/48", "valid"),
        ]
    );
}

/// An AddPath neighbor of the labeled family is sent each path its
/// outbound policy lets out, as the path comes and as its state changes.
#[tokio::test]
async fn a_labeled_addpath_neighbor_is_sent_the_paths_its_policy_lets_out() {
    for n in SHARDS {
        let mut lab = Lab::new(n);
        let a = lab.labeled_peer(NH4, 65002, |_| {});
        let c = lab.labeled_peer("10.0.0.4", 65004, |peer| {
            for fam in [V4L, V6L] {
                peer.opt.add_path.entry(fam).or_default().send = true;
                bind(peer, fam, InOut::Output, deny(Invalid));
            }
        });
        lab.vrps(&INVALID).await;
        for prefix in [P4, "203.0.113.0/24", P6, "2001:db8:3::/48"] {
            lab.announce_labeled(a, prefix, "65002 65001", nh(prefix))
                .await;
            lab.resolve(nh(prefix), true).await;
        }
        for prefix in ["203.0.113.0/24", "2001:db8:3::/48"] {
            assert!(lab.labeled_advertised(prefix, c), "{prefix} at N={n}");
        }
        for prefix in [P4, P6] {
            assert!(!lab.labeled_advertised(prefix, c), "{prefix} at N={n}");
        }

        lab.vrps(&[]).await;
        for prefix in [P4, P6] {
            assert!(
                lab.labeled_advertised(prefix, c),
                "{prefix} not-found at N={n}"
            );
        }
        lab.vrps(&INVALID).await;
        for prefix in [P4, P6] {
            assert!(
                !lab.labeled_advertised(prefix, c),
                "{prefix} invalid at N={n}"
            );
        }
    }
}
