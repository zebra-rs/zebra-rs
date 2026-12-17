//! The verification of AS_PATHs against the ASPA records
//! (draft-ietf-sidrops-aspa-verification), end to end inside one BGP
//! instance: a route received from a neighbor with a role is verified,
//! `match aspa` acts on the outcome, and a change of the records is
//! followed from the Adj-RIB-In — at one shard and with a pool.
//!
//! The lab is the one of the origin validation scenarios. The records
//! are installed the way a commit of `rpki aspa` installs them.

use super::*;
use crate::bgp::peer::OtcLocalRole;
use crate::rpki::{AspaState, RpkiRx};
use bgp_packet::BgpRole;

// What a row can say, as the lab's accessors return it: `None` there
// is a route inbound policy kept out of the Loc-RIB.
const VALID: Option<AspaState> = Some(AspaState::Valid);
const UNKNOWN: Option<AspaState> = Some(AspaState::Unknown);
const INVALID: Option<AspaState> = Some(AspaState::Invalid);
const UNVERIFIED: Option<AspaState> = Some(AspaState::Unverified);

/// The path every scenario's neighbor 65002 sends unless it says
/// otherwise: 65001 is the origin, 65002 the neighbor. This router is
/// 65002's provider, so the path is read by the upstream procedure and
/// its one hop has to be attested: 65002 a provider of 65001.
const PATH: &str = "65002 65001";

/// Records under which [`PATH`] is valid: 65001 names 65002.
const ATTESTED: &[(u32, &[u32])] = &[(65001, &[65002])];
/// Records under which it is invalid: 65001 names another AS only.
const DENIED: &[(u32, &[u32])] = &[(65001, &[65003])];
/// Records under which it is unknown: 65001 has none. The record of an
/// AS that is on no path keeps the verification in use.
const SILENT: &[(u32, &[u32])] = &[(65099, &[65098])];

/// What this router is to the neighbor: its `otc-local-role`.
fn role(peer: &mut Peer, role: BgpRole) {
    peer.config.otc_local_role = Some(OtcLocalRole {
        role,
        strict: false,
    });
}

/// `match aspa <state>` → deny, anything else permitted.
fn deny_aspa(state: AspaState) -> PolicyList {
    let mut list = PolicyList::default();
    list.entry(10).match_aspa = Some(state);
    list.entry(10).action = PolicyAction::Deny;
    list.entry(20).action = PolicyAction::Permit;
    list
}

/// The message that names `asns` as the customer ASes whose providers
/// changed.
fn customers(asns: &[u32]) -> RpkiRx {
    RpkiRx::AspaChanged {
        customers: asns.into(),
    }
}

impl Lab {
    /// Make `records` (customer AS, its provider ASes) the configured
    /// ASPA records, and let BGP act on what the RPKI task tells it.
    /// Returns what it told.
    async fn aspas(&mut self, records: &[(u32, &[u32])]) -> Vec<RpkiRx> {
        self.rpki.set_aspas_for_test(records);
        self.deliver().await
    }

    /// The outcome on the Loc-RIB row of `prefix` from `from`; `None`
    /// when inbound policy kept the route out.
    fn aspa(&self, prefix: &str, from: usize) -> Option<AspaState> {
        self.row(prefix, from).map(|row| row.rpki.aspa)
    }

    /// The outcome on the selected row of `prefix`.
    fn best_aspa(&self, prefix: &str) -> Option<AspaState> {
        match prefix.parse::<IpNet>().unwrap() {
            IpNet::V4(p) => self.bgp.shard.v4.1.get(&p).map(|row| row.rpki.aspa),
            IpNet::V6(p) => self.bgp.shard.v6.1.get(&p).map(|row| row.rpki.aspa),
        }
    }

    /// The outcome on the Adj-RIB-In row of `prefix` from `from`.
    async fn received_aspa(&self, prefix: &str, from: usize) -> Option<AspaState> {
        self.received(prefix, from).await.map(|row| row.rpki.aspa)
    }

    /// Whether the verification of AS_PATHs is in use, as the instance
    /// sees it.
    fn verifying(&self) -> bool {
        self.bgp.shard.rpki.aspa_active()
    }
}

/// A route received from an eBGP neighbor with a role is verified on
/// receipt, and the outcome is on the Adj-RIB-In row and on the Loc-RIB
/// row, in both families — and nothing but a policy acts on it: an
/// invalid route is selected, installed and advertised like any other.
/// The origin validation state beside it is its own.
#[tokio::test]
async fn a_route_of_a_neighbor_with_a_role_is_verified_and_nothing_else_changes() {
    for n in SHARDS {
        let mut lab = Lab::new(n);
        let a = lab.peer(NH4, 65002, |peer| role(peer, BgpRole::Provider));
        let c = lab.peer("10.0.0.4", 65004, |_| {});
        lab.aspas(&[(65001, &[65002]), (65011, &[65003])]).await;
        assert!(lab.verifying(), "N={n}");

        for (prefix, nh, path, want) in [
            (P4, NH4, "65002 65001", VALID),
            ("198.51.100.0/24", NH4, "65002 65011", INVALID),
            ("203.0.113.0/24", NH4, "65002 65021", UNKNOWN),
            (P6, NH6, "65002 65001", VALID),
            ("2001:db8:2::/48", NH6, "65002 65011", INVALID),
            ("2001:db8:3::/48", NH6, "65002 65021", UNKNOWN),
        ] {
            lab.announce(a, prefix, path, nh).await;
            lab.resolve(nh, true).await;
            assert_eq!(lab.aspa(prefix, a), want, "{prefix} at N={n}");
            assert_eq!(lab.best_aspa(prefix), want, "{prefix} at N={n}");
            assert_eq!(
                lab.received_aspa(prefix, a).await,
                want,
                "Adj-RIB-In row of {prefix} at N={n}"
            );
            assert_eq!(lab.state(prefix, a), Some(NotFound), "{prefix} at N={n}");
            assert!(lab.installed(prefix), "{prefix} is installed at N={n}");
            assert!(lab.advertised(prefix, c), "{prefix} is advertised at N={n}");
        }
    }
}

/// Only a route of an eBGP neighbor with a role is verified. Without a
/// role nothing says whether the neighbor is a customer, a peer or a
/// provider, which is what picks the procedure; and an iBGP route's
/// path was verified where it came into the AS, whatever is written on
/// the session.
#[tokio::test]
async fn only_an_ebgp_neighbor_with_a_role_is_verified() {
    for n in SHARDS {
        let mut lab = Lab::new(n);
        let plain = lab.peer(NH4, 65002, |_| {});
        let internal = lab.peer("10.0.0.3", 65000, |peer| role(peer, BgpRole::Provider));
        lab.aspas(DENIED).await;
        assert!(lab.verifying(), "N={n}");

        lab.announce(plain, P4, PATH, NH4).await;
        lab.announce(plain, P6, PATH, NH6).await;
        lab.announce(internal, "198.51.100.0/24", PATH, "10.0.0.3")
            .await;
        lab.announce(internal, "2001:db8:2::/48", PATH, NH6).await;
        for (prefix, from) in [
            (P4, plain),
            (P6, plain),
            ("198.51.100.0/24", internal),
            ("2001:db8:2::/48", internal),
        ] {
            assert_eq!(lab.aspa(prefix, from), UNVERIFIED, "{prefix} at N={n}");
            assert_eq!(
                lab.received_aspa(prefix, from).await,
                UNVERIFIED,
                "{prefix} at N={n}"
            );
        }

        // A change of the records leaves them as they are.
        lab.aspas(ATTESTED).await;
        assert_eq!(lab.aspa(P4, plain), UNVERIFIED, "N={n}");
        assert_eq!(lab.aspa("198.51.100.0/24", internal), UNVERIFIED, "N={n}");
    }
}

/// What this router is to the neighbor decides how the path is read.
///
/// The path `65002 65003 65001` went up from 65001 to its provider
/// 65003 and down to 65003's customer 65002. From a provider that is a
/// route like any other. From a customer, a peer or a route server
/// client it is a leak: what 65002 learned from its provider it sent
/// where only its own and its customers' routes go.
///
/// A route server does not put its AS on the path: from one, the first
/// AS is not the neighbor's, and that is no fault.
#[tokio::test]
async fn the_role_decides_the_procedure() {
    for n in SHARDS {
        let mut lab = Lab::new(n);
        lab.aspas(&[(65001, &[65003]), (65002, &[65003]), (65003, &[0])])
            .await;
        for (at, local, want) in [
            ("10.0.0.2", BgpRole::Provider, INVALID),
            ("10.0.0.5", BgpRole::Peer, INVALID),
            ("10.0.0.6", BgpRole::RouteServer, INVALID),
            ("10.0.0.7", BgpRole::Customer, VALID),
        ] {
            let from = lab.peer(at, 65002, |peer| role(peer, local));
            lab.announce(from, P4, "65002 65003 65001", at).await;
            assert_eq!(lab.aspa(P4, from), want, "{local:?} at N={n}");
            assert_eq!(
                lab.received_aspa(P4, from).await,
                want,
                "{local:?} at N={n}"
            );
        }

        // 65005 sends the path as 65003 sent it to the route server.
        for (at, local, want) in [
            ("10.0.0.8", BgpRole::RouteServerClient, VALID),
            ("10.0.0.9", BgpRole::Peer, INVALID),
            ("10.0.0.10", BgpRole::Customer, INVALID),
        ] {
            let from = lab.peer(at, 65005, |peer| role(peer, local));
            lab.announce(from, "198.51.100.0/24", "65003 65001", at)
                .await;
            assert_eq!(
                lab.aspa("198.51.100.0/24", from),
                want,
                "{local:?} at N={n}"
            );
        }
    }
}

/// While nothing is configured to feed the ASPA table no route is
/// verified, and none is the route of an entry with `match aspa`. The
/// VRPs are another table: they do not bring the verification in. The
/// first record does, and the last one to go takes it out again.
#[tokio::test]
async fn without_a_source_of_records_no_route_is_verified() {
    for n in SHARDS {
        let mut lab = Lab::new(n);
        let a = lab.peer(NH4, 65002, |peer| {
            role(peer, BgpRole::Provider);
            bind(peer, V4U, InOut::Input, deny_aspa(AspaState::Invalid));
            bind(peer, V6U, InOut::Input, deny_aspa(AspaState::Invalid));
        });
        assert!(!lab.verifying(), "N={n}");
        for (prefix, nh) in [(P4, NH4), (P6, NH6)] {
            lab.announce(a, prefix, PATH, nh).await;
            lab.resolve(nh, true).await;
            assert_eq!(lab.aspa(prefix, a), UNVERIFIED, "{prefix} at N={n}");
            assert!(lab.installed(prefix), "{prefix} at N={n}");
        }

        lab.vrps(&[("192.0.2.0/24", 24, 65001), ("2001:db8:1::/48", 48, 65001)])
            .await;
        assert!(!lab.verifying(), "N={n}");
        for prefix in [P4, P6] {
            assert_eq!(lab.aspa(prefix, a), UNVERIFIED, "{prefix} at N={n}");
            assert_eq!(lab.state(prefix, a), Some(Valid), "{prefix} at N={n}");
        }

        // The first record: every route of the neighbor is verified,
        // those without its customer AS on the path too.
        lab.announce(a, "198.51.100.0/24", "65002 65021", NH4).await;
        let told = lab.aspas(DENIED).await;
        assert_eq!(told, [customers(&[65001]), RpkiRx::AspaChangedAll]);
        assert!(lab.verifying(), "N={n}");
        assert_eq!(lab.aspa("198.51.100.0/24", a), UNKNOWN, "N={n}");
        for prefix in [P4, P6] {
            assert_eq!(lab.aspa(prefix, a), None, "{prefix} is out at N={n}");
            assert_eq!(lab.received_aspa(prefix, a).await, INVALID, "N={n}");
            assert!(!lab.installed(prefix), "{prefix} at N={n}");
        }

        // The last record goes.
        let told = lab.aspas(&[]).await;
        assert_eq!(told, [customers(&[65001]), RpkiRx::AspaChangedAll]);
        assert!(!lab.verifying(), "N={n}");
        lab.resolve(NH4, true).await;
        lab.resolve(NH6, true).await;
        assert_eq!(lab.aspa("198.51.100.0/24", a), UNVERIFIED, "N={n}");
        for prefix in [P4, P6] {
            assert_eq!(lab.aspa(prefix, a), UNVERIFIED, "{prefix} at N={n}");
            assert_eq!(lab.received_aspa(prefix, a).await, UNVERIFIED, "N={n}");
            assert!(lab.installed(prefix), "{prefix} is back at N={n}");
        }
    }
}

/// `match aspa` names one outcome: the entry is the route's entry when
/// the verification came to that, and for no other route. An invalid
/// route that policy keeps out of the Loc-RIB stays in the Adj-RIB-In
/// with its outcome (aspa-verification §5.7). A route that was not
/// verified is let in whichever outcome the clause names.
#[tokio::test]
async fn match_aspa_names_one_outcome_and_never_an_unverified_route() {
    use AspaState::{Invalid, Unknown, Valid};
    for n in SHARDS {
        for denied in [Valid, Unknown, Invalid] {
            let mut lab = Lab::new(n);
            let a = lab.peer(NH4, 65002, |peer| {
                role(peer, BgpRole::Provider);
                bind(peer, V4U, InOut::Input, deny_aspa(denied));
                bind(peer, V6U, InOut::Input, deny_aspa(denied));
            });
            let plain = lab.peer("10.0.0.5", 65005, |peer| {
                bind(peer, V4U, InOut::Input, deny_aspa(denied));
            });
            lab.aspas(&[(65001, &[65002]), (65011, &[65003])]).await;

            for (prefix, nh, path, outcome) in [
                (P4, NH4, "65002 65001", Valid),
                ("198.51.100.0/24", NH4, "65002 65011", Invalid),
                ("203.0.113.0/24", NH4, "65002 65021", Unknown),
                (P6, NH6, "65002 65001", Valid),
                ("2001:db8:2::/48", NH6, "65002 65011", Invalid),
                ("2001:db8:3::/48", NH6, "65002 65021", Unknown),
            ] {
                lab.announce(a, prefix, path, nh).await;
                lab.resolve(nh, true).await;
                let kept = outcome != denied;
                assert_eq!(
                    lab.aspa(prefix, a),
                    kept.then_some(outcome),
                    "{prefix} under deny {denied} at N={n}"
                );
                assert_eq!(lab.installed(prefix), kept, "{prefix} at N={n}");
                assert_eq!(
                    lab.received_aspa(prefix, a).await,
                    Some(outcome),
                    "the Adj-RIB-In keeps {prefix} under deny {denied} at N={n}"
                );
            }

            lab.announce(plain, "192.0.2.128/25", "65005 65011", "10.0.0.5")
                .await;
            assert_eq!(
                lab.aspa("192.0.2.128/25", plain),
                UNVERIFIED,
                "under deny {denied} at N={n}"
            );
        }
    }
}

/// When the records of a customer AS change, the routes with that AS on
/// their path are verified again from the Adj-RIB-In, and a route whose
/// outcome changed is run through its neighbor's inbound policy with
/// the new one — let in, or taken out — without asking the neighbor for
/// anything (aspa-verification §5.8).
#[tokio::test]
async fn a_change_of_the_records_runs_inbound_policy_again() {
    for n in SHARDS {
        let mut lab = Lab::new(n);
        let a = lab.peer(NH4, 65002, |peer| {
            role(peer, BgpRole::Provider);
            bind(peer, V4U, InOut::Input, deny_aspa(AspaState::Invalid));
            bind(peer, V6U, InOut::Input, deny_aspa(AspaState::Invalid));
        });
        let c = lab.peer("10.0.0.4", 65004, |_| {});
        lab.aspas(DENIED).await;
        for (prefix, nh) in [(P4, NH4), (P6, NH6)] {
            lab.announce(a, prefix, PATH, nh).await;
            lab.resolve(nh, true).await;
            assert_eq!(lab.aspa(prefix, a), None, "{prefix} at N={n}");
        }

        // 65001's record goes: unknown, permitted. The IPv6 receive
        // path asks for a next hop only once policy has let the route
        // in, so the RIB's answer for it comes now.
        let told = lab.aspas(SILENT).await;
        assert_eq!(told, [customers(&[65001, 65099])], "N={n}");
        lab.resolve(NH6, true).await;
        for prefix in [P4, P6] {
            assert_eq!(lab.aspa(prefix, a), UNKNOWN, "{prefix} at N={n}");
            assert_eq!(lab.best_aspa(prefix), UNKNOWN, "{prefix} at N={n}");
            assert!(lab.installed(prefix), "{prefix} is installed at N={n}");
            assert!(lab.advertised(prefix, c), "{prefix} is advertised at N={n}");
        }

        // A record that names the neighbor: valid, still permitted.
        let told = lab.aspas(ATTESTED).await;
        assert_eq!(told, [customers(&[65001, 65099])], "N={n}");
        for prefix in [P4, P6] {
            assert_eq!(lab.aspa(prefix, a), VALID, "{prefix} at N={n}");
            assert_eq!(lab.received_aspa(prefix, a).await, VALID, "N={n}");
            assert!(lab.installed(prefix), "{prefix} at N={n}");
        }

        // And the first one again: invalid, withdrawn.
        let told = lab.aspas(DENIED).await;
        assert_eq!(told, [customers(&[65001])], "N={n}");
        for prefix in [P4, P6] {
            assert_eq!(lab.aspa(prefix, a), None, "{prefix} is out at N={n}");
            assert_eq!(lab.received_aspa(prefix, a).await, INVALID, "N={n}");
            assert!(!lab.installed(prefix), "{prefix} is removed at N={n}");
            assert!(!lab.advertised(prefix, c), "{prefix} is withdrawn at N={n}");
        }

        let peer = lab.bgp.peers.get_by_idx(a).unwrap();
        assert_eq!(
            peer.counter[bgp_packet::BgpType::RouteRefresh as usize].sent,
            0,
            "no Route Refresh was sent at N={n}"
        );
    }
}

/// Where no policy looks at the outcome, a change of it is written on
/// the rows and nothing else happens: the route is not selected again,
/// not installed again and not advertised again.
#[tokio::test]
async fn an_outcome_no_policy_looks_at_is_updated_in_place() {
    for n in SHARDS {
        let mut lab = Lab::new(n);
        // `match rpki` is not `match aspa`: a policy that reads the
        // origin validation state does not make this a replay.
        let a = lab.peer(NH4, 65002, |peer| {
            role(peer, BgpRole::Provider);
            bind(peer, V4U, InOut::Input, deny(Invalid));
            bind(peer, V6U, InOut::Input, deny(Invalid));
        });
        let c = lab.peer("10.0.0.4", 65004, |peer| {
            bind(peer, V4U, InOut::Output, deny(Invalid));
            bind(peer, V6U, InOut::Output, deny(Invalid));
        });
        lab.aspas(ATTESTED).await;
        for (prefix, nh) in [(P4, NH4), (P6, NH6)] {
            lab.announce(a, prefix, PATH, nh).await;
            lab.resolve(nh, true).await;
            assert!(lab.installed(prefix));
            assert_eq!(lab.aspa(prefix, a), VALID, "{prefix} at N={n}");
        }
        let before: Vec<BgpRib> = [P4, P6].map(|p| lab.row(p, a).unwrap()).to_vec();
        // Drain what the RIB was sent so far.
        assert!(lab.installed(P4));
        let sent_before = lab.bgp.peers.get_by_idx(c).unwrap().adj_out.v4.0.len();

        lab.aspas(DENIED).await;
        for (prefix, old) in [P4, P6].iter().zip(&before) {
            let row = lab.row(prefix, a).unwrap();
            assert_eq!(row.rpki.aspa, AspaState::Invalid, "{prefix} at N={n}");
            assert_eq!(row.rpki.origin, NotFound, "{prefix} at N={n}");
            assert_eq!(lab.best_aspa(prefix), INVALID, "{prefix} at N={n}");
            assert_eq!(lab.received_aspa(prefix, a).await, INVALID, "N={n}");
            // The row is the one that was there: same attribute, same
            // local id, still best.
            assert!(std::sync::Arc::ptr_eq(&row.attr, &old.attr), "{prefix}");
            assert_eq!(row.local_id, old.local_id, "{prefix}");
            assert!(row.best_path, "{prefix}");
            assert!(lab.advertised(prefix, c), "{prefix} at N={n}");
        }
        assert!(
            lab.rib.try_recv().is_err(),
            "nothing was sent to the RIB at N={n}"
        );
        assert_eq!(
            lab.bgp.peers.get_by_idx(c).unwrap().adj_out.v4.0.len(),
            sent_before
        );
    }
}

/// `match aspa` on an outbound policy: the route stays in the Loc-RIB
/// whatever the verification came to, and is advertised or withdrawn as
/// the outcome changes — to the neighbor whose policy looks, not to the
/// other.
#[tokio::test]
async fn outbound_policy_follows_a_change_of_the_outcome() {
    for n in SHARDS {
        let mut lab = Lab::new(n);
        let a = lab.peer(NH4, 65002, |peer| role(peer, BgpRole::Provider));
        let strict = lab.peer("10.0.0.4", 65004, |peer| {
            bind(peer, V4U, InOut::Output, deny_aspa(AspaState::Invalid));
            bind(peer, V6U, InOut::Output, deny_aspa(AspaState::Invalid));
        });
        let open = lab.peer("10.0.0.5", 65005, |_| {});
        lab.aspas(ATTESTED).await;
        for (prefix, nh) in [(P4, NH4), (P6, NH6)] {
            lab.announce(a, prefix, PATH, nh).await;
            lab.resolve(nh, true).await;
            assert!(lab.advertised(prefix, strict), "{prefix} at N={n}");
            assert!(lab.advertised(prefix, open), "{prefix} at N={n}");
        }

        lab.aspas(DENIED).await;
        for prefix in [P4, P6] {
            assert_eq!(lab.aspa(prefix, a), INVALID, "{prefix} at N={n}");
            assert!(lab.installed(prefix), "{prefix} stays installed at N={n}");
            assert!(!lab.advertised(prefix, strict), "{prefix} at N={n}");
            assert!(lab.advertised(prefix, open), "{prefix} at N={n}");
        }

        lab.aspas(SILENT).await;
        for prefix in [P4, P6] {
            assert_eq!(lab.aspa(prefix, a), UNKNOWN, "{prefix} at N={n}");
            assert!(lab.advertised(prefix, strict), "{prefix} is back at N={n}");
        }
    }
}

/// The outbound policies that count are those of the route's own
/// address family. A `match aspa` on what a neighbor is sent of one
/// family makes the routes of that family follow a change of the
/// outcome; the routes of the other have their outcome updated, and
/// nothing is sent for them.
#[tokio::test]
async fn an_outbound_policy_counts_for_its_own_address_family() {
    for n in SHARDS {
        for (bound, follows, other) in [(V4U, P4, P6), (V6U, P6, P4)] {
            let at = format!("N={n}, the policy on {follows}'s family");
            let mut lab = Lab::new(n);
            let a = lab.peer(NH4, 65002, |peer| role(peer, BgpRole::Provider));
            let strict = lab.peer("10.0.0.4", 65004, |peer| {
                bind(peer, bound, InOut::Output, deny_aspa(AspaState::Invalid));
            });
            lab.aspas(ATTESTED).await;
            for (prefix, nh) in [(P4, NH4), (P6, NH6)] {
                lab.announce(a, prefix, PATH, nh).await;
                lab.resolve(nh, true).await;
                assert!(lab.advertised(prefix, strict), "{prefix} at {at}");
            }

            lab.aspas(DENIED).await;
            for prefix in [P4, P6] {
                assert_eq!(lab.aspa(prefix, a), INVALID, "{prefix} at {at}");
            }
            assert!(!lab.advertised(follows, strict), "withdrawn at {at}");
            assert!(lab.advertised(other, strict), "{other} stays at {at}");

            lab.aspas(ATTESTED).await;
            for prefix in [P4, P6] {
                assert_eq!(lab.aspa(prefix, a), VALID, "{prefix} at {at}");
                assert!(lab.advertised(prefix, strict), "{prefix} at {at}");
            }
        }
    }
}

/// Only the routes whose AS_PATH has a customer AS whose providers
/// changed are verified again: one without keeps the outcome it has,
/// right or wrong. The message that names no AS looks at them all.
#[tokio::test]
async fn only_the_routes_with_a_changed_customer_as_on_their_path_are_looked_at() {
    for n in SHARDS {
        let mut lab = Lab::new(n);
        let a = lab.peer(NH4, 65002, |peer| role(peer, BgpRole::Provider));
        lab.aspas(SILENT).await;
        let routes = [
            (P4, NH4, "65002 65001"),
            ("198.51.100.0/24", NH4, "65002 65011"),
            (P6, NH6, "65002 65001"),
            ("2001:db8:2::/48", NH6, "65002 65011"),
        ];
        for (prefix, nh, path) in routes {
            lab.announce(a, prefix, path, nh).await;
            assert_eq!(lab.aspa(prefix, a), UNKNOWN, "{prefix} at N={n}");
        }

        // Both origins have a record now. The instance is told of one.
        lab.rpki
            .set_aspas_for_test(&[(65001, &[65002]), (65011, &[65002])]);
        while lab.bgp.rpki_rx.try_recv().is_ok() {}
        lab.bgp.process_rpki_msg(customers(&[65001]));
        lab.settle().await;
        assert_eq!(lab.aspa(P4, a), VALID, "N={n}");
        assert_eq!(lab.aspa(P6, a), VALID, "N={n}");
        assert_eq!(lab.aspa("198.51.100.0/24", a), UNKNOWN, "stale, N={n}");
        assert_eq!(lab.aspa("2001:db8:2::/48", a), UNKNOWN, "stale, N={n}");
        assert_eq!(
            lab.received_aspa("198.51.100.0/24", a).await,
            UNKNOWN,
            "stale, N={n}"
        );

        lab.bgp.process_rpki_msg(RpkiRx::AspaChangedAll);
        lab.settle().await;
        for (prefix, _, _) in routes {
            assert_eq!(lab.aspa(prefix, a), VALID, "{prefix} at N={n}");
            assert_eq!(lab.received_aspa(prefix, a).await, VALID, "N={n}");
        }
    }
}

/// A cache's answer changes VRPs and ASPA records in one step, and the
/// instance is told of both back to back. With a pool, the rows to
/// receive again for the one are on their way to main when the shard
/// walks for the other: what comes back must not put the older state
/// over the newer one. Whichever of the two a policy reads, both are
/// right on every row afterwards.
#[tokio::test]
async fn a_change_of_both_tables_at_once_leaves_both_states_right() {
    for n in SHARDS {
        for reads_aspa in [false, true] {
            let mut lab = Lab::new(n);
            let policy = || match reads_aspa {
                true => deny_aspa(AspaState::Invalid),
                false => deny(Invalid),
            };
            let a = lab.peer(NH4, 65002, |peer| {
                role(peer, BgpRole::Provider);
                bind(peer, V4U, InOut::Input, policy());
                bind(peer, V6U, InOut::Input, policy());
            });
            lab.aspas(SILENT).await;
            for (prefix, nh) in [(P4, NH4), (P6, NH6)] {
                lab.announce(a, prefix, PATH, nh).await;
                lab.resolve(nh, true).await;
                assert_eq!(lab.state(prefix, a), Some(NotFound), "N={n}");
                assert_eq!(lab.aspa(prefix, a), UNKNOWN, "N={n}");
            }

            lab.rpki.set_statics_for_test(&[
                ("192.0.2.0/24", 24, 65001),
                ("2001:db8:1::/48", 48, 65001),
            ]);
            lab.rpki.set_aspas_for_test(ATTESTED);
            let told = lab.deliver().await;
            assert_eq!(told.len(), 2, "both at once: {told:?}");
            assert_eq!(told[1], customers(&[65001, 65099]));
            for prefix in [P4, P6] {
                let at = format!("{prefix} at N={n}, match aspa: {reads_aspa}");
                assert_eq!(lab.state(prefix, a), Some(Valid), "{at}");
                assert_eq!(lab.aspa(prefix, a), VALID, "{at}");
                assert_eq!(lab.best_aspa(prefix), VALID, "{at}");
                let row = lab.received(prefix, a).await.unwrap();
                assert_eq!(row.rpki.origin, Valid, "{at}");
                assert_eq!(row.rpki.aspa, AspaState::Valid, "{at}");
            }
        }
    }
}

/// A row received again because its origin validation state changed is
/// verified as it is received, like any UPDATE: the outcome is not
/// lost, and it is the one the records of now give.
#[tokio::test]
async fn a_row_received_again_for_its_origin_state_keeps_its_outcome() {
    for n in SHARDS {
        let mut lab = Lab::new(n);
        let a = lab.peer(NH4, 65002, |peer| {
            role(peer, BgpRole::Provider);
            bind(peer, V4U, InOut::Input, deny(Valid));
            bind(peer, V6U, InOut::Input, deny(Valid));
        });
        lab.aspas(DENIED).await;
        for (prefix, nh) in [(P4, NH4), (P6, NH6)] {
            lab.announce(a, prefix, PATH, nh).await;
            lab.resolve(nh, true).await;
            assert_eq!(lab.aspa(prefix, a), INVALID, "{prefix} at N={n}");
        }

        lab.vrps(&[("192.0.2.0/24", 24, 65009), ("2001:db8:1::/48", 48, 65009)])
            .await;
        for prefix in [P4, P6] {
            assert_eq!(lab.state(prefix, a), Some(Invalid), "{prefix} at N={n}");
            assert_eq!(lab.aspa(prefix, a), INVALID, "{prefix} at N={n}");
            assert_eq!(lab.received_aspa(prefix, a).await, INVALID, "N={n}");
        }
    }
}

/// A policy bound after the routes were received reads the outcome on
/// the stored rows: inbound through the soft reconfiguration replay,
/// outbound when the neighbor is sent the table again.
#[tokio::test]
async fn a_policy_bound_later_reads_the_outcome_of_the_stored_route() {
    for n in SHARDS {
        let mut lab = Lab::new(n);
        let a = lab.peer(NH4, 65002, |peer| {
            role(peer, BgpRole::Provider);
            peer.config.soft_reconfig_in = true;
        });
        let c = lab.peer("10.0.0.4", 65004, |_| {});
        lab.aspas(DENIED).await;
        lab.announce(a, P4, PATH, NH4).await;
        lab.announce(a, "203.0.113.0/24", "65002 65021", NH4).await;
        lab.announce(a, P6, PATH, NH6).await;
        lab.resolve(NH4, true).await;
        lab.resolve(NH6, true).await;
        assert_eq!(lab.aspa(P4, a), INVALID, "N={n}");
        assert!(lab.advertised(P4, c), "N={n}");

        lab.rebind_out(c, deny_aspa(AspaState::Invalid)).await;
        assert!(!lab.advertised(P4, c), "N={n}");
        assert!(!lab.advertised(P6, c), "N={n}");
        assert!(lab.advertised("203.0.113.0/24", c), "N={n}");

        lab.rebind_in(a, deny_aspa(AspaState::Invalid)).await;
        assert_eq!(lab.aspa(P4, a), None, "N={n}");
        assert_eq!(lab.aspa("203.0.113.0/24", a), UNKNOWN, "N={n}");
        assert!(!lab.installed(P4), "N={n}");

        lab.rebind_in(a, deny_aspa(AspaState::Unknown)).await;
        assert_eq!(lab.aspa(P4, a), INVALID, "N={n}");
        assert_eq!(lab.aspa("203.0.113.0/24", a), None, "N={n}");
    }
}

/// A neighbor that comes up when the routes are there is sent those its
/// outbound policy lets out, by the outcome they have.
#[tokio::test]
async fn a_neighbor_that_comes_up_later_is_sent_what_match_aspa_lets_out() {
    for n in SHARDS {
        let mut lab = Lab::new(n);
        let a = lab.peer(NH4, 65002, |peer| role(peer, BgpRole::Provider));
        lab.aspas(DENIED).await;
        for (prefix, nh, path) in [
            (P4, NH4, PATH),
            ("203.0.113.0/24", NH4, "65002 65021"),
            (P6, NH6, PATH),
            ("2001:db8:3::/48", NH6, "65002 65021"),
        ] {
            lab.announce(a, prefix, path, nh).await;
            lab.resolve(nh, true).await;
        }
        let late = lab.peer("10.0.0.4", 65004, |peer| {
            bind(peer, V4U, InOut::Output, deny_aspa(AspaState::Invalid));
            bind(peer, V6U, InOut::Output, deny_aspa(AspaState::Invalid));
        });
        assert!(!lab.advertised("203.0.113.0/24", late), "not yet, N={n}");
        lab.sync(late);
        lab.settle().await;
        assert!(lab.advertised("203.0.113.0/24", late), "N={n}");
        assert!(lab.advertised("2001:db8:3::/48", late), "N={n}");
        assert!(!lab.advertised(P4, late), "N={n}");
        assert!(!lab.advertised(P6, late), "N={n}");
    }
}

/// `match aspa` in a policy that the neighbor's policy calls counts as
/// in the policy itself: the row is received again, and the called
/// entry decides.
#[tokio::test]
async fn a_called_policy_that_matches_on_aspa_counts() {
    for n in SHARDS {
        let mut lab = Lab::new(n);
        let mut caller = PolicyList::default();
        caller.entry(10).call_name = Some("INNER".to_string());
        caller.entry(10).call_policy = Some(std::sync::Arc::new(deny_aspa(AspaState::Invalid)));
        caller.entry(10).action = PolicyAction::Permit;
        let a = lab.peer(NH4, 65002, |peer| {
            role(peer, BgpRole::Provider);
            bind(peer, V4U, InOut::Input, caller.clone());
            bind(peer, V6U, InOut::Input, caller.clone());
        });
        lab.aspas(ATTESTED).await;
        for (prefix, nh) in [(P4, NH4), (P6, NH6)] {
            lab.announce(a, prefix, PATH, nh).await;
            lab.resolve(nh, true).await;
            assert_eq!(lab.aspa(prefix, a), VALID, "{prefix} at N={n}");
        }
        lab.aspas(DENIED).await;
        for prefix in [P4, P6] {
            assert_eq!(lab.aspa(prefix, a), None, "{prefix} at N={n}");
            assert!(!lab.installed(prefix), "{prefix} at N={n}");
        }
    }
}

/// `show bgp <prefix>` has a line for the outcome while the
/// verification is in use, and the JSON a key on a verified route;
/// `show bgp aspa <state> [ipv4|ipv6]` lists the routes of one outcome,
/// from the rows the instance holds — its replica of the pool's for
/// IPv4 at N>1.
#[tokio::test]
async fn show_bgp_has_the_outcome_and_show_bgp_aspa_lists_by_it() {
    use crate::config::Args;
    for n in SHARDS {
        let mut lab = Lab::new(n);
        let a = lab.peer(NH4, 65002, |peer| role(peer, BgpRole::Provider));
        let plain = lab.peer("10.0.0.5", 65005, |_| {});
        let show = |lab: &Lab, path: &str, words: &[&str], json: bool| {
            let f = lab
                .bgp
                .show_cb
                .get(path)
                .unwrap_or_else(|| panic!("{path}"));
            let args = Args(words.iter().map(|w| w.to_string()).collect());
            f(&lab.bgp, args, json).unwrap()
        };
        lab.announce(a, P4, PATH, NH4).await;
        lab.announce(a, "203.0.113.0/24", "65002 65021", NH4).await;
        lab.announce(a, P6, PATH, NH6).await;
        lab.announce(a, "2001:db8:3::/48", "65002 65021", NH6).await;
        lab.announce(plain, "198.51.100.0/24", "65005 65001", "10.0.0.5")
            .await;

        // Not in use: no line, no key, and no route of any outcome.
        let out = show(&lab, "/show/bgp/ipv4", &[P4], false);
        assert!(!out.contains("ASPA"), "N={n}:\n{out}");
        let out = show(&lab, "/show/bgp/ipv4", &[], true);
        assert!(!out.contains("aspa_verification_state"), "N={n}:\n{out}");
        for state in ["valid", "unknown", "invalid"] {
            let out = show(&lab, "/show/bgp/aspa", &[state], true);
            assert_eq!(out.trim(), "[]", "{state} at N={n}");
        }

        lab.aspas(DENIED).await;
        let out = show(&lab, "/show/bgp/ipv4", &[P4], false);
        assert!(
            out.contains("    ASPA verification state: invalid\n"),
            "N={n}:\n{out}"
        );
        let out = show(&lab, "/show/bgp/ipv6", &[P6], false);
        assert!(
            out.contains("    ASPA verification state: invalid\n"),
            "N={n}:\n{out}"
        );
        // A route that was not verified says so: the neighbor has no
        // role, which is for the operator to see.
        let out = show(&lab, "/show/bgp/ipv4", &["198.51.100.0/24"], false);
        assert!(
            out.contains("    ASPA verification state: unverified\n"),
            "N={n}:\n{out}"
        );

        let json: serde_json::Value =
            serde_json::from_str(&show(&lab, "/show/bgp/ipv4", &[], true)).unwrap();
        let by_prefix = |prefix: &str| {
            json.as_array()
                .unwrap()
                .iter()
                .find(|route| route["prefix"] == prefix)
                .unwrap_or_else(|| panic!("{prefix} in {json}"))
                .clone()
        };
        assert_eq!(by_prefix(P4)["aspa_verification_state"], "invalid");
        assert_eq!(
            by_prefix("203.0.113.0/24")["aspa_verification_state"],
            "unknown"
        );
        assert!(
            by_prefix("198.51.100.0/24")
                .get("aspa_verification_state")
                .is_none(),
            "an unverified route has no key at N={n}"
        );

        for path in ["/show/bgp/aspa", "/show/bgp/aspa/ipv4"] {
            let out = show(&lab, path, &["invalid"], false);
            assert!(out.contains("192.0.2.0/24"), "{path} at N={n}:\n{out}");
            assert!(!out.contains("203.0.113.0/24"), "{path} at N={n}:\n{out}");
            assert!(!out.contains("198.51.100.0/24"), "{path} at N={n}:\n{out}");
            assert!(!out.contains("2001:db8"), "{path} at N={n}:\n{out}");
            let out = show(&lab, path, &["unknown"], false);
            assert!(out.contains("203.0.113.0/24"), "{path} at N={n}:\n{out}");
            assert!(!out.contains("192.0.2.0/24"), "{path} at N={n}:\n{out}");
            let out = show(&lab, path, &["valid"], false);
            assert!(!out.contains("/24"), "{path} at N={n}:\n{out}");
        }
        let out = show(&lab, "/show/bgp/aspa/ipv6", &["invalid"], false);
        assert!(out.contains("2001:db8:1::/48"), "N={n}:\n{out}");
        assert!(!out.contains("2001:db8:3::/48"), "N={n}:\n{out}");
        assert!(!out.contains("192.0.2.0/24"), "N={n}:\n{out}");
        let out = show(&lab, "/show/bgp/aspa/ipv6", &["unknown"], false);
        assert!(out.contains("2001:db8:3::/48"), "N={n}:\n{out}");
        assert!(!out.contains("2001:db8:1::/48"), "N={n}:\n{out}");
        let out = show(&lab, "/show/bgp/aspa/ipv6", &["valid"], true);
        assert_eq!(out.trim(), "[]", "N={n}");

        // After a change in place the lists follow.
        lab.aspas(ATTESTED).await;
        let out = show(&lab, "/show/bgp/aspa", &["valid"], false);
        assert!(out.contains("192.0.2.0/24"), "N={n}:\n{out}");
        let out = show(&lab, "/show/bgp/aspa", &["invalid"], true);
        assert_eq!(out.trim(), "[]", "N={n}");

        // A state the command does not have, and none at all.
        assert_eq!(
            show(&lab, "/show/bgp/aspa", &["unverified"], false),
            "% Unknown ASPA verification state: unverified\n"
        );
        assert_eq!(
            show(&lab, "/show/bgp/aspa", &[], false),
            "% Specify an ASPA verification state: valid, unknown or invalid\n"
        );
    }
}

/// `show bgp vrf X aspa …` for a VRF with no BGP task comes to the
/// default instance with `vrf` in its path, and is told so rather than
/// answered from the default instance's routes.
#[tokio::test]
async fn show_bgp_vrf_aspa_for_a_vrf_that_is_not_running_says_so() {
    use crate::config::Args;
    let mut lab = Lab::new(1);
    let a = lab.peer(NH4, 65002, |peer| role(peer, BgpRole::Provider));
    lab.aspas(DENIED).await;
    lab.announce(a, P4, PATH, NH4).await;
    for path in [
        "/show/bgp/vrf/aspa",
        "/show/bgp/vrf/aspa/ipv4",
        "/show/bgp/vrf/aspa/ipv6",
    ] {
        let f = lab
            .bgp
            .show_cb
            .get(path)
            .unwrap_or_else(|| panic!("{path}"));
        let args = Args(["red".to_string(), "invalid".to_string()].into());
        let out = f(&lab.bgp, args, false).unwrap();
        assert_eq!(out, "% BGP VRF red is not running\n", "{path}");
    }
}

/// A route this router originates, and one it was not sent by a
/// neighbor at all, is not verified: it is the route of no entry with
/// `match aspa`, in or out.
#[tokio::test]
async fn a_route_that_was_not_received_is_not_verified() {
    for n in SHARDS {
        let mut lab = Lab::new(n);
        let a = lab.peer(NH4, 65002, |peer| role(peer, BgpRole::Provider));
        lab.aspas(DENIED).await;
        lab.announce(a, P4, PATH, NH4).await;
        // The same prefix from an iBGP neighbor: its row is beside the
        // verified one and has nothing of it.
        let i = lab.peer("10.0.0.3", 65000, |_| {});
        lab.announce(i, P4, PATH, "10.0.0.3").await;
        assert_eq!(lab.aspa(P4, a), INVALID, "N={n}");
        assert_eq!(lab.aspa(P4, i), UNVERIFIED, "N={n}");
        lab.aspas(ATTESTED).await;
        assert_eq!(lab.aspa(P4, a), VALID, "N={n}");
        assert_eq!(lab.aspa(P4, i), UNVERIFIED, "N={n}");
    }
}

/// A neighbor this router presents another AS to (`local-as`) has that
/// AS put in front of the AS_PATH of what it sends, and the route is
/// stored so. The AS in front is this router's doing: the path is
/// verified as the neighbor sent it — on receipt, and again from the
/// stored row when the records change. Under `no-prepend` nothing is
/// put in front, and the path is verified as it is.
#[tokio::test]
async fn the_as_local_as_puts_in_front_is_not_the_neighbors() {
    use crate::bgp::peer::LocalAs;
    for n in SHARDS {
        for no_prepend in [false, true] {
            let at = format!("N={n}, no-prepend {no_prepend}");
            let mut lab = Lab::new(n);
            let a = lab.peer(NH4, 65002, |peer| {
                role(peer, BgpRole::Provider);
                peer.config.local_as = Some(LocalAs {
                    as_number: 64510,
                    no_prepend,
                    replace_as: false,
                    dual_as: false,
                });
            });
            lab.aspas(ATTESTED).await;
            let stored = if no_prepend {
                "65002 65001"
            } else {
                "64510 65002 65001"
            };
            for (prefix, nh) in [(P4, NH4), (P6, NH6)] {
                lab.announce(a, prefix, PATH, nh).await;
                lab.resolve(nh, true).await;
                let row = lab.received(prefix, a).await.expect("the row is kept");
                assert_eq!(
                    row.attr.aspath.as_ref().unwrap().to_string(),
                    stored,
                    "{prefix} at {at}"
                );
                assert_eq!(row.rpki.aspa, AspaState::Valid, "{prefix} at {at}");
                assert_eq!(lab.aspa(prefix, a), VALID, "{prefix} at {at}");
            }

            // The records change: the stored rows are verified again,
            // and read the same way.
            lab.aspas(DENIED).await;
            for prefix in [P4, P6] {
                assert_eq!(lab.aspa(prefix, a), INVALID, "{prefix} at {at}");
                assert_eq!(lab.received_aspa(prefix, a).await, INVALID, "{at}");
            }
            lab.aspas(ATTESTED).await;
            for prefix in [P4, P6] {
                assert_eq!(lab.aspa(prefix, a), VALID, "{prefix} at {at}");
                assert_eq!(lab.received_aspa(prefix, a).await, VALID, "{at}");
            }
        }
    }
}

/// A VPN route is neither validated nor verified, whoever sent it: the
/// procedures are for IPv4 and IPv6 unicast (aspa-verification §6.2),
/// and a VRP says nothing of a prefix inside a VPN. The neighbor here
/// is one whose unicast routes are verified, and the VRPs and the
/// records make the same prefix with the same path invalid on both
/// counts.
#[tokio::test]
async fn a_vpn_route_is_neither_validated_nor_verified() {
    use crate::rpki::Validity;
    use bgp_packet::{
        Label, RouteDistinguisher, Vpnv4Nexthop, Vpnv4Nlri, Vpnv4Reach, Vpnv6Nexthop, Vpnv6Nlri,
        Vpnv6Reach,
    };
    for n in SHARDS {
        let mut lab = Lab::new(n);
        let a = lab.peer(NH4, 65002, |peer| {
            role(peer, BgpRole::Provider);
            for safi_of in [Afi::Ip, Afi::Ip6] {
                let entry = peer
                    .cap_map
                    .entries
                    .entry(CapMultiProtocol::new(&safi_of, &Safi::MplsVpn))
                    .or_default();
                entry.send = true;
                entry.recv = true;
            }
        });
        lab.aspas(DENIED).await;
        lab.vrps(&[(P4, 24, 65009), (P6, 48, 65009)]).await;
        let invalid = Validity {
            origin: RpkiState::Invalid,
            aspa: AspaState::Invalid,
            signalled: None,
        };
        for (prefix, nh) in [(P4, NH4), (P6, NH6)] {
            lab.announce(a, prefix, PATH, nh).await;
            lab.resolve(nh, true).await;
            let row = lab.row(prefix, a).expect("no policy: the route is in");
            assert_eq!(row.rpki, invalid, "{prefix} at N={n}");
        }

        // The same prefixes, with the same path, inside a VPN.
        let rd: RouteDistinguisher = "65002:1".parse().unwrap();
        let label = Label::new(100, 0, true);
        let attr = || BgpAttr {
            origin: Some(Origin::Igp),
            aspath: Some(As4Path::from_str(PATH).unwrap()),
            ..Default::default()
        };
        let mut packet = UpdatePacket::new();
        packet.bgp_attr = Some(attr());
        packet.mp_update = Some(MpReachAttr::Vpnv4(Vpnv4Reach {
            snpa: 0,
            nhop: Vpnv4Nexthop {
                rd: RouteDistinguisher::default(),
                nhop: NH4.parse().unwrap(),
            },
            updates: vec![Vpnv4Nlri {
                label,
                rd,
                nlri: Ipv4Nlri {
                    id: 0,
                    prefix: P4.parse().unwrap(),
                },
            }],
        }));
        lab.receive(a, packet);
        let mut packet = UpdatePacket::new();
        packet.bgp_attr = Some(attr());
        packet.mp_update = Some(MpReachAttr::Vpnv6(Vpnv6Reach {
            snpa: 0,
            nhop: Vpnv6Nexthop {
                rd: RouteDistinguisher::default(),
                nhop: NH6.parse().unwrap(),
            },
            updates: vec![Vpnv6Nlri {
                label,
                rd,
                nlri: Ipv6Nlri {
                    id: 0,
                    prefix: P6.parse().unwrap(),
                },
            }],
        }));
        lab.receive(a, packet);
        lab.settle().await;

        let adj_in = lab.bgp.shard.adj_in(a).expect("the neighbor has rows");
        let v4 = &adj_in.v4vpn[&rd].0[&P4.parse::<Ipv4Net>().unwrap()];
        let v6 = &adj_in.v6vpn[&rd].0[&P6.parse::<Ipv6Net>().unwrap()];
        for row in v4.iter().chain(v6.iter()) {
            assert_eq!(row.rpki, Validity::default(), "N={n}: {row:?}");
        }
        assert_eq!((v4.len(), v6.len()), (1, 1), "N={n}");
        // And where they are candidates, the rows say the same.
        let p4: Ipv4Net = P4.parse().unwrap();
        let p6: Ipv6Net = P6.parse().unwrap();
        let cands4 = lab.bgp.shard.v4vpn.get(&rd).map(|t| t.candidates(p4));
        let cands6 = lab.bgp.shard.v6vpn.get(&rd).map(|t| t.candidates(p6));
        for row in cands4.into_iter().chain(cands6).flatten() {
            assert_eq!(row.rpki, Validity::default(), "N={n}: {row:?}");
        }

        // A change of both tables passes them by.
        lab.aspas(ATTESTED).await;
        lab.vrps(&[]).await;
        let adj_in = lab.bgp.shard.adj_in(a).unwrap();
        for row in adj_in.v4vpn[&rd].0[&p4]
            .iter()
            .chain(adj_in.v6vpn[&rd].0[&p6].iter())
        {
            assert_eq!(row.rpki, Validity::default(), "N={n}: {row:?}");
        }
    }
}

/// A change of the ASPA records runs a neighbor's routes through its
/// policy again; a route whose state its RFC 8097 community gave (`rpki
/// accept-state-community`, no VRPs) keeps that state through it.
#[tokio::test]
async fn a_state_taken_from_the_community_stays_through_a_change_of_the_records() {
    let invalid = |attr: &mut BgpAttr| {
        attr.ecom = Some(
            [bgp_packet::ExtCommunityValue::origin_validation_state(2)]
                .into_iter()
                .collect(),
        );
    };
    for n in SHARDS {
        let mut lab = Lab::new(n);
        let a = lab.peer(NH4, 65002, |peer| {
            role(peer, BgpRole::Provider);
            peer.config.rpki_accept_state_community = true;
            bind(peer, V4U, InOut::Input, deny_aspa(AspaState::Invalid));
            bind(peer, V6U, InOut::Input, deny_aspa(AspaState::Invalid));
        });
        lab.aspas(ATTESTED).await;
        for (prefix, nh) in [(P4, NH4), (P6, NH6)] {
            lab.announce_with(a, prefix, PATH, nh, invalid);
            lab.settle().await;
            lab.resolve(nh, true).await;
            assert_eq!(lab.aspa(prefix, a), VALID, "{prefix} at N={n}");
            assert_eq!(
                lab.state(prefix, a),
                Some(RpkiState::Invalid),
                "{prefix} at N={n}"
            );
        }
        lab.aspas(SILENT).await;
        for prefix in [P4, P6] {
            assert_eq!(lab.aspa(prefix, a), UNKNOWN, "{prefix} at N={n}");
            assert_eq!(
                lab.state(prefix, a),
                Some(RpkiState::Invalid),
                "{prefix} at N={n}"
            );
        }
    }
}
