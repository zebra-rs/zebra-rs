//! `afi-safi <af> redistribute <source> policy <name>` and `metric <n>`:
//! what the RIB delivers is run through the row of each family before it
//! is originated. The policy decides whether the route is originated
//! and with what; a name that does not resolve keeps every route of the
//! row out; a change of the policy, of its binding or of the metric runs
//! the routes of the row again.
//!
//! The families of an AFI share one RIB feed per source; each takes
//! from it what its own row admits.
//!
//! On the lab of `bgp/tests/rpki.rs`, at one shard and with a pool, and
//! through the configuration callbacks.

use super::*;
use crate::bgp::config::{
    BgpRedistSource, config_redistribute_connected, config_redistribute_connected_policy,
    config_redistribute_dhcp, config_redistribute_dhcp_metric, config_redistribute_dhcp_policy,
    config_redistribute_kernel, config_redistribute_kernel_metric,
    config_redistribute_kernel_policy, config_redistribute_static,
    config_redistribute_static_metric, config_redistribute_static_policy, redist_policy_ident,
    redist_policy_ident_decode,
};
use crate::bgp::route::ORIGINATED_PEER;
use crate::config::{Args, ConfigOp};
use crate::policy::{NumericSet, PolicyRx, PolicyType};
use crate::rib::{RibSubType, RibType, RouteBatch, RouteEntryV4, RouteEntryV6};

const V4L: AfiSafi = AfiSafi {
    afi: Afi::Ip,
    safi: Safi::MplsLabel,
};
const V6L: AfiSafi = AfiSafi {
    afi: Afi::Ip6,
    safi: Safi::MplsLabel,
};

/// The path-id a redistributed static route is stored under.
const STATIC: u32 = 2;
/// The path-id a redistributed kernel route is stored under.
const KERNEL: u32 = 5;
/// The path-id a redistributed DHCP route is stored under.
const DHCP: u32 = 6;
/// The RIB's cost of every route delivered here.
const COST: u32 = 10;
/// The tag the policies of the scenarios keep out.
const KEPT_OUT: u32 = 7;

/// `match tag 7` → deny; anything else permitted with local-pref 200,
/// MED 55 and weight 100.
fn deny_tag_7() -> PolicyList {
    let mut list = PolicyList::default();
    list.entry(10).match_tag = Some(KEPT_OUT);
    list.entry(10).action = PolicyAction::Deny;
    list.entry(20).action = PolicyAction::Permit;
    list.entry(20).local_pref = Some(NumericSet::Set(200));
    list.entry(20).med = Some(NumericSet::Set(55));
    list.entry(20).weight = Some(100);
    list
}

/// Everything permitted, as it is.
fn permit_all() -> PolicyList {
    let mut list = PolicyList::default();
    list.entry(10).action = PolicyAction::Permit;
    list
}

fn words(w: &[&str]) -> Args {
    Args(w.iter().map(|w| w.to_string()).collect())
}

fn family(fam: AfiSafi) -> &'static str {
    match (fam.afi, fam.safi) {
        (Afi::Ip, Safi::Unicast) => "ipv4",
        (Afi::Ip6, Safi::Unicast) => "ipv6",
        (Afi::Ip, Safi::MplsLabel) => "label-v4",
        (Afi::Ip6, Safi::MplsLabel) => "label-v6",
        _ => unreachable!(),
    }
}

impl Lab {
    /// Watch what is sent to the policy task from here on.
    fn policy_task(&mut self) -> mpsc::UnboundedReceiver<crate::policy::Message> {
        let (tx, rx) = mpsc::unbounded_channel();
        self.bgp.policy_tx = tx;
        rx
    }

    /// `afi-safi <fam> redistribute static`.
    fn redist_static(&mut self, fam: AfiSafi, op: ConfigOp) {
        config_redistribute_static(&mut self.bgp, words(&[family(fam)]), op).unwrap();
    }

    /// `afi-safi <fam> redistribute static policy <name>`, and its `no`.
    fn static_policy(&mut self, fam: AfiSafi, name: &str, op: ConfigOp) {
        config_redistribute_static_policy(&mut self.bgp, words(&[family(fam), name]), op).unwrap();
    }

    /// `afi-safi <fam> redistribute static metric <n>`, and its `no`.
    fn static_metric(&mut self, fam: AfiSafi, metric: u32, op: ConfigOp) {
        let metric = metric.to_string();
        config_redistribute_static_metric(&mut self.bgp, words(&[family(fam), &metric]), op)
            .unwrap();
    }

    /// The end of the commit the callbacks above were part of.
    async fn commit(&mut self) {
        self.bgp.redist_commit_end();
        self.settle().await;
    }

    /// The policy task's answer for `name`, bound to the static row of
    /// `fam`: its definition, `None` when there is none.
    async fn answer(&mut self, fam: AfiSafi, name: &str, list: Option<PolicyList>) {
        let ident = redist_policy_ident(fam, BgpRedistSource::Static).unwrap();
        self.answer_ident(ident, name, list).await;
    }

    /// [`Self::answer`] for the row watched under `ident`.
    async fn answer_ident(&mut self, ident: usize, name: &str, list: Option<PolicyList>) {
        self.bgp
            .process_policy_msg(PolicyRx::PolicyList {
                name: name.to_string(),
                ident,
                policy_type: PolicyType::Redistribute,
                policy_list: list,
            })
            .await;
        self.settle().await;
    }

    /// The RIB delivers static routes `(prefix, tag)` to `redistribute
    /// static`, at cost [`COST`].
    async fn deliver_static(&mut self, routes: &[(&str, u32)]) {
        self.deliver_as(RibType::Static, routes).await;
    }

    /// [`Self::deliver_static`] for the routes of `rtype`.
    async fn deliver_as(&mut self, rtype: RibType, routes: &[(&str, u32)]) {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for (prefix, tag) in routes {
            match prefix.parse::<IpNet>().unwrap() {
                IpNet::V4(prefix) => v4.push(RouteEntryV4 {
                    prefix,
                    nexthop: Ipv4Addr::new(10, 0, 0, 1),
                    subtype: RibSubType::Default,
                    metric: COST,
                    tag: *tag,
                    ifindex: 5,
                }),
                IpNet::V6(prefix) => v6.push(RouteEntryV6 {
                    prefix,
                    nexthop: "2001:db8:ffff::1".parse().unwrap(),
                    subtype: RibSubType::Default,
                    metric: COST,
                    tag: *tag,
                    ifindex: 5,
                }),
            }
        }
        if !v4.is_empty() {
            self.bgp.route_redist_add(rtype, RouteBatch::V4(v4));
        }
        if !v6.is_empty() {
            self.bgp.route_redist_add(rtype, RouteBatch::V6(v6));
        }
        self.settle().await;
    }

    /// The Loc-RIB row of the static route to `prefix` in `fam`, in the
    /// table main reads; `None` when it is not originated.
    fn originated(&self, fam: AfiSafi, prefix: &str) -> Option<BgpRib> {
        self.originated_as(fam, prefix, STATIC)
    }

    /// [`Self::originated`] for the source stored under `remote_id`.
    fn originated_as(&self, fam: AfiSafi, prefix: &str, remote_id: u32) -> Option<BgpRib> {
        let rows = match (fam.safi, prefix.parse::<IpNet>().unwrap()) {
            (Safi::Unicast, IpNet::V4(p)) => self.bgp.shard.v4.0.get(&p),
            (Safi::Unicast, IpNet::V6(p)) => self.bgp.shard.v6.0.get(&p),
            (Safi::MplsLabel, IpNet::V4(p)) => self.bgp.shard.v4lu.0.get(&p),
            (Safi::MplsLabel, IpNet::V6(p)) => self.bgp.shard.v6lu.0.get(&p),
            _ => unreachable!(),
        };
        rows.and_then(|rows| {
            rows.iter()
                .find(|row| row.ident == ORIGINATED_PEER && row.remote_id == remote_id)
                .cloned()
        })
    }

    /// The MED the static route to `prefix` is originated with in `fam`.
    fn med(&self, fam: AfiSafi, prefix: &str) -> Option<u32> {
        self.med_of(fam, prefix, STATIC)
    }

    /// [`Self::med`] for the source stored under `remote_id`.
    fn med_of(&self, fam: AfiSafi, prefix: &str, remote_id: u32) -> Option<u32> {
        self.originated_as(fam, prefix, remote_id)
            .and_then(|row| row.attr.med.as_ref().map(|med| med.med))
    }
}

/// The prefixes of the unicast scenarios: one the policies keep out
/// (tag 7), one they let in (no tag), in both families.
const ROUTES: [(&str, u32); 4] = [
    ("10.50.1.0/24", KEPT_OUT),
    ("10.50.2.0/24", 0),
    ("2001:db8:50:1::/64", KEPT_OUT),
    ("2001:db8:50:2::/64", 0),
];

/// The policy decides what is originated and with what: the route it
/// denies is neither in the Loc-RIB nor sent; the one it permits is,
/// with what its set clauses made of it.
#[tokio::test]
async fn the_policy_decides_what_is_originated_and_with_what() {
    for n in SHARDS {
        let mut lab = Lab::with_addresses(n);
        let a = lab.peer(NH4, 65000, |_| {});
        for fam in [V4U, V6U] {
            lab.redist_static(fam, ConfigOp::Set);
            lab.static_policy(fam, "P", ConfigOp::Set);
            lab.answer(fam, "P", Some(deny_tag_7())).await;
        }
        lab.deliver_static(&ROUTES).await;
        for (fam, out, inn) in [
            (V4U, "10.50.1.0/24", "10.50.2.0/24"),
            (V6U, "2001:db8:50:1::/64", "2001:db8:50:2::/64"),
        ] {
            assert!(lab.originated(fam, out).is_none(), "{out} at N={n}");
            assert!(!lab.advertised(out, a), "{out} at N={n}");
            let row = lab.originated(fam, inn).expect(inn);
            assert_eq!(
                row.attr.med.as_ref().map(|m| m.med),
                Some(55),
                "{inn} at N={n}"
            );
            assert_eq!(
                row.attr.local_pref.as_ref().map(|l| l.local_pref),
                Some(200),
                "{inn} at N={n}"
            );
            assert_eq!(row.weight, 100, "{inn} at N={n}");
            assert!(lab.advertised(inn, a), "{inn} at N={n}");
        }
    }
}

/// Without a policy the route is originated with the RIB's cost as MED
/// and the weight of a route of this router's own.
#[tokio::test]
async fn without_a_policy_every_route_is_originated_as_it_comes() {
    for n in SHARDS {
        let mut lab = Lab::with_addresses(n);
        for fam in [V4U, V6U] {
            lab.redist_static(fam, ConfigOp::Set);
        }
        lab.deliver_static(&ROUTES).await;
        for (prefix, _) in ROUTES {
            let fam = if prefix.contains(':') { V6U } else { V4U };
            let row = lab.originated(fam, prefix).expect(prefix);
            assert_eq!(
                row.attr.med.as_ref().map(|m| m.med),
                Some(COST),
                "{prefix} at N={n}"
            );
            assert_eq!(row.attr.local_pref, None, "{prefix} at N={n}");
            assert_eq!(row.weight, 32768, "{prefix} at N={n}");
        }
    }
}

/// A route that comes before the policy task has answered is kept out:
/// a bound name is deny-all until it resolves. The answer runs the
/// routes of the row; a later answer that the name is gone keeps them
/// all out again.
#[tokio::test]
async fn until_the_name_resolves_nothing_is_originated() {
    for n in SHARDS {
        let mut lab = Lab::with_addresses(n);
        for fam in [V4U, V6U] {
            lab.redist_static(fam, ConfigOp::Set);
            lab.static_policy(fam, "P", ConfigOp::Set);
        }
        lab.deliver_static(&ROUTES).await;
        for (prefix, _) in ROUTES {
            let fam = if prefix.contains(':') { V6U } else { V4U };
            assert!(lab.originated(fam, prefix).is_none(), "{prefix} at N={n}");
        }
        for fam in [V4U, V6U] {
            lab.answer(fam, "P", Some(deny_tag_7())).await;
        }
        for (prefix, tag) in ROUTES {
            let fam = if prefix.contains(':') { V6U } else { V4U };
            assert_eq!(
                lab.originated(fam, prefix).is_some(),
                tag != KEPT_OUT,
                "{prefix} at N={n}"
            );
        }
        // `no policy-options policy P`.
        for fam in [V4U, V6U] {
            lab.answer(fam, "P", None).await;
        }
        for (prefix, _) in ROUTES {
            let fam = if prefix.contains(':') { V6U } else { V4U };
            assert!(lab.originated(fam, prefix).is_none(), "{prefix} at N={n}");
        }
    }
}

/// A changed definition runs the routes of the row again: what it now
/// denies is withdrawn, what it now permits is originated.
#[tokio::test]
async fn a_changed_policy_runs_the_routes_again() {
    for n in SHARDS {
        let mut lab = Lab::with_addresses(n);
        let a = lab.peer(NH4, 65000, |_| {});
        for fam in [V4U, V6U] {
            lab.redist_static(fam, ConfigOp::Set);
            lab.static_policy(fam, "P", ConfigOp::Set);
            lab.answer(fam, "P", Some(permit_all())).await;
        }
        lab.deliver_static(&ROUTES).await;
        for (prefix, _) in ROUTES {
            let fam = if prefix.contains(':') { V6U } else { V4U };
            assert_eq!(lab.med(fam, prefix), Some(COST), "{prefix} at N={n}");
            assert!(lab.advertised(prefix, a), "{prefix} at N={n}");
        }
        for fam in [V4U, V6U] {
            lab.answer(fam, "P", Some(deny_tag_7())).await;
        }
        for (prefix, tag) in ROUTES {
            let fam = if prefix.contains(':') { V6U } else { V4U };
            if tag == KEPT_OUT {
                assert!(lab.originated(fam, prefix).is_none(), "{prefix} at N={n}");
                assert!(!lab.advertised(prefix, a), "{prefix} at N={n}");
            } else {
                assert_eq!(lab.med(fam, prefix), Some(55), "{prefix} at N={n}");
                assert!(lab.advertised(prefix, a), "{prefix} at N={n}");
            }
        }
        for fam in [V4U, V6U] {
            lab.answer(fam, "P", Some(permit_all())).await;
        }
        for (prefix, _) in ROUTES {
            let fam = if prefix.contains(':') { V6U } else { V4U };
            assert_eq!(lab.med(fam, prefix), Some(COST), "{prefix} at N={n}");
            assert!(lab.advertised(prefix, a), "{prefix} at N={n}");
        }
    }
}

/// `no policy` originates every route of the row as it comes, at the end
/// of the commit; the answer of the policy task to the unbinding is not
/// the row's any more. The name is registered with the policy task when
/// it is bound and unregistered when it is not.
#[tokio::test]
async fn unbinding_originates_every_route_at_the_end_of_the_commit() {
    for n in SHARDS {
        let mut lab = Lab::with_addresses(n);
        let mut task = lab.policy_task();
        lab.redist_static(V4U, ConfigOp::Set);
        lab.static_policy(V4U, "P", ConfigOp::Set);
        let ident = redist_policy_ident(V4U, BgpRedistSource::Static).unwrap();
        match task.try_recv() {
            Ok(crate::policy::Message::Register {
                name,
                ident: i,
                policy_type: PolicyType::Redistribute,
                ..
            }) => assert_eq!((name.as_str(), i), ("P", ident), "N={n}"),
            other => panic!("a Register, got {other:?}"),
        }
        lab.answer(V4U, "P", Some(deny_tag_7())).await;
        lab.deliver_static(&ROUTES[..2]).await;
        assert!(lab.originated(V4U, "10.50.1.0/24").is_none(), "N={n}");

        lab.static_policy(V4U, "P", ConfigOp::Delete);
        match task.try_recv() {
            Ok(crate::policy::Message::Unregister {
                name,
                ident: i,
                policy_type: PolicyType::Redistribute,
                ..
            }) => assert_eq!((name.as_str(), i), ("P", ident), "N={n}"),
            other => panic!("an Unregister, got {other:?}"),
        }
        // Not before the commit is in.
        lab.settle().await;
        assert!(lab.originated(V4U, "10.50.1.0/24").is_none(), "N={n}");
        lab.commit().await;
        for (prefix, _) in &ROUTES[..2] {
            assert_eq!(lab.med(V4U, prefix), Some(COST), "{prefix} at N={n}");
        }
        // The task answers the Unregister with `None` for the old name.
        lab.answer(V4U, "P", None).await;
        for (prefix, _) in &ROUTES[..2] {
            assert_eq!(lab.med(V4U, prefix), Some(COST), "{prefix} at N={n}");
        }
    }
}

/// Deleting the whole row in one commit, its `policy` with it, never
/// originates what the policy kept out; the policy watch goes with the
/// row.
#[tokio::test]
async fn deleting_the_row_does_not_let_out_what_the_policy_kept_out() {
    for n in SHARDS {
        let mut lab = Lab::with_addresses(n);
        lab.redist_static(V4U, ConfigOp::Set);
        lab.static_policy(V4U, "P", ConfigOp::Set);
        lab.answer(V4U, "P", Some(deny_tag_7())).await;
        lab.deliver_static(&ROUTES[..2]).await;
        let mut task = lab.policy_task();
        for order in [[true, false], [false, true]] {
            for leaf_first in order {
                if leaf_first {
                    lab.static_policy(V4U, "P", ConfigOp::Delete);
                } else {
                    lab.redist_static(V4U, ConfigOp::Delete);
                }
            }
            lab.commit().await;
            assert!(lab.originated(V4U, "10.50.1.0/24").is_none(), "N={n}");
            assert!(lab.bgp.redistribute.is_empty(), "N={n}");
            assert!(
                matches!(
                    task.try_recv(),
                    Ok(crate::policy::Message::Unregister { .. })
                ),
                "N={n}"
            );
            assert!(task.try_recv().is_err(), "one Unregister, N={n}");
            // Put it back for the other order.
            lab.redist_static(V4U, ConfigOp::Set);
            lab.static_policy(V4U, "P", ConfigOp::Set);
            lab.answer(V4U, "P", Some(deny_tag_7())).await;
            while task.try_recv().is_ok() {}
        }
    }
}

/// `metric` is the MED in place of the RIB's cost, the policy reads and
/// can change it, and a change of it runs the routes of the row again
/// at the end of the commit.
#[tokio::test]
async fn a_changed_metric_runs_the_routes_again() {
    for n in SHARDS {
        let mut lab = Lab::with_addresses(n);
        let mut p = PolicyList::default();
        p.entry(10).match_med = Some(crate::policy::NumericMatch::Eq(99));
        p.entry(10).action = PolicyAction::Deny;
        p.entry(20).action = PolicyAction::Permit;
        for fam in [V4U, V6U] {
            lab.redist_static(fam, ConfigOp::Set);
            lab.static_metric(fam, 20, ConfigOp::Set);
        }
        lab.commit().await;
        lab.deliver_static(&ROUTES).await;
        for (prefix, _) in ROUTES {
            let fam = if prefix.contains(':') { V6U } else { V4U };
            assert_eq!(lab.med(fam, prefix), Some(20), "{prefix} at N={n}");
        }
        for fam in [V4U, V6U] {
            lab.static_metric(fam, 30, ConfigOp::Set);
        }
        lab.commit().await;
        for (prefix, _) in ROUTES {
            let fam = if prefix.contains(':') { V6U } else { V4U };
            assert_eq!(lab.med(fam, prefix), Some(30), "{prefix} at N={n}");
        }
        for fam in [V4U, V6U] {
            lab.static_metric(fam, 30, ConfigOp::Delete);
        }
        lab.commit().await;
        for (prefix, _) in ROUTES {
            let fam = if prefix.contains(':') { V6U } else { V4U };
            assert_eq!(lab.med(fam, prefix), Some(COST), "{prefix} at N={n}");
        }
        // `match med` reads the metric.
        for fam in [V4U, V6U] {
            lab.static_policy(fam, "P", ConfigOp::Set);
            lab.answer(fam, "P", Some(p.clone())).await;
            lab.static_metric(fam, 99, ConfigOp::Set);
        }
        lab.commit().await;
        for (prefix, _) in ROUTES {
            let fam = if prefix.contains(':') { V6U } else { V4U };
            assert!(lab.originated(fam, prefix).is_none(), "{prefix} at N={n}");
        }
    }
}

/// Each family takes the policy of its own row: labeled unicast and
/// unicast fed by one RIB subscription, one with a policy, one without.
#[tokio::test]
async fn each_family_takes_the_policy_of_its_own_row() {
    for n in SHARDS {
        let mut lab = Lab::with_addresses(n);
        for fam in [V4U, V6U, V4L, V6L] {
            lab.redist_static(fam, ConfigOp::Set);
        }
        for fam in [V4L, V6L] {
            lab.static_policy(fam, "P", ConfigOp::Set);
            lab.answer(fam, "P", Some(deny_tag_7())).await;
        }
        lab.deliver_static(&ROUTES).await;
        for (prefix, tag) in ROUTES {
            let (uni, lu) = if prefix.contains(':') {
                (V6U, V6L)
            } else {
                (V4U, V4L)
            };
            assert_eq!(lab.med(uni, prefix), Some(COST), "{prefix} at N={n}");
            if tag == KEPT_OUT {
                assert!(lab.originated(lu, prefix).is_none(), "{prefix} at N={n}");
            } else {
                let row = lab.originated(lu, prefix).expect(prefix);
                assert_eq!(
                    row.attr.med.as_ref().map(|m| m.med),
                    Some(55),
                    "{prefix} at N={n}"
                );
                assert_eq!(row.weight, 100, "{prefix} at N={n}");
                assert!(row.label.is_some(), "{prefix} at N={n}");
            }
        }
        // A changed policy of the labeled row leaves unicast alone.
        for fam in [V4L, V6L] {
            lab.answer(fam, "P", None).await;
        }
        for (prefix, _) in ROUTES {
            let (uni, lu) = if prefix.contains(':') {
                (V6U, V6L)
            } else {
                (V4U, V4L)
            };
            assert!(lab.originated(lu, prefix).is_none(), "{prefix} at N={n}");
            assert_eq!(lab.med(uni, prefix), Some(COST), "{prefix} at N={n}");
        }
    }
}

/// `match rpki` in the policy reads the state of the route as
/// originated, from the router's own AS; a change of the VRPs runs the
/// routes it covers through the policy again.
#[tokio::test]
async fn match_rpki_reads_the_state_from_the_routers_own_as() {
    for n in SHARDS {
        let mut lab = Lab::with_addresses(n);
        lab.vrps(&[
            ("10.50.1.0/24", 24, 65009),
            ("10.50.2.0/24", 24, 65000),
            ("2001:db8:50:1::/64", 64, 65009),
            ("2001:db8:50:2::/64", 64, 65000),
        ])
        .await;
        for fam in [V4U, V6U] {
            lab.redist_static(fam, ConfigOp::Set);
            lab.static_policy(fam, "P", ConfigOp::Set);
            lab.answer(fam, "P", Some(deny(Invalid))).await;
        }
        lab.deliver_static(&[
            ("10.50.1.0/24", 0),
            ("10.50.2.0/24", 0),
            ("2001:db8:50:1::/64", 0),
            ("2001:db8:50:2::/64", 0),
        ])
        .await;
        for (prefix, kept_out) in [
            ("10.50.1.0/24", true),
            ("10.50.2.0/24", false),
            ("2001:db8:50:1::/64", true),
            ("2001:db8:50:2::/64", false),
        ] {
            let fam = if prefix.contains(':') { V6U } else { V4U };
            assert_eq!(
                lab.originated(fam, prefix).is_none(),
                kept_out,
                "{prefix} at N={n}"
            );
        }
        // The VRPs turn round: what was invalid is valid, and the other
        // way round.
        lab.vrps(&[
            ("10.50.1.0/24", 24, 65000),
            ("10.50.2.0/24", 24, 65009),
            ("2001:db8:50:1::/64", 64, 65000),
            ("2001:db8:50:2::/64", 64, 65009),
        ])
        .await;
        for (prefix, kept_out) in [
            ("10.50.1.0/24", false),
            ("10.50.2.0/24", true),
            ("2001:db8:50:1::/64", false),
            ("2001:db8:50:2::/64", true),
        ] {
            let fam = if prefix.contains(':') { V6U } else { V4U };
            assert_eq!(
                lab.originated(fam, prefix).is_none(),
                kept_out,
                "{prefix} after the change at N={n}"
            );
        }
    }
}

/// A row whose policy does not read the state is not run again when the
/// VRPs change: its routes are not sent again for nothing.
#[tokio::test]
async fn a_change_of_vrps_leaves_a_row_whose_policy_does_not_read_it() {
    for n in SHARDS {
        let mut lab = Lab::with_addresses(n);
        let a = lab.peer(NH4, 65000, |_| {});
        lab.redist_static(V4U, ConfigOp::Set);
        lab.static_policy(V4U, "P", ConfigOp::Set);
        lab.answer(V4U, "P", Some(deny_tag_7())).await;
        lab.deliver_static(&[("10.50.2.0/24", 0)]).await;
        assert!(lab.advertised("10.50.2.0/24", a), "N={n}");
        lab.queued();
        let before = lab.originated(V4U, "10.50.2.0/24").unwrap();
        lab.vrps(&[("10.50.2.0/24", 24, 65000)]).await;
        // The state is followed where the route is …
        assert_eq!(lab.own_state("10.50.2.0/24", STATIC), Some(Valid), "N={n}");
        // … and the route is not originated again.
        let after = lab.originated(V4U, "10.50.2.0/24").unwrap();
        assert_eq!(after.local_id, before.local_id, "N={n}");
        assert_eq!(lab.queued(), 0, "N={n}");
    }
}

/// Two rows bound to one name each hear of it under an ident of its
/// own; unbinding one leaves the other bound.
#[tokio::test]
async fn two_rows_bound_to_one_name_are_watched_apart() {
    let mut idents = std::collections::BTreeSet::new();
    for fam in [V4U, V6U, V4L, V6L] {
        for src in [
            BgpRedistSource::Kernel,
            BgpRedistSource::Connected,
            BgpRedistSource::Static,
            BgpRedistSource::Isis,
            BgpRedistSource::Ospf,
            BgpRedistSource::Dhcp,
        ] {
            let ident = redist_policy_ident(fam, src).unwrap();
            assert_eq!(redist_policy_ident_decode(ident), Some((fam, src)));
            assert!(idents.insert(ident), "{fam:?} {src:?}");
        }
    }
    assert_eq!(redist_policy_ident_decode(idents.len()), None);
    let vpn = AfiSafi {
        afi: Afi::Ip,
        safi: Safi::MplsVpn,
    };
    assert_eq!(redist_policy_ident(vpn, BgpRedistSource::Static), None);

    let mut lab = Lab::with_addresses(1);
    let mut task = lab.policy_task();
    lab.redist_static(V4U, ConfigOp::Set);
    lab.static_policy(V4U, "P", ConfigOp::Set);
    config_redistribute_connected(&mut lab.bgp, words(&["ipv4"]), ConfigOp::Set).unwrap();
    config_redistribute_connected_policy(&mut lab.bgp, words(&["ipv4", "P"]), ConfigOp::Set)
        .unwrap();
    let mut registered = Vec::new();
    while let Ok(crate::policy::Message::Register { ident, .. }) = task.try_recv() {
        registered.push(ident);
    }
    assert_eq!(
        registered,
        [
            redist_policy_ident(V4U, BgpRedistSource::Static).unwrap(),
            redist_policy_ident(V4U, BgpRedistSource::Connected).unwrap(),
        ]
    );
    config_redistribute_connected_policy(&mut lab.bgp, words(&["ipv4", "P"]), ConfigOp::Delete)
        .unwrap();
    lab.commit().await;
    let static_row = &lab.bgp.redistribute[&(V4U, BgpRedistSource::Static)];
    assert_eq!(static_row.policy.as_deref(), Some("P"));
    let connected_row = &lab.bgp.redistribute[&(V4U, BgpRedistSource::Connected)];
    assert_eq!(connected_row.policy, None);
}

/// Bound to another name, the row waits for that name's answer: until
/// it comes, a new route of the row is kept out, and a late answer for
/// the name it was bound to before is not the row's.
#[tokio::test]
async fn a_rebound_row_waits_for_the_answer_for_its_new_name() {
    for n in SHARDS {
        let mut lab = Lab::with_addresses(n);
        lab.redist_static(V4U, ConfigOp::Set);
        lab.static_policy(V4U, "P", ConfigOp::Set);
        lab.answer(V4U, "P", Some(permit_all())).await;
        lab.deliver_static(&[("10.50.2.0/24", 0)]).await;
        assert_eq!(lab.med(V4U, "10.50.2.0/24"), Some(COST), "N={n}");

        lab.static_policy(V4U, "Q", ConfigOp::Set);
        lab.commit().await;
        // P's definition does not decide for a route that comes now.
        lab.deliver_static(&[("10.50.3.0/24", 0)]).await;
        assert!(lab.originated(V4U, "10.50.3.0/24").is_none(), "N={n}");
        // Nor does a late answer for P.
        lab.answer(V4U, "P", Some(permit_all())).await;
        assert!(lab.originated(V4U, "10.50.3.0/24").is_none(), "N={n}");
        // Q's answer does.
        lab.answer(V4U, "Q", Some(deny_tag_7())).await;
        assert_eq!(lab.med(V4U, "10.50.3.0/24"), Some(55), "N={n}");
        assert_eq!(lab.med(V4U, "10.50.2.0/24"), Some(55), "N={n}");
    }
}

/// A change of VRPs runs again only the routes it covers: a route of
/// the row outside the changed VRPs is not sent again.
#[tokio::test]
async fn a_change_of_vrps_runs_again_only_the_routes_it_covers() {
    for n in SHARDS {
        let mut lab = Lab::with_addresses(n);
        let a = lab.peer(NH4, 65000, |_| {});
        lab.redist_static(V4U, ConfigOp::Set);
        lab.static_policy(V4U, "P", ConfigOp::Set);
        lab.answer(V4U, "P", Some(deny(Invalid))).await;
        lab.deliver_static(&[("10.50.2.0/24", 0), ("10.60.1.0/24", 0)])
            .await;
        assert!(lab.advertised("10.50.2.0/24", a), "N={n}");
        assert!(lab.advertised("10.60.1.0/24", a), "N={n}");
        lab.queued();
        // Covers 10.50.2.0/24 alone, which stays permitted.
        lab.vrps(&[("10.50.0.0/16", 24, 65000)]).await;
        assert_eq!(lab.own_state("10.50.2.0/24", STATIC), Some(Valid), "N={n}");
        assert!(lab.queued() <= 1, "N={n}");
    }
}

// The RIB feed the families of an AFI share: one subscription per AFI
// and source, carrying the union of the rows' filters, each family
// keeping out what its own row does not admit.

/// What BGP asked of the RIB for redistribution: `(kind, afi, rtype,
/// subtypes)`, the kind `add`, `update` or `del`.
type Asked = (
    &'static str,
    crate::rib::RedistAfi,
    RibType,
    Vec<RibSubType>,
);

/// The path-id a redistributed IS-IS route is stored under.
const ISIS: u32 = 4;

impl Lab {
    /// The redistribution messages sent to the RIB since the last call.
    fn asked(&mut self) -> Vec<Asked> {
        let mut out = Vec::new();
        while let Ok(m) = self.rib.try_recv() {
            match m.msg {
                crate::rib::Message::RedistAdd {
                    afi,
                    rtype,
                    subtypes,
                    ..
                } => out.push(("add", afi, rtype, subtypes.into_iter().collect())),
                crate::rib::Message::RedistUpdate {
                    afi,
                    rtype,
                    subtypes,
                    ..
                } => out.push(("update", afi, rtype, subtypes.into_iter().collect())),
                crate::rib::Message::RedistDel { afi, rtype, .. } => {
                    out.push(("del", afi, rtype, Vec::new()))
                }
                _ => {}
            }
        }
        out
    }

    /// `afi-safi <fam> redistribute isis`, and its `no`.
    fn redist_isis(&mut self, fam: AfiSafi, op: ConfigOp) {
        crate::bgp::config::config_redistribute_isis(&mut self.bgp, words(&[family(fam)]), op)
            .unwrap();
    }

    /// `afi-safi <fam> redistribute isis level <level>`, and its `no`.
    fn isis_level(&mut self, fam: AfiSafi, level: &str, op: ConfigOp) {
        crate::bgp::config::config_redistribute_isis_level(
            &mut self.bgp,
            words(&[family(fam), level]),
            op,
        )
        .unwrap();
    }

    /// The RIB delivers `rtype` routes `(prefix, subtype)`.
    async fn deliver_rib(&mut self, rtype: RibType, routes: &[(&str, RibSubType)]) {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for (prefix, subtype) in routes {
            match prefix.parse::<IpNet>().unwrap() {
                IpNet::V4(prefix) => v4.push(RouteEntryV4 {
                    prefix,
                    nexthop: Ipv4Addr::new(10, 0, 0, 1),
                    subtype: subtype.clone(),
                    metric: COST,
                    tag: 0,
                    ifindex: 5,
                }),
                IpNet::V6(prefix) => v6.push(RouteEntryV6 {
                    prefix,
                    nexthop: "2001:db8:ffff::1".parse().unwrap(),
                    subtype: subtype.clone(),
                    metric: COST,
                    tag: 0,
                    ifindex: 5,
                }),
            }
        }
        if !v4.is_empty() {
            self.bgp.route_redist_add(rtype, RouteBatch::V4(v4));
        }
        if !v6.is_empty() {
            self.bgp.route_redist_add(rtype, RouteBatch::V6(v6));
        }
        self.settle().await;
    }

    /// Whether `prefix` is originated in `fam` under path-id `id`.
    fn has(&self, fam: AfiSafi, prefix: &str, id: u32) -> bool {
        let rows = match (fam.safi, prefix.parse::<IpNet>().unwrap()) {
            (Safi::Unicast, IpNet::V4(p)) => self.bgp.shard.v4.0.get(&p),
            (Safi::Unicast, IpNet::V6(p)) => self.bgp.shard.v6.0.get(&p),
            (Safi::MplsLabel, IpNet::V4(p)) => self.bgp.shard.v4lu.0.get(&p),
            (Safi::MplsLabel, IpNet::V6(p)) => self.bgp.shard.v6lu.0.get(&p),
            _ => unreachable!(),
        };
        rows.is_some_and(|rows| {
            rows.iter()
                .any(|row| row.ident == ORIGINATED_PEER && row.remote_id == id)
        })
    }
}

use crate::rib::RedistAfi;

/// Unicast and labeled unicast of an AFI share one RIB subscription:
/// the first row asks for it, the second changes nothing the RIB has to
/// know of, and only the last row's going ends it. The family whose row
/// goes withdraws its routes; the other keeps them.
#[tokio::test]
async fn one_family_going_leaves_the_others_routes() {
    for n in SHARDS {
        let mut lab = Lab::with_addresses(n);
        lab.asked();
        for (uni, lu, afi) in [(V4U, V4L, RedistAfi::Ipv4), (V6U, V6L, RedistAfi::Ipv6)] {
            lab.redist_static(uni, ConfigOp::Set);
            assert_eq!(
                lab.asked(),
                [("add", afi, RibType::Static, vec![])],
                "N={n}"
            );
            lab.redist_static(lu, ConfigOp::Set);
            assert_eq!(
                lab.asked(),
                [("update", afi, RibType::Static, vec![])],
                "N={n}"
            );
        }
        lab.commit().await;
        lab.deliver_static(&ROUTES).await;
        for (prefix, _) in ROUTES {
            let (uni, lu) = if prefix.contains(':') {
                (V6U, V6L)
            } else {
                (V4U, V4L)
            };
            assert!(lab.has(uni, prefix, STATIC), "{prefix} at N={n}");
            assert!(lab.has(lu, prefix, STATIC), "{prefix} at N={n}");
        }
        for (uni, afi) in [(V4U, RedistAfi::Ipv4), (V6U, RedistAfi::Ipv6)] {
            lab.redist_static(uni, ConfigOp::Delete);
            assert_eq!(
                lab.asked(),
                [("update", afi, RibType::Static, vec![])],
                "N={n}"
            );
        }
        lab.commit().await;
        for (prefix, _) in ROUTES {
            let (uni, lu) = if prefix.contains(':') {
                (V6U, V6L)
            } else {
                (V4U, V4L)
            };
            assert!(!lab.has(uni, prefix, STATIC), "{prefix} at N={n}");
            assert!(lab.has(lu, prefix, STATIC), "{prefix} at N={n}");
        }
        // A row that comes back takes the routes the other has delivered.
        lab.redist_static(V4U, ConfigOp::Set);
        lab.commit().await;
        assert!(lab.has(V4U, "10.50.2.0/24", STATIC), "N={n}");
        lab.asked();
        for (uni, lu, afi) in [(V4U, V4L, RedistAfi::Ipv4), (V6U, V6L, RedistAfi::Ipv6)] {
            lab.redist_static(uni, ConfigOp::Delete);
            lab.redist_static(lu, ConfigOp::Delete);
            let asked = lab.asked();
            assert_eq!(
                asked.last(),
                Some(&("del", afi, RibType::Static, vec![])),
                "N={n}"
            );
            assert_eq!(asked.iter().filter(|a| a.0 == "del").count(), 1, "N={n}");
        }
        // Nothing left: a delete of what is not there asks nothing.
        lab.redist_static(V4U, ConfigOp::Delete);
        assert!(lab.asked().is_empty(), "N={n}");
    }
}

/// The subscription carries the union of the rows' IS-IS levels, every
/// level when one row has none; each family originates only the levels
/// its own row admits, and a changed level runs its routes again.
#[tokio::test]
async fn each_family_admits_its_own_levels() {
    use RibSubType::{IsisLevel1, IsisLevel2};
    for n in SHARDS {
        let mut lab = Lab::with_addresses(n);
        lab.asked();
        lab.redist_isis(V4U, ConfigOp::Set);
        lab.isis_level(V4U, "level-1", ConfigOp::Set);
        lab.redist_isis(V4L, ConfigOp::Set);
        lab.isis_level(V4L, "level-2", ConfigOp::Set);
        let asked = lab.asked();
        assert_eq!(asked[0].0, "add", "N={n}");
        assert_eq!(
            asked.last(),
            Some(&(
                "update",
                RedistAfi::Ipv4,
                RibType::Isis,
                // `level-1` is level-1 and intra-area routes.
                vec![IsisLevel1, IsisLevel2, RibSubType::IsisIntraArea]
            )),
            "N={n}"
        );
        lab.commit().await;
        lab.deliver_rib(
            RibType::Isis,
            &[("10.70.1.0/24", IsisLevel1), ("10.70.2.0/24", IsisLevel2)],
        )
        .await;
        assert!(lab.has(V4U, "10.70.1.0/24", ISIS), "N={n}");
        assert!(!lab.has(V4U, "10.70.2.0/24", ISIS), "N={n}");
        assert!(!lab.has(V4L, "10.70.1.0/24", ISIS), "N={n}");
        assert!(lab.has(V4L, "10.70.2.0/24", ISIS), "N={n}");

        // ipv4 moves to level 2: the union does not change, and the
        // family's routes are run again.
        lab.isis_level(V4U, "level-2", ConfigOp::Set);
        lab.isis_level(V4U, "level-1", ConfigOp::Delete);
        lab.commit().await;
        assert!(!lab.has(V4U, "10.70.1.0/24", ISIS), "N={n}");
        assert!(lab.has(V4U, "10.70.2.0/24", ISIS), "N={n}");
        assert_eq!(
            lab.asked().last(),
            Some(&("update", RedistAfi::Ipv4, RibType::Isis, vec![IsisLevel2])),
            "N={n}"
        );

        // A row with no level asks for every level.
        lab.isis_level(V4U, "level-2", ConfigOp::Delete);
        assert_eq!(
            lab.asked().last(),
            Some(&("update", RedistAfi::Ipv4, RibType::Isis, vec![])),
            "N={n}"
        );
    }
}

/// A leaf applied before its container makes the row; the container then
/// asks for the subscription with a `RedistAdd`, which the RIB honours
/// for a wildcard filter (a `RedistUpdate` to the empty set it would
/// take for no change). A leaf deleted after its container does not
/// bring the row back.
#[tokio::test]
async fn the_order_of_a_row_and_its_leaves_does_not_matter() {
    let mut lab = Lab::with_addresses(1);
    lab.asked();
    lab.static_metric(V4U, 20, ConfigOp::Set);
    lab.redist_static(V4U, ConfigOp::Set);
    assert_eq!(
        lab.asked(),
        [("add", RedistAfi::Ipv4, RibType::Static, vec![])]
    );

    lab.redist_isis(V4U, ConfigOp::Set);
    lab.isis_level(V4U, "level-2", ConfigOp::Set);
    lab.asked();
    lab.redist_isis(V4U, ConfigOp::Delete);
    lab.isis_level(V4U, "level-2", ConfigOp::Delete);
    lab.static_metric(V4U, 20, ConfigOp::Delete);
    lab.static_policy(V4U, "P", ConfigOp::Delete);
    assert_eq!(
        lab.asked(),
        [("del", RedistAfi::Ipv4, RibType::Isis, vec![])]
    );
    assert!(
        !lab.bgp
            .redistribute
            .contains_key(&(V4U, BgpRedistSource::Isis))
    );

    // A row a leaf made, never asked for, goes without a `RedistDel`.
    lab.static_metric(V6U, 20, ConfigOp::Set);
    lab.redist_static(V6U, ConfigOp::Delete);
    assert!(lab.asked().is_empty());
}

/// A source of the default instance: its callbacks, and what its routes
/// are delivered and stored as.
struct Source {
    src: BgpRedistSource,
    rtype: RibType,
    id: u32,
    set: Row,
    policy: Row,
    metric: Row,
}

type Row = fn(&mut Bgp, Args, ConfigOp) -> Option<()>;

/// `redistribute kernel` in every family: see [`originates_as_static`].
#[tokio::test]
async fn a_kernel_row_originates_as_a_static_row_does() {
    originates_as_static(Source {
        src: BgpRedistSource::Kernel,
        rtype: RibType::Kernel,
        id: KERNEL,
        set: config_redistribute_kernel,
        policy: config_redistribute_kernel_policy,
        metric: config_redistribute_kernel_metric,
    })
    .await;
}

/// `redistribute dhcp` in every family: see [`originates_as_static`].
#[tokio::test]
async fn a_dhcp_row_originates_as_a_static_row_does() {
    originates_as_static(Source {
        src: BgpRedistSource::Dhcp,
        rtype: RibType::Dhcp,
        id: DHCP,
        set: config_redistribute_dhcp,
        policy: config_redistribute_dhcp_policy,
        metric: config_redistribute_dhcp_metric,
    })
    .await;
}

/// The RIB is asked for the routes of `s` once per AFI; a delivered one
/// is originated beside a static one with the row's metric and policy,
/// and goes with the row.
async fn originates_as_static(s: Source) {
    for n in SHARDS {
        for (fam, prefix) in [
            (V4U, "10.50.2.0/24"),
            (V6U, "2001:db8:50:2::/64"),
            (V4L, "10.50.2.0/24"),
            (V6L, "2001:db8:50:2::/64"),
        ] {
            let mut lab = Lab::with_addresses(n);
            let mut task = lab.policy_task();
            let af = family(fam);
            (s.set)(&mut lab.bgp, words(&[af]), ConfigOp::Set).unwrap();
            assert!(lab.bgp.redist_subscribed.contains(&(fam.afi, s.src)));
            (s.metric)(&mut lab.bgp, words(&[af, "0"]), ConfigOp::Set).unwrap();
            lab.redist_static(fam, ConfigOp::Set);
            lab.commit().await;
            lab.deliver_as(s.rtype, &[(prefix, 0)]).await;
            assert_eq!(lab.med_of(fam, prefix, s.id), Some(0), "N={n} {af}");
            assert_eq!(lab.med_of(fam, prefix, STATIC), None, "N={n} {af}");
            lab.deliver_static(&[(prefix, 0)]).await;
            assert_eq!(lab.med_of(fam, prefix, STATIC), Some(COST), "N={n} {af}");
            assert_eq!(lab.med_of(fam, prefix, s.id), Some(0), "N={n} {af}");

            // A name nothing defines keeps the route out.
            (s.policy)(&mut lab.bgp, words(&[af, "P"]), ConfigOp::Set).unwrap();
            let Ok(crate::policy::Message::Register { ident, name, .. }) = task.try_recv() else {
                panic!("N={n} {af}: the policy is not registered");
            };
            assert_eq!(name, "P");
            assert_eq!(redist_policy_ident_decode(ident), Some((fam, s.src)));
            lab.answer_ident(ident, "P", None).await;
            assert_eq!(lab.med_of(fam, prefix, s.id), None, "N={n} {af}");
            lab.answer_ident(ident, "P", Some(deny_tag_7())).await;
            assert_eq!(lab.med_of(fam, prefix, s.id), Some(55), "N={n} {af}");

            (s.set)(&mut lab.bgp, words(&[af]), ConfigOp::Delete).unwrap();
            lab.commit().await;
            assert_eq!(lab.med_of(fam, prefix, s.id), None, "N={n} {af}");
            assert_eq!(lab.med_of(fam, prefix, STATIC), Some(COST), "N={n} {af}");
            assert!(!lab.bgp.redist_subscribed.contains(&(fam.afi, s.src)));
        }
    }
}

/// Every source is stored under an id of its own, in the default instance
/// and in a VRF, and none under 0, which is a `network` statement's.
#[test]
fn every_source_has_an_id_of_its_own() {
    let mut ids = std::collections::BTreeSet::from([0]);
    for rtype in [
        RibType::Kernel,
        RibType::Connected,
        RibType::Static,
        RibType::Isis,
        RibType::Ospf,
        RibType::Dhcp,
    ] {
        let id = Bgp::redist_remote_id(rtype);
        assert!(ids.insert(id), "{rtype:?}");
        assert_eq!(crate::bgp::vrf::inst::redist_remote_id(rtype), id);
        assert!(id < crate::bgp::vrf::inst::IMPORT_ID_BASE);
    }
}
