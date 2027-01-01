//! `redistribute <source> policy <name>`. The name was stored and nothing
//! read it: every route went into the LSP.

use std::collections::VecDeque;

use isis_packet::IsisTlv;
use tokio::sync::mpsc::UnboundedReceiver;

use super::*;
use crate::isis::inst::commit_and_microloop_gate_tests::fresh_isis;
use crate::isis::lsp::lsp_generate;
use crate::policy::{
    Message as PolicyMsg, NumericSet, PolicyAction, PolicyList, PolicyRx, PolicyType,
};
use crate::rib::{RibSubType, RibType, RouteEntryV4, RouteEntryV6};

const V4: IsisRedistAfi = IsisRedistAfi::Ipv4;
const V6: IsisRedistAfi = IsisRedistAfi::Ipv6;
const STATIC: IsisRedistSource = IsisRedistSource::Static;

struct Lab {
    isis: Isis,
    policy: UnboundedReceiver<PolicyMsg>,
}

type Handler = fn(&mut Isis, Args, ConfigOp) -> Option<()>;

/// A router with two static routes of each family in its cache.
fn lab() -> Lab {
    let mut isis = fresh_isis();
    let (tx, policy) = tokio::sync::mpsc::unbounded_channel();
    isis.policy_tx = tx;
    let mut lab = Lab { isis, policy };
    lab.routes();
    lab
}

impl Lab {
    /// What the RIB delivers for a source it was asked for.
    fn routes(&mut self) {
        for n in [1, 2] {
            let prefix = format!("10.71.{n}.0/24").parse().unwrap();
            let route = RouteEntryV4 {
                prefix,
                nexthop: "10.0.7.2".parse().unwrap(),
                subtype: RibSubType::Default,
                metric: 5,
                tag: 0,
                ifindex: 7,
            };
            self.isis.redist_v4.insert((RibType::Static, prefix), route);
            let prefix = format!("2001:db8:71:{n}::/64").parse().unwrap();
            let route = RouteEntryV6 {
                prefix,
                nexthop: "2001:db8:7::2".parse().unwrap(),
                subtype: RibSubType::Default,
                metric: 5,
                tag: 0,
                ifindex: 7,
            };
            self.isis.redist_v6.insert((RibType::Static, prefix), route);
        }
    }

    fn config(&mut self, handler: Handler, op: ConfigOp, words: &[&str]) {
        let words: VecDeque<String> = words.iter().map(|word| word.to_string()).collect();
        handler(&mut self.isis, Args(words), op).unwrap();
    }

    /// The bindings and unbindings the policy task was told of.
    fn asked(&mut self) -> Vec<(&'static str, String, usize)> {
        let mut asked = vec![];
        while let Ok(msg) = self.policy.try_recv() {
            match msg {
                PolicyMsg::Register {
                    name,
                    ident,
                    policy_type: PolicyType::Redistribute,
                    ..
                } => asked.push(("bind", name, ident)),
                PolicyMsg::Unregister {
                    name,
                    ident,
                    policy_type: PolicyType::Redistribute,
                    ..
                } => asked.push(("unbind", name, ident)),
                other => panic!("{other:?}"),
            }
        }
        asked
    }

    fn answer(&mut self, name: &str, afi: IsisRedistAfi, policy_list: Option<PolicyList>) {
        self.isis.process_policy_msg(PolicyRx::PolicyList {
            name: name.to_string(),
            ident: redist_policy_ident(afi, STATIC),
            policy_type: PolicyType::Redistribute,
            policy_list,
        });
    }

    /// The redistributed prefixes in our level-2 LSP, with their metrics.
    fn listed(&mut self) -> Vec<(String, u32)> {
        let lsps = lsp_generate(&mut self.isis.top(), Level::L2, None);
        let mut listed = vec![];
        for tlv in lsps.iter().flat_map(|lsp| lsp.tlvs.iter()) {
            match tlv {
                IsisTlv::ExtIpReach(t) => {
                    listed.extend(t.entries.iter().map(|e| (e.prefix.to_string(), e.metric)))
                }
                IsisTlv::Ipv6Reach(t) => {
                    listed.extend(t.entries.iter().map(|e| (e.prefix.to_string(), e.metric)))
                }
                _ => {}
            }
        }
        listed
    }

    #[track_caller]
    fn assert_listed(&mut self, want: &[(&str, u32)]) {
        let want: Vec<_> = want.iter().map(|(p, m)| (p.to_string(), *m)).collect();
        assert_eq!(self.listed(), want);
    }
}

/// A policy that permits the prefixes of `sets`, with the metric given.
fn permits(sets: &[(&str, Option<u32>)]) -> PolicyList {
    let mut list = PolicyList::default();
    for (seq, (prefix, med)) in (10..).step_by(10).zip(sets) {
        let mut set = crate::policy::PrefixSet::default();
        set.insert(prefix.parse().unwrap(), Default::default());
        let entry = list.entry(seq);
        entry.prefix_set_name = Some(format!("PS{seq}"));
        entry.prefix_set = Some(set);
        entry.med = med.map(NumericSet::Set);
        entry.action = PolicyAction::Permit;
    }
    list
}

#[tokio::test]
async fn a_policy_filters_and_sets_the_metric() {
    let mut lab = lab();
    for (afi, name) in [("ipv4", "P4"), ("ipv6", "P6")] {
        lab.config(config_redistribute_static, ConfigOp::Set, &[afi]);
        lab.config(
            config_redistribute_static_metric,
            ConfigOp::Set,
            &[afi, "30"],
        );
        lab.config(
            config_redistribute_static_policy,
            ConfigOp::Set,
            &[afi, name],
        );
    }
    let bound = |op, name: &str, afi| (op, name.to_string(), redist_policy_ident(afi, STATIC));
    assert_eq!(
        lab.asked(),
        [bound("bind", "P4", V4), bound("bind", "P6", V6)]
    );

    // No definition, no route: before the answer and with a `None`.
    lab.assert_listed(&[]);
    lab.answer("P4", V4, None);
    lab.assert_listed(&[]);

    // Each family has its own policy.
    lab.answer("P4", V4, Some(permits(&[("10.71.1.0/24", None)])));
    lab.assert_listed(&[("10.71.1.0/24", 30)]);
    lab.answer("P6", V6, Some(permits(&[("2001:db8:71:2::/64", Some(55))])));
    lab.assert_listed(&[("10.71.1.0/24", 30), ("2001:db8:71:2::/64", 55)]);

    // Another definition, and a name that is gone.
    let both = permits(&[("10.71.1.0/24", None), ("10.71.2.0/24", Some(7))]);
    lab.answer("P4", V4, Some(both));
    lab.answer("P6", V6, None);
    lab.assert_listed(&[("10.71.1.0/24", 30), ("10.71.2.0/24", 7)]);

    // Without a policy every route is there. The `None` that answers the
    // unbinding is for no row.
    lab.config(
        config_redistribute_static_policy,
        ConfigOp::Delete,
        &["ipv4", "P4"],
    );
    assert_eq!(lab.asked(), [bound("unbind", "P4", V4)]);
    lab.answer("P4", V4, None);
    lab.assert_listed(&[("10.71.1.0/24", 30), ("10.71.2.0/24", 30)]);
}

/// Bound to another name, a row takes nothing from the old one's
/// definition, nor from a late answer for it.
#[tokio::test]
async fn a_row_follows_the_name_it_is_bound_to() {
    let mut lab = lab();
    lab.config(config_redistribute_static, ConfigOp::Set, &["ipv4"]);
    lab.config(
        config_redistribute_static_policy,
        ConfigOp::Set,
        &["ipv4", "OLD"],
    );
    let first = || permits(&[("10.71.1.0/24", None)]);
    lab.answer("OLD", V4, Some(first()));
    lab.assert_listed(&[("10.71.1.0/24", 5)]);

    lab.asked();
    lab.config(
        config_redistribute_static_policy,
        ConfigOp::Set,
        &["ipv4", "NEW"],
    );
    let ident = redist_policy_ident(V4, STATIC);
    assert_eq!(
        lab.asked(),
        [
            ("unbind", "OLD".to_string(), ident),
            ("bind", "NEW".to_string(), ident)
        ]
    );
    lab.answer("OLD", V4, Some(first()));
    lab.assert_listed(&[]);
    lab.answer("NEW", V4, Some(permits(&[("10.71.2.0/24", None)])));
    lab.assert_listed(&[("10.71.2.0/24", 5)]);
}

/// A commit deletes the container, then its leaves. They brought the row
/// back: configured anew, the source was not asked for again.
#[tokio::test]
async fn a_leaf_deleted_after_its_container_leaves_no_row() {
    let mut lab = lab();
    let leaves: [(Handler, &str); 4] = [
        (config_redistribute_static_level, "level-2"),
        (config_redistribute_static_metric, "30"),
        (config_redistribute_static_metric_type, "external"),
        (config_redistribute_static_policy, "P"),
    ];
    lab.config(config_redistribute_static, ConfigOp::Set, &["ipv4"]);
    for (handler, value) in leaves {
        lab.config(handler, ConfigOp::Set, &["ipv4", value]);
    }
    lab.asked();

    lab.config(config_redistribute_static, ConfigOp::Delete, &["ipv4"]);
    for (handler, value) in leaves {
        lab.config(handler, ConfigOp::Delete, &["ipv4", value]);
    }
    assert!(lab.isis.config.redistribute.is_empty());
    let ident = redist_policy_ident(V4, STATIC);
    assert_eq!(lab.asked(), [("unbind", "P".to_string(), ident)]);
}

/// The same with `match`, the one leaf that has a message for the RIB.
#[tokio::test]
async fn a_match_deleted_after_its_container_leaves_no_row() {
    let mut lab = lab();
    lab.config(config_redistribute_ospf, ConfigOp::Set, &["ipv4"]);
    lab.config(
        config_redistribute_ospf_match_type,
        ConfigOp::Set,
        &["ipv4", "external"],
    );
    lab.config(config_redistribute_ospf, ConfigOp::Delete, &["ipv4"]);
    lab.config(
        config_redistribute_ospf_match_type,
        ConfigOp::Delete,
        &["ipv4", "external"],
    );
    assert!(lab.isis.config.redistribute.is_empty());
}

/// Every row has a watch of its own.
#[test]
fn every_row_has_an_ident_of_its_own() {
    let sources = [
        IsisRedistSource::Connected,
        IsisRedistSource::Static,
        IsisRedistSource::Bgp,
        IsisRedistSource::Ospf,
        IsisRedistSource::Dhcp,
    ];
    let idents: BTreeSet<usize> = [V4, V6]
        .into_iter()
        .flat_map(|afi| sources.map(|src| redist_policy_ident(afi, src)))
        .collect();
    assert_eq!(idents.len(), 10);
}

/// The instance of a VRF is gone with the VRF, and its watches with it.
#[tokio::test]
async fn a_vrf_that_goes_takes_its_watches_along() {
    let lab = lab();
    let Lab { isis, mut policy } = lab;
    crate::isis::vrf::despawn_isis_vrf(
        "red",
        &isis.config_tx,
        &isis.rib_subscriber,
        &isis.policy_tx,
    );
    let proto = crate::isis::vrf::vrf_proto_label("red");
    assert!(matches!(
        policy.try_recv(),
        Ok(PolicyMsg::UnregisterProto { proto: gone }) if gone == proto
    ));
}

#[tokio::test]
async fn maximum_bgp_med_stays_routable_when_redistributed() {
    let mut lab = lab();
    for afi in ["ipv4", "ipv6"] {
        lab.config(config_redistribute_bgp, ConfigOp::Set, &[afi]);
    }
    for ((_, prefix), mut route) in std::mem::take(&mut lab.isis.redist_v4) {
        route.metric = u32::MAX;
        lab.isis.redist_v4.insert((RibType::Bgp, prefix), route);
    }
    for ((_, prefix), mut route) in std::mem::take(&mut lab.isis.redist_v6) {
        route.metric = u32::MAX;
        lab.isis.redist_v6.insert((RibType::Bgp, prefix), route);
    }
    let entries = lab.listed();
    assert_eq!(entries.len(), 4);
    for (prefix, metric) in entries {
        assert_eq!(metric, 0xfe000000, "{prefix}");
    }
}
