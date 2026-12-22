//! A setting that changes which links of this router's own LSP the SPF
//! reads. The LSP with those links is built when the commit is over: an SPF
//! run before that reads the new links from the old LSP, finds none, and
//! gives up every route.
use std::time::Duration;

use isis_packet::prefix::Ipv6ControlInfo;
use isis_packet::{IsisTlvMtIsReach, MultiTopologyId};

use super::metric_style_tests::{
    domain, internal, neighbours, sys, wide_neighbours, wide_prefixes,
};
use super::*;
use crate::config::{CommandPath, ConfigOp, ConfigRequest};
use crate::isis::config::{MetricStyle, MtId};

const V4: &str = "192.0.2.0/24";
const V6: &str = "2001:db8::/64";

/// This router with one neighbour, which lists its link back and its
/// prefixes in the old-style and the new-style TLVs, and in both
/// topologies.
fn next_to_a_router_that_sends_all() -> Isis {
    let mut link_back = IsisTlvMtIsReach {
        mt: MultiTopologyId::from(MtId::Ipv6Unicast.wire_id()),
        entries: Vec::new(),
    };
    if let IsisTlv::ExtIsReach(wide) = wide_neighbours(&[(0, 10)]) {
        link_back.entries = wide.entries;
    }
    let mut isis = domain(
        MetricStyle::Wide,
        &[(7, 8, 10)],
        vec![(
            8,
            vec![
                neighbours(&[(0, 10)]),
                wide_neighbours(&[(0, 10)]),
                IsisTlv::MtIsReach(link_back),
                internal(&[(V4, 1)]),
                wide_prefixes(&[(V4, 1)]),
            ],
        )],
    );
    let entry = IsisTlvIpv6ReachEntry {
        metric: 1,
        flags: Ipv6ControlInfo::new(),
        prefix: V6.parse().unwrap(),
        subs: Vec::new(),
    };
    let level = Level::L2;
    isis.reach_map_v6
        .get_mut(&level)
        .insert(sys(8), vec![entry.clone()]);
    isis.mt2_reach_map_v6
        .get_mut(&level)
        .insert(sys(8), vec![entry]);
    isis.mt_membership
        .get_mut(&level)
        .insert(sys(8), BTreeSet::from([MtId::Ipv6Unicast]));
    let link = isis.links.get_mut(&7).unwrap();
    link.config.enable.v6 = true;
    for nbr in link.state.nbrs.get_mut(&level).values_mut() {
        nbr.addr6l.push("fe80::8".parse().unwrap());
    }
    isis
}

fn routes(isis: &Isis) -> Vec<String> {
    let v4 = isis.rib.l2.iter().map(|(prefix, _)| prefix.to_string());
    let v6 = isis.rib_v6.l2.iter().map(|(prefix, _)| prefix.to_string());
    v4.chain(v6).collect()
}

/// Handle what the instance has asked itself for, until it asks for nothing
/// for `quiet`. Returns the level-2 SPF runs that ended, and what routes
/// were left whenever that was not both.
async fn settle(isis: &mut Isis, quiet: Duration) -> (usize, Vec<Vec<String>>) {
    let (mut runs, mut lost) = (0, Vec::new());
    while let Ok(Some(msg)) = tokio::time::timeout(quiet, isis.rx.recv()).await {
        let done = matches!(&msg, Message::SpfDone(output) if output.level == Level::L2);
        isis.process_msg(msg);
        if done {
            runs += 1;
            if routes(isis) != [V4, V6] {
                lost.push(routes(isis));
            }
        }
    }
    (runs, lost)
}

/// Commit one setting of `router isis`, on an instance whose routes are
/// settled, and check that they stay through the commit and after it.
async fn commit_keeps_routes(isis: &mut Isis, leaf: &str, value: &str, op: ConfigOp) {
    // `YangMatch`, as the command arrives.
    let (dir, leaf_name, leaf_value) = (0, 4, 5);
    let word = |name: &str, ymatch: i32| CommandPath {
        name: name.to_string(),
        ymatch,
        ..Default::default()
    };
    let line = vec![
        word("router", dir),
        word("isis", dir),
        word(leaf, leaf_name),
        word(value, leaf_value),
    ];
    isis.process_cm_msg(ConfigRequest::new(Vec::new(), ConfigOp::CommitStart));
    isis.process_cm_msg(ConfigRequest::new(line, op));
    // The rest of the commit is slow to come.
    let (_, lost) = settle(isis, Duration::from_millis(100)).await;
    assert_eq!(lost, Vec::<Vec<String>>::new(), "{leaf} {value}: in commit");

    isis.process_cm_msg(ConfigRequest::new(Vec::new(), ConfigOp::CommitEnd));
    let (runs, lost) = settle(isis, Duration::from_millis(1000)).await;
    assert_eq!(lost, Vec::<Vec<String>>::new(), "{leaf} {value}: after it");
    assert!(runs > 0, "{leaf} {value}: no SPF read the new LSP");
}

async fn settled() -> Isis {
    let mut isis = next_to_a_router_that_sends_all();
    isis.process_cm_msg(ConfigRequest::new(Vec::new(), ConfigOp::CommitEnd));
    isis.process_msg(Message::SpfCalc(Level::L2));
    settle(&mut isis, Duration::from_millis(100)).await;
    assert_eq!(routes(&isis), [V4, V6]);
    isis
}

#[tokio::test]
async fn turning_multi_topology_on_and_off_keeps_the_ipv6_routes() {
    let mut isis = settled().await;
    let (leaf, value) = ("multi-topology", "ipv6-unicast");

    commit_keeps_routes(&mut isis, leaf, value, ConfigOp::Set).await;
    assert!(isis.mt2_spf_result.l2.is_some(), "computed in MT 2");

    commit_keeps_routes(&mut isis, leaf, value, ConfigOp::Delete).await;
    assert!(isis.mt2_spf_result.l2.is_none(), "computed in the base");
}

#[tokio::test]
async fn a_change_of_metric_style_keeps_the_routes() {
    let mut isis = settled().await;
    for style in ["narrow", "wide"] {
        commit_keeps_routes(&mut isis, "metric-style", style, ConfigOp::Set).await;
    }
}
