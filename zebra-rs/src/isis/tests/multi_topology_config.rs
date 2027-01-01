use std::collections::{BTreeSet, VecDeque};

use isis_packet::{IsisLsp, IsisLspId};

use super::*;
use crate::isis::inst::commit_and_microloop_gate_tests::fresh_isis;
use crate::isis::link::{IsisLink, LinkConfig, LinkState, LinkTimer, config_mt_metric};
use crate::isis::lsdb::Lsa;

fn args(words: &[&str]) -> Args {
    Args(
        words
            .iter()
            .map(|word| word.to_string())
            .collect::<VecDeque<_>>(),
    )
}

/// What a change asked for: (router LSPs, SPF runs).
fn asked(isis: &mut Isis) -> (Vec<Level>, Vec<Level>) {
    let (mut lsps, mut spfs) = (Vec::new(), Vec::new());
    while let Ok(msg) = isis.rx.try_recv() {
        match msg {
            Message::LspOriginate(level, _) => lsps.push(level),
            Message::SpfCalc(level) => spfs.push(level),
            _ => {}
        }
    }
    (lsps, spfs)
}

/// `multi-topology` changes the topologies this router says it is in and
/// the one its IPv6 routes are computed in. It was stored and nothing
/// else: the neighbours were told with the next LSP this router built for
/// another reason. The value it already has changes nothing. No SPF is
/// asked for: it comes with the router LSP, when that is installed.
#[tokio::test]
async fn a_change_of_multi_topology_is_said_at_once() {
    let mut isis = fresh_isis();
    asked(&mut isis);
    let both = vec![Level::L1, Level::L2];

    let set = args(&["ipv6-unicast"]);
    config_mt(&mut isis, set, ConfigOp::Set).unwrap();
    assert!(isis.config.mt_enabled);
    assert_eq!(
        isis.config.mt_topologies,
        BTreeSet::from([MtId::Ipv6Unicast])
    );
    assert_eq!(asked(&mut isis), (both.clone(), vec![]));

    let again = args(&["ipv6-unicast"]);
    config_mt(&mut isis, again, ConfigOp::Set).unwrap();
    assert_eq!(asked(&mut isis), (vec![], vec![]));

    let delete = args(&["ipv6-unicast"]);
    config_mt(&mut isis, delete, ConfigOp::Delete).unwrap();
    assert!(!isis.config.mt_enabled);
    assert_eq!(asked(&mut isis), (both, vec![]));

    isis.config.is_type = Some(IsLevel::L2);
    let set = args(&["ipv6-unicast"]);
    config_mt(&mut isis, set, ConfigOp::Set).unwrap();
    assert_eq!(asked(&mut isis), (vec![Level::L2], vec![]));
}

/// The metric of a link in MT 2 is in the router LSP as the plain one is,
/// and a change of it asks for that LSP as a change of the plain one does.
#[tokio::test]
async fn a_change_of_a_links_mt_metric_is_said_at_once() {
    let mut isis = fresh_isis();
    let lsp = IsisLsp {
        lsp_id: IsisLspId::new(isis.config.net.sys_id(), 0, 0),
        hold_time: 1200,
        ..Default::default()
    };
    isis.lsdb
        .get_mut(&Level::L2)
        .map
        .insert(lsp.lsp_id, Lsa::new(lsp));
    let (ptx, prx) = tokio::sync::mpsc::unbounded_channel();
    Box::leak(Box::new(prx));
    let mut link = IsisLink {
        ifindex: 7,
        ptx,
        _read_task: crate::context::Task::spawn(async {}),
        flags: netlink_packet_route::link::LinkFlags::empty(),
        circuit_id: 1,
        config: LinkConfig::default(),
        state: LinkState::default(),
        timer: LinkTimer::default(),
    };
    link.state.name = "eth0".to_string();
    isis.links.insert(7, link);
    asked(&mut isis);

    for op in [ConfigOp::Set, ConfigOp::Delete] {
        let metric = args(&["eth0", "ipv6-unicast", "77"]);
        config_mt_metric(&mut isis, metric, op).unwrap();
        assert_eq!(asked(&mut isis), (vec![Level::L2], vec![]), "{op:?}");
    }
}
