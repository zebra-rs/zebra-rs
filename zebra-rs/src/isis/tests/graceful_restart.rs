use isis_packet::{IsisAreaProxySub, IsisLsp, IsisSubProxySystemId, IsisTlvAreaProxy};
use tokio::sync::mpsc::error::TryRecvError;

use super::commit_and_microloop_gate_tests::fresh_isis;
use super::*;
use crate::isis::link::{IsisLink, LinkConfig, LinkState, LinkTimer};
use crate::isis::lsdb::{Lsa, LsdbEvent};

const PEER: IsisSysId = IsisSysId {
    id: [0, 0, 0, 0, 0, 2],
};
const PROXY: IsisSysId = IsisSysId {
    id: [0, 0, 0, 0, 0, 0xaa],
};

/// The ways out of a restart. The process that staged one leaves it by
/// `abort` or by the knob, the one that came back by success or expiry.
#[derive(Debug, Clone, Copy)]
enum End {
    Success,
    Expire,
    Abort,
    KnobOff,
}

const ENDS: [End; 4] = [End::Success, End::Expire, End::Abort, End::KnobOff];

fn restarting() -> Isis {
    let mut isis = fresh_isis();
    isis.config.gr_restarter_enabled = true;
    isis.gr_restart_begin(120);
    isis.restarting.as_mut().unwrap().pending_neighbors = [PEER].into();
    sent(&mut isis);
    isis
}

fn end(isis: &mut Isis, end: End) {
    match end {
        End::Success => isis.process_msg(Message::GrNeighborUp(PEER)),
        End::Expire => isis.process_msg(Message::GrRestartAbort),
        End::Abort => isis.gr_restart_abort(),
        End::KnobOff => {
            let args = crate::config::Args(["false".to_string()].into());
            let path = "/router/isis/graceful-restart/restarter-enabled";
            let f = *isis.callbacks.get(path).expect(path);
            f(isis, args, crate::config::ConfigOp::Set).unwrap();
        }
    }
    assert!(isis.restarting.is_none(), "{end:?}");
}

/// What the instance has sent itself since the last call.
fn sent(isis: &mut Isis) -> Vec<Message> {
    let mut msgs = vec![];
    loop {
        match isis.rx.try_recv() {
            Ok(msg) => msgs.push(msg),
            Err(TryRecvError::Empty) => return msgs,
            Err(e) => panic!("{e}"),
        }
    }
}

fn spf_requests(msgs: &[Message]) -> Vec<Level> {
    let level = |m: &Message| match m {
        Message::SpfCalc(level) => Some(*level),
        _ => None,
    };
    msgs.iter().filter_map(level).collect()
}

/// An SPF that came due in the restart used to keep its slot taken, and
/// no SPF was ever scheduled again.
#[tokio::test]
async fn spf_can_be_scheduled_after_one_was_skipped() {
    for how in ENDS {
        for level in [Level::L1, Level::L2] {
            let mut isis = restarting();
            crate::isis::rib::spf_schedule_top(&mut isis.top(), level);
            assert!(isis.spf_timer.get(&level).is_some());
            isis.process_msg(Message::SpfCalc(level));
            assert!(!*isis.spf_inflight.get(&level), "{how:?}: held back");
            assert!(isis.spf_timer.get(&level).is_none(), "{how:?} {level}");

            end(&mut isis, how);
            crate::isis::rib::spf_schedule_top(&mut isis.top(), level);
            assert!(isis.spf_timer.get(&level).is_some(), "{how:?} {level}");
        }
    }
}

/// The skipped SPF is made up for when the restart ends, with no LSDB
/// change to ask for it.
#[tokio::test]
async fn every_end_of_a_restart_asks_for_spf() {
    for how in ENDS {
        let mut isis = restarting();
        end(&mut isis, how);
        let msgs = sent(&mut isis);
        assert_eq!(spf_requests(&msgs), [Level::L1, Level::L2], "{how:?}");
    }
}

/// With no restart in progress there is nothing to end.
#[tokio::test]
async fn nothing_is_asked_for_without_a_restart() {
    for how in [End::Success, End::Abort, End::KnobOff] {
        let mut isis = fresh_isis();
        sent(&mut isis);
        end(&mut isis, how);
        assert!(spf_requests(&sent(&mut isis)).is_empty(), "{how:?}");
    }
}

/// The timers of an LSP fire once. What they asked for in the restart is
/// done after it, and not before.
#[tokio::test]
async fn lsdb_timers_that_fired_are_replayed() {
    let events = [
        (LsdbEvent::RefreshTimerExpire, Level::L1),
        (LsdbEvent::HoldTimerExpire, Level::L2),
    ];
    let key = IsisLspId::new(PEER, 0, 0);
    for how in ENDS {
        let mut isis = restarting();
        for (ev, level) in events {
            isis.process_msg(Message::Lsdb(ev, level, key));
        }
        assert!(sent(&mut isis).is_empty(), "{how:?}: held back");

        end(&mut isis, how);
        let replayed: Vec<_> = sent(&mut isis)
            .into_iter()
            .filter_map(|m| match m {
                Message::Lsdb(ev, level, k) if k == key => Some((ev, level)),
                _ => None,
            })
            .collect();
        assert_eq!(replayed, events, "{how:?}");
    }
}

/// Process the LSDB events the instance has sent itself.
fn replay(isis: &mut Isis) {
    for msg in sent(isis) {
        if matches!(msg, Message::Lsdb(..)) {
            isis.process_msg(msg);
        }
    }
}

fn l2_seq(isis: &Isis, key: IsisLspId) -> (u32, bool) {
    let lsa = isis.lsdb.l2.get(&key).unwrap();
    (lsa.lsp.seq_number, lsa.originated)
}

fn lsp(key: IsisLspId, seq_number: u32, hold_time: u16, tlvs: Vec<IsisTlv>) -> IsisLsp {
    IsisLsp {
        lsp_id: key,
        seq_number,
        hold_time,
        tlvs,
        ..Default::default()
    }
}

/// The Area Leader gives the Proxy LSP up in the restart, after its
/// refresh came due. The refresh is not this router's to make any more,
/// whether the LSP of the new leader has arrived or not.
#[tokio::test]
async fn a_late_refresh_leaves_the_proxy_lsp_of_the_next_leader_alone() {
    for arrived in [true, false] {
        let mut isis = restarting();
        isis.config.area_proxy = true;
        isis.config.net = "49.0001.0000.0000.0001.00".parse().unwrap();
        isis.area_proxy.advertise_proxy_id = true;
        isis.area_proxy.owned_proxy_id = Some(PROXY);
        let key = IsisLspId::new(PROXY, 0, 0);
        let ours = lsp(key, 5, 1200, vec![]);
        crate::isis::lsdb::insert_self_originate(&mut isis.top(), Level::L2, ours, None);
        isis.process_msg(Message::Lsdb(LsdbEvent::RefreshTimerExpire, Level::L2, key));

        // PEER is elected, and this router steps back.
        let us = isis.config.net.sys_id();
        for (from, to) in [(us, PEER), (PEER, us)] {
            let id = IsisLspId::new(from, 0, 0);
            let mut tlvs = vec![reach(to)];
            if from == PEER {
                tlvs.push(area_leader(200));
            }
            let lsa = Lsa::new(lsp(id, 1, 1200, tlvs));
            isis.lsdb.l1.map.insert(id, lsa);
        }
        crate::isis::area_proxy::refresh(&mut isis);
        assert_eq!(isis.area_proxy.leader, Some(PEER));
        assert_eq!(l2_seq(&isis, key), (5, false));
        if arrived {
            let theirs = Lsa::new(lsp(key, 9, 1200, vec![]));
            isis.lsdb.l2.map.insert(key, theirs);
        }
        let before = l2_seq(&isis, key);

        isis.gr_restart_abort();
        replay(&mut isis);

        assert_eq!(l2_seq(&isis, key), before, "arrived: {arrived}");
    }
}

/// An LSP of this router is refreshed after the restart if its timer ran
/// out, and not if a version originated since has a timer of its own.
#[tokio::test]
async fn a_late_refresh_is_made_once() {
    let mut isis = restarting();
    let key = IsisLspId::new(PEER, 0, 0);
    // So little lifetime left makes the refresh due in a second.
    let short = lsp(key, 5, 60, vec![]);
    crate::isis::lsdb::insert_self_originate(&mut isis.top(), Level::L2, short, None);
    tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
    for msg in sent(&mut isis) {
        isis.process_msg(msg);
    }
    let held_back = isis.restarting.as_ref().unwrap().deferred_lsdb.clone();
    assert_eq!(held_back, [(LsdbEvent::RefreshTimerExpire, Level::L2, key)]);
    // The same event twice: the second finds the version the first made.
    let state = isis.restarting.as_mut().unwrap();
    state.deferred_lsdb.push(held_back[0]);

    isis.gr_restart_abort();
    replay(&mut isis);

    assert_eq!(l2_seq(&isis, key), (6, true));
}

fn reach(to: IsisSysId) -> IsisTlv {
    let entry = isis_packet::IsisTlvExtIsReachEntry {
        neighbor_id: isis_packet::IsisNeighborId::from_sys_id(&to, 0),
        metric: 10,
        subs: vec![],
    };
    isis_packet::IsisTlvExtIsReach {
        entries: vec![entry],
    }
    .into()
}

fn area_leader(priority: u8) -> IsisTlv {
    let leader = isis_packet::IsisSubAreaLeader {
        priority,
        algorithm: 0,
    };
    isis_packet::IsisTlvRouterCap {
        router_id: std::net::Ipv4Addr::UNSPECIFIED,
        flags: 0.into(),
        subs: vec![leader.into()],
    }
    .into()
}

fn proxy_tlv(id: IsisSysId) -> IsisTlv {
    let id = IsisAreaProxySub::ProxySystemId(IsisSubProxySystemId { sys_id: id });
    IsisTlvAreaProxy { subs: vec![id] }.into()
}

/// An Area Proxy edge learns in the restart the ID its Hellos on Outside
/// Circuits are sent from, and originates nothing for it.
#[tokio::test]
async fn an_edge_learns_the_proxy_id_while_restarting() {
    for participates in [true, false] {
        let mut isis = restarting();
        isis.config.area_proxy = participates;
        let key = IsisLspId::new(PEER, 0, 0);
        let id = IsisAreaProxySub::ProxySystemId(IsisSubProxySystemId { sys_id: PROXY });
        let lsp = IsisLsp {
            lsp_id: key,
            hold_time: 1200,
            tlvs: vec![IsisTlvAreaProxy { subs: vec![id] }.into()],
            ..Default::default()
        };
        isis.lsdb.l2.map.insert(key, Lsa::new(lsp));

        isis.process_msg(Message::SpfCalc(Level::L2));

        let learned = participates.then_some(PROXY);
        assert_eq!(isis.area_proxy.proxy_sys_id, learned);
        assert!(sent(&mut isis).is_empty());
    }
}

/// The ID follows the advertisements through the restart, as it does
/// outside one: the Hellos stop when the last is purged, start again under
/// the next ID, and the leader's ID comes before that of another router.
#[tokio::test]
async fn the_proxy_id_follows_its_advertisements_while_restarting() {
    const IFINDEX: u32 = 7;
    const NEXT: IsisSysId = IsisSysId {
        id: [0, 0, 0, 0, 0, 0xbb],
    };
    let mut isis = restarting();
    isis.config.area_proxy = true;
    isis.config.net = "49.0001.0000.0000.0001.00".parse().unwrap();
    let us = isis.config.net.sys_id();
    let (ptx, _prx) = mpsc::unbounded_channel();
    let mut link = IsisLink {
        ifindex: IFINDEX,
        ptx,
        _read_task: crate::context::Task::spawn(async {}),
        flags: netlink_packet_route::link::LinkFlags::empty(),
        circuit_id: 0,
        config: LinkConfig::default(),
        state: LinkState::default(),
        timer: LinkTimer::default(),
    };
    link.config.area_proxy_circuit = Some(crate::isis::area_proxy::AreaProxyCircuit::Outside);
    isis.links.insert(IFINDEX, link);

    let advertise = |isis: &mut Isis, from: IsisSysId, hold_time, id| {
        let key = IsisLspId::new(from, 0, 0);
        let lsa = Lsa::new(lsp(key, 1, hold_time, vec![proxy_tlv(id)]));
        isis.lsdb.l2.map.insert(key, lsa);
        isis.process_msg(Message::SpfCalc(Level::L2));
        isis.link_top(IFINDEX).unwrap().hello_source_id()
    };
    assert_eq!(advertise(&mut isis, PEER, 1200, PROXY), Some(PROXY));
    assert_eq!(advertise(&mut isis, PEER, 0, PROXY), None);
    assert_eq!(advertise(&mut isis, PEER, 1200, NEXT), Some(NEXT));

    // Two advertise one each. OTHER comes first in the LSDB, PEER leads.
    const OTHER: IsisSysId = IsisSysId {
        id: [0, 0, 0, 0, 0, 0],
    };
    for (from, to) in [(us, PEER), (PEER, us)] {
        let key = IsisLspId::new(from, 0, 0);
        let mut tlvs = vec![reach(to)];
        if from == PEER {
            tlvs.push(area_leader(200));
        }
        isis.lsdb
            .l1
            .map
            .insert(key, Lsa::new(lsp(key, 1, 1200, tlvs)));
    }
    assert_eq!(advertise(&mut isis, OTHER, 1200, PROXY), Some(NEXT));
    assert!(sent(&mut isis).is_empty());

    // The leader goes by its own configured ID, in no LSP yet.
    isis.area_proxy.advertise_proxy_id = true;
    isis.area_proxy.proxy_sys_id = Some(PROXY);
    assert_eq!(advertise(&mut isis, PEER, 1200, NEXT), Some(PROXY));
}
