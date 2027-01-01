use isis_packet::{IsisAreaProxySub, IsisLsp, IsisSubProxySystemId, IsisTlvAreaProxy};
use tokio::sync::mpsc::error::TryRecvError;

use super::commit_and_microloop_gate_tests::fresh_isis;
use super::*;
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
