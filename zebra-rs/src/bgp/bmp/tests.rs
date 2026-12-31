//! The target task against a monitoring station on the loopback: what is on
//! the wire, in which order, and how a session ends and begins again.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use bmp_packet::{
    BgpPdu, BmpMessage, InitiationTlv, PeerDownReason, PeerType, PerPeerHeader, TerminationReason,
    TerminationTlv,
};
use bytes::{Buf, BytesMut};
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::time::timeout;

use crate::bgp::inst::Message;
use crate::bgp::peer;
use crate::bgp::peer_map::PeerMap;
use crate::bgp::route::LocalRib;
use crate::bgp::shard::BgpShard;
use crate::context::ProtoContext;

use super::event::{DownCause, notification_bytes};
use super::target::{QUEUE_LEN, SysInfo, TargetHandle, TargetState};
use super::{
    Bmp, BmpFamily, BmpNotice, BmpTargetConfig, LocRibIdentity, LocRibOwner, Ribs, StatsDue,
};

mod adj_rib_in;
mod adj_rib_out;
mod evpn;
mod flowspec;
mod labeled;
mod link_state;
mod loc_rib;
mod mup;
mod stats;
mod vpn;
mod vrf;

/// Nothing here should take long; a test that waits this long has failed.
const PATIENCE: Duration = Duration::from_secs(10);

/// A monitoring station: it listens, and reads what it is sent.
struct Station {
    listener: TcpListener,
}

impl Station {
    async fn new() -> Self {
        Station {
            listener: TcpListener::bind("127.0.0.1:0").await.unwrap(),
        }
    }

    fn port(&self) -> u16 {
        self.listener.local_addr().unwrap().port()
    }

    async fn accept(&self) -> Conn {
        let (stream, _) = timeout(PATIENCE, self.listener.accept())
            .await
            .expect("the router connects")
            .unwrap();
        Conn {
            stream,
            buf: BytesMut::new(),
        }
    }
}

struct Conn {
    stream: TcpStream,
    buf: BytesMut,
}

impl Conn {
    /// The next message, or `None` when the router closed the connection.
    /// What was read before the close must have been whole messages.
    async fn next(&mut self) -> Option<BmpMessage> {
        loop {
            if let Some(len) = BmpMessage::frame_len(&self.buf).unwrap()
                && self.buf.len() >= len
            {
                let (message, used) = BmpMessage::parse(&self.buf).unwrap();
                self.buf.advance(used);
                return Some(message);
            }
            let n = timeout(PATIENCE, self.stream.read_buf(&mut self.buf))
                .await
                .expect("the router sends or closes")
                .unwrap();
            if n == 0 {
                assert!(self.buf.is_empty(), "closed inside a message");
                return None;
            }
        }
    }

    async fn expect(&mut self) -> BmpMessage {
        self.next().await.expect("a message, not the end")
    }

    /// Read to the end of the session.
    async fn rest(&mut self) -> Vec<BmpMessage> {
        let mut all = Vec::new();
        while let Some(message) = self.next().await {
            all.push(message);
        }
        all
    }
}

fn sys() -> SysInfo {
    SysInfo {
        name: "r1".to_string(),
        descr: "zebra-rs test".to_string(),
    }
}

fn config(port: u16) -> BmpTargetConfig {
    BmpTargetConfig {
        address: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        port: Some(port),
        min_retry: 1,
        max_retry: 1,
        ..Default::default()
    }
}

/// Who the router is: AS 65001, BGP Identifier 1.1.1.1.
fn identity() -> LocRibIdentity {
    LocRibIdentity {
        asn: 65001,
        router_id: Ipv4Addr::new(1, 1, 1, 1),
    }
}

/// The BGP task's side, without a BGP task: the state it keeps, its
/// Loc-RIB tables, and the channel the target tasks report on.
struct Router {
    bmp: Bmp,
    shard: BgpShard,
    /// The tables the BGP task holds beside its shard: those of EVPN,
    /// MUP, Flow Specification and BGP Link-State.
    local_rib: LocalRib,
    /// The neighbors, each with the Adj-RIB-In the shard does not hold.
    /// None here: a neighbor is what `Bmp::peer_up` was told.
    peers: PeerMap,
    identity: LocRibIdentity,
    /// The round of Statistics Reports the last notice asked for, if it
    /// asked for one the BGP task would make.
    due: Option<StatsDue>,
    tx: mpsc::Sender<Message>,
    rx: mpsc::Receiver<Message>,
}

impl Router {
    fn new() -> Self {
        let (tx, rx) = mpsc::channel(64);
        // The tables note what changes, as they do once a target is
        // shown every RIB of both families (`Bgp::apply_bmp_commit_diff`).
        let mut shard = BgpShard::default();
        shard.v4.4.set_enabled(true);
        shard.v6.4.set_enabled(true);
        shard.v4.5.set_enabled(true);
        shard.v6.5.set_enabled(true);
        shard.bmp_received.set_enabled(BmpFamily::Ipv4, true);
        shard.bmp_received.set_enabled(BmpFamily::Ipv6, true);
        Router {
            bmp: Bmp::default(),
            shard,
            local_rib: LocalRib::default(),
            peers: PeerMap::new(),
            identity: identity(),
            due: None,
            tx,
            rx,
        }
    }

    fn add(&mut self, name: &str, config: BmpTargetConfig) {
        self.add_with_queue(name, config, QUEUE_LEN);
    }

    fn add_with_queue(&mut self, name: &str, config: BmpTargetConfig, queue_len: usize) {
        let target = TargetHandle::spawn_with_queue(
            name.to_string(),
            config,
            sys(),
            self.tx.clone(),
            ProtoContext::default_table_no_rib(),
            queue_len,
        );
        self.bmp.targets.insert(name.to_string(), target);
    }

    /// Take the next notice of a target task and act on it as the BGP task
    /// does. Says which it was.
    async fn notice(&mut self) -> &'static str {
        let message = timeout(PATIENCE, self.rx.recv())
            .await
            .expect("a notice")
            .unwrap();
        let Message::Bmp(notice) = message else {
            panic!("not a BMP notice: {message:?}");
        };
        let kind = match &notice {
            BmpNotice::Up { .. } => "up",
            BmpNotice::Down { .. } => "down",
            BmpNotice::StatsDue { .. } => "stats",
        };
        self.due = self
            .bmp
            .notice(notice, &Default::default(), Some(self.identity));
        kind
    }

    fn target(&self, name: &str) -> &TargetHandle {
        &self.bmp.targets[name]
    }
}

/// A BGP message of `len` octets that is an OPEN as far as BMP looks.
fn open(len: usize) -> BgpPdu {
    let mut pdu = vec![0xff; 16];
    pdu.extend_from_slice(&(len as u16).to_be_bytes());
    pdu.push(1);
    pdu.resize(len, 0);
    BgpPdu::new(pdu).unwrap()
}

fn peer_up_sized(last_octet: u8, open_len: usize) -> bmp_packet::PeerUp {
    let address = IpAddr::V4(Ipv4Addr::new(192, 0, 2, last_octet));
    let mut header = PerPeerHeader::new(
        PeerType::GlobalInstance,
        address,
        65000 + u32::from(last_octet),
        Ipv4Addr::new(10, 0, 0, last_octet),
    );
    header.set_time(std::time::SystemTime::now());
    bmp_packet::PeerUp {
        peer: header,
        local_address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 254)),
        local_port: 179,
        remote_port: 40000,
        sent_open: open(open_len),
        received_open: open(open_len),
        tlvs: Vec::new(),
    }
}

fn peer_up(last_octet: u8) -> bmp_packet::PeerUp {
    peer_up_sized(last_octet, 29)
}

fn connection_failed() -> DownCause {
    DownCause {
        reason: peer::PeerDownReason::ConnectionFailed,
        sent: None,
        received: None,
    }
}

fn termination_reason(message: &BmpMessage) -> Option<TerminationReason> {
    let BmpMessage::Termination(termination) = message else {
        return None;
    };
    termination.tlvs.iter().find_map(|tlv| match tlv {
        TerminationTlv::Reason(reason) => Some(*reason),
        _ => None,
    })
}

#[tokio::test]
async fn a_session_opens_with_an_initiation_that_names_the_router() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.add("c1", config(station.port()));

    let mut conn = station.accept().await;
    let BmpMessage::Initiation(initiation) = conn.expect().await else {
        panic!("the first message is the Initiation");
    };
    // RFC 7854 §4.3: sysDescr and sysName MUST be sent.
    assert!(
        initiation
            .tlvs
            .contains(&InitiationTlv::SysName("r1".to_string()))
    );
    assert!(
        initiation
            .tlvs
            .contains(&InitiationTlv::SysDescr("zebra-rs test".to_string()))
    );

    assert_eq!(router.notice().await, "up");
    assert!(router.target("c1").is_up());
    let status = router.target("c1").shared.status();
    assert_eq!(status.state, TargetState::Up);
    assert_eq!(status.sessions, 1);
    assert_eq!(
        status.remote,
        Some(SocketAddr::from(([127, 0, 0, 1], station.port())))
    );
}

/// RFC 7854 §3.3: after the Initiation, a Peer Up for every peer that is
/// already Established; then what happens, as it happens.
#[tokio::test]
async fn sessions_are_reported_from_the_ones_already_up() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.add("c1", config(station.port()));
    // Established before the station was reached.
    let first = peer_up(1);
    router.bmp.peer_up(1, first.clone(), Default::default());

    let mut conn = station.accept().await;
    assert_eq!(router.notice().await, "up");
    assert!(matches!(conn.expect().await, BmpMessage::Initiation(_)));
    assert_eq!(conn.expect().await, BmpMessage::PeerUp(first.clone()));

    let second = peer_up(2);
    router.bmp.peer_up(2, second.clone(), Default::default());
    assert_eq!(conn.expect().await, BmpMessage::PeerUp(second));

    router.bmp.peer_down(1, connection_failed());
    let BmpMessage::PeerDown(down) = conn.expect().await else {
        panic!("a Peer Down");
    };
    // The same peer as the Peer Up named, a moment later.
    assert_eq!(down.peer.address, first.peer.address);
    assert_eq!(down.peer.asn, first.peer.asn);
    assert_eq!(down.peer.bgp_id, first.peer.bgp_id);
    assert_eq!(down.peer.peer_type, PeerType::GlobalInstance);
    assert!(down.peer.time() >= first.peer.time());
    assert_eq!(down.reason, PeerDownReason::RemoteNoNotification);
    assert_eq!(router.bmp.peers.len(), 1, "peer 2 is still up");

    // A session never reported up is not reported down: the next message
    // is the Peer Up that follows.
    router.bmp.peer_down(7, connection_failed());
    let third = peer_up(3);
    router.bmp.peer_up(3, third.clone(), Default::default());
    assert_eq!(conn.expect().await, BmpMessage::PeerUp(third));
}

fn peer_up_of(router: &Router, ident: usize) -> bmp_packet::PeerUp {
    router.bmp.peers[&ident].up.clone()
}

/// RFC 7854 §4.5, reason 4: closed for good.
#[tokio::test]
async fn a_deleted_target_says_so_before_it_closes() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.add("c1", config(station.port()));
    let mut conn = station.accept().await;
    assert_eq!(router.notice().await, "up");
    assert!(matches!(conn.expect().await, BmpMessage::Initiation(_)));

    router.bmp.targets.remove("c1").unwrap().stop();

    let rest = conn.rest().await;
    assert_eq!(rest.len(), 1, "{rest:?}");
    assert_eq!(
        termination_reason(&rest[0]),
        Some(TerminationReason::PermanentlyAdminClosed)
    );
    // The task is gone: nobody dials the station again.
    assert!(
        timeout(Duration::from_millis(1500), station.listener.accept())
            .await
            .is_err()
    );
}

/// `address` or `port` changed: the session is closed (reason 0, it may be
/// opened again) and one is opened to the new station, at once, with
/// everything from the start.
#[tokio::test]
async fn a_moved_target_closes_and_starts_over_at_the_new_station() {
    let old = Station::new().await;
    let new = Station::new().await;
    let mut router = Router::new();
    router.add("c1", config(old.port()));
    router.bmp.peer_up(1, peer_up(1), Default::default());
    let mut conn = old.accept().await;
    assert_eq!(router.notice().await, "up");
    assert!(matches!(conn.expect().await, BmpMessage::Initiation(_)));
    assert!(matches!(conn.expect().await, BmpMessage::PeerUp(_)));

    let moved = config(new.port());
    router.bmp.targets.get_mut("c1").unwrap().reconfig(&moved);
    assert!(
        !router.target("c1").is_up(),
        "the old session is given up at once"
    );
    // Not for the session that is closing.
    router.bmp.peer_up(2, peer_up(2), Default::default());

    let rest = conn.rest().await;
    assert_eq!(rest.len(), 1, "{rest:?}");
    assert_eq!(
        termination_reason(&rest[0]),
        Some(TerminationReason::AdminClosed)
    );

    let mut conn = new.accept().await;
    assert_eq!(router.notice().await, "down");
    assert_eq!(router.notice().await, "up");
    assert!(matches!(conn.expect().await, BmpMessage::Initiation(_)));
    assert_eq!(
        conn.expect().await,
        BmpMessage::PeerUp(peer_up_of(&router, 1))
    );
    assert_eq!(
        conn.expect().await,
        BmpMessage::PeerUp(peer_up_of(&router, 2))
    );
}

/// The retry leaves say when to connect, not where: a session that is up
/// does not notice them.
#[tokio::test]
async fn a_change_of_the_retry_leaves_leaves_the_session_alone() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.add("c1", config(station.port()));
    let mut conn = station.accept().await;
    assert_eq!(router.notice().await, "up");
    assert!(matches!(conn.expect().await, BmpMessage::Initiation(_)));

    let slower = BmpTargetConfig {
        min_retry: 60,
        max_retry: 600,
        ..config(station.port())
    };
    router.bmp.targets.get_mut("c1").unwrap().reconfig(&slower);
    assert!(router.target("c1").is_up());
    assert_eq!(router.target("c1").config, slower);

    router.bmp.peer_up(1, peer_up(1), Default::default());
    assert!(matches!(conn.expect().await, BmpMessage::PeerUp(_)));
}

/// RFC 7854 §4.3: an Initiation may be sent again when what it says changed.
#[tokio::test]
async fn a_new_host_name_is_told_in_a_second_initiation() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.add("c1", config(station.port()));
    let mut conn = station.accept().await;
    assert_eq!(router.notice().await, "up");
    assert!(matches!(conn.expect().await, BmpMessage::Initiation(_)));

    let renamed = SysInfo {
        name: "r1-new".to_string(),
        ..sys()
    };
    // Twice: the second time nothing changed, and nothing is sent.
    router.target("c1").set_sys_info(renamed.clone());
    router.target("c1").set_sys_info(renamed);
    router.bmp.peer_up(1, peer_up(1), Default::default());

    let BmpMessage::Initiation(initiation) = conn.expect().await else {
        panic!("an Initiation");
    };
    assert!(
        initiation
            .tlvs
            .contains(&InitiationTlv::SysName("r1-new".to_string()))
    );
    assert!(matches!(conn.expect().await, BmpMessage::PeerUp(_)));
}

/// A station that does not read fills the socket, then the session's
/// queue. The router neither waits nor keeps growing: it ends the session
/// (reason 2, out of resources) and starts a new one from nothing.
#[tokio::test]
async fn a_station_that_does_not_keep_up_is_reset() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.add_with_queue("c1", config(station.port()), 4);
    let mut conn = station.accept().await;
    assert_eq!(router.notice().await, "up");

    // Big messages, so that the socket buffers are full after a few
    // hundred of them. The station reads none.
    let big = peer_up_sized(1, 60_000);
    let mut fed = 0;
    while router.target("c1").is_up() {
        router.bmp.peer_up(1, big.clone(), Default::default());
        fed += 1;
        assert!(fed < 100_000, "the queue never filled");
        if fed % 16 == 0 {
            tokio::task::yield_now().await;
        }
    }
    assert_eq!(router.target("c1").overruns(), 1);

    // Now it reads: whole messages, the last of them the Termination.
    let rest = conn.rest().await;
    assert!(matches!(rest.first(), Some(BmpMessage::Initiation(_))));
    assert_eq!(
        rest.last().and_then(termination_reason),
        Some(TerminationReason::OutOfResources),
    );
    assert!(rest.len() < fed, "what did not fit was dropped, not kept");
    assert_eq!(router.notice().await, "down");

    // The next session: the Initiation, and the one peer that is up.
    let mut conn = station.accept().await;
    assert_eq!(router.notice().await, "up");
    assert!(matches!(conn.expect().await, BmpMessage::Initiation(_)));
    assert_eq!(conn.expect().await, BmpMessage::PeerUp(big));
    assert!(router.target("c1").is_up());
}

/// The BGP task gives a session up and says so. By the time the task hears
/// it, that session may be over and the next one open: the word is about
/// the old one.
#[tokio::test]
async fn an_overrun_of_an_earlier_session_leaves_this_one_alone() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.add("c1", config(station.port()));
    let mut conn = station.accept().await;
    assert_eq!(router.notice().await, "up");
    assert!(matches!(conn.expect().await, BmpMessage::Initiation(_)));

    router.target("c1").overrun_of(u64::MAX);
    router.bmp.peer_up(1, peer_up(1), Default::default());
    assert!(matches!(conn.expect().await, BmpMessage::PeerUp(_)));
    assert!(router.target("c1").is_up());
}

#[tokio::test]
async fn a_station_that_closes_is_dialed_again_after_the_wait() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.add("c1", config(station.port()));
    drop(station.accept().await);
    assert_eq!(router.notice().await, "up");
    assert_eq!(router.notice().await, "down");
    assert!(!router.target("c1").is_up());

    let closed = std::time::Instant::now();
    let mut conn = station.accept().await;
    assert!(
        closed.elapsed() >= Duration::from_millis(900),
        "min-retry is one second; dialed again after {:?}",
        closed.elapsed()
    );
    assert_eq!(router.notice().await, "up");
    assert!(matches!(conn.expect().await, BmpMessage::Initiation(_)));
    let status = router.target("c1").shared.status();
    assert_eq!(status.sessions, 2);
    assert_eq!(
        status.last_close.map(|(_, why)| why).as_deref(),
        Some("the monitoring station closed the connection")
    );
}

#[tokio::test]
async fn a_refused_connection_is_counted_and_tried_again() {
    // A port nobody listens on, and that no other test's station can be
    // given: tcpmux, below the range a listener gets by asking for any.
    let mut router = Router::new();
    router.add("c1", config(1));

    let waiting = async {
        loop {
            let status = router.target("c1").shared.status();
            if status.failures >= 2 {
                return status;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    let status = timeout(PATIENCE, waiting).await.expect("two attempts");
    assert_eq!(status.sessions, 0);
    assert!(
        status
            .last_close
            .is_some_and(|(_, why)| why.starts_with("connect failed: ")),
    );
}

#[tokio::test]
async fn a_target_without_a_port_waits_for_one() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.add(
        "c1",
        BmpTargetConfig {
            port: None,
            ..config(station.port())
        },
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(router.target("c1").shared.status().state, TargetState::Idle);

    let whole = config(station.port());
    router.bmp.targets.get_mut("c1").unwrap().reconfig(&whole);
    let mut conn = station.accept().await;
    assert!(matches!(conn.expect().await, BmpMessage::Initiation(_)));
}

/// A target deleted and configured again under its name is another task.
/// What the first one still says is not about the second.
#[tokio::test]
async fn a_notice_of_a_replaced_task_is_ignored() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.add("c1", config(station.port()));
    let _conn = station.accept().await;
    // The notice of the first task, kept back.
    let Message::Bmp(stale) = timeout(PATIENCE, router.rx.recv()).await.unwrap().unwrap() else {
        panic!("a BMP notice");
    };

    router.bmp.targets.remove("c1").unwrap().stop();
    router.add("c1", config(station.port()));
    router
        .bmp
        .notice(stale, &Default::default(), Some(identity()));
    assert!(!router.target("c1").is_up());

    let _conn = station.accept().await;
    // The first task's Down, if it got to send one, then the second's Up.
    while router.notice().await != "up" {}
    assert!(router.target("c1").is_up());
}

mod down_reason {
    use super::*;
    use bgp_packet::{NotificationPacket, NotifyCode};
    use peer::PeerDownReason as Why;

    fn cease(sub_code: u8) -> bytes::Bytes {
        notification_bytes(&NotificationPacket::new(
            NotifyCode::Cease,
            sub_code,
            vec![1, 2, 3],
        ))
    }

    fn cause(reason: Why, sent: bool, received: bool) -> DownCause {
        DownCause {
            reason,
            sent: sent.then(|| cease(2)),
            received: received.then(|| cease(4)),
        }
    }

    #[test]
    fn a_notification_is_written_out_as_it_was() {
        let bytes = cease(2);
        assert_eq!(&bytes[..16], &[0xff; 16]);
        // Length 24, type 3 (NOTIFICATION), Cease, subcode 2, the data.
        assert_eq!(&bytes[16..], &[0, 24, 3, 6, 2, 1, 2, 3]);
    }

    /// RFC 7854 §4.9, reasons 1 to 4.
    #[test]
    fn each_way_a_session_ends_has_its_reason() {
        let sent = BgpPdu::new(cease(2)).unwrap();
        let received = BgpPdu::new(cease(4)).unwrap();

        // We said why: reason 1, whatever the FSM calls it.
        for why in [Why::AdminReset, Why::HoldTimerExpired, Why::MaximumPrefix] {
            assert_eq!(
                cause(why, true, false).into_reason(),
                PeerDownReason::LocalNotification(sent.clone()),
                "{why:?}"
            );
        }
        // A NOTIFICATION that crossed ours on the wire does not make it
        // the neighbor's close.
        assert_eq!(
            cause(Why::NotificationReceived, true, true).into_reason(),
            PeerDownReason::LocalNotification(sent),
        );
        assert_eq!(
            cause(Why::NotificationReceived, false, true).into_reason(),
            PeerDownReason::RemoteNotification(received),
        );
        assert_eq!(
            cause(Why::ConnectionFailed, false, false).into_reason(),
            PeerDownReason::RemoteNoNotification,
        );
        // Closed by us without a word: the FSM event of RFC 4271 §8.1.
        assert_eq!(
            cause(Why::ConfigChange, false, false).into_reason(),
            PeerDownReason::LocalNoNotification { fsm_event: 2 },
        );
        // A session closed because its VRF was deleted is one of those.
        assert_eq!(
            cause(Why::VrfDeleted, false, false).into_reason(),
            PeerDownReason::LocalNoNotification { fsm_event: 2 },
        );
        assert_eq!(
            cause(Why::HoldTimerExpired, false, false).into_reason(),
            PeerDownReason::LocalNoNotification { fsm_event: 10 },
        );
        assert_eq!(
            cause(Why::Unknown, false, false).into_reason(),
            PeerDownReason::LocalNoNotification { fsm_event: 0 },
        );
        // A NOTIFICATION received for another reason than the session's
        // end is not its cause.
        assert_eq!(
            cause(Why::ConnectionFailed, false, true).into_reason(),
            PeerDownReason::RemoteNoNotification,
        );
        assert_eq!(
            DownCause::deconfigured().into_reason(),
            PeerDownReason::LocalNoNotification { fsm_event: 2 },
        );
    }
}

/// Through a whole BGP instance: targets from the configuration, a session
/// of a neighbor through the FSM with its OPENs on a real connection, and
/// what the station is told about it.
mod instance {
    use std::collections::VecDeque;

    use bgp_packet::{
        BGP_HEADER_LEN, BgpCap, BgpHeader, BgpType, NotificationPacket, NotifyCode, OpenPacket,
    };
    use tokio::io::AsyncWriteExt;

    use super::*;
    use crate::bgp::inst::Bgp;
    use crate::bgp::peer::{Event, State};
    use crate::config::{Args, ConfigOp};

    pub(super) const NEIGHBOR: &str = "127.0.0.1";

    pub(super) fn fresh_bgp() -> Bgp {
        let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
        let (_rib_rx_tx, rib_rx) = mpsc::unbounded_channel();
        Box::leak(Box::new(inbound_rx));
        let client = crate::rib::client::RibClient::new(
            inbound_tx,
            crate::rib::client::ProtoId::from_raw(0),
        );
        let ctx = ProtoContext::default_table(client);

        let (rib_tx, sub_rib_rx) = mpsc::unbounded_channel();
        let (rib_inbound_tx, sub_inbound_rx) = mpsc::unbounded_channel();
        Box::leak(Box::new(sub_rib_rx));
        Box::leak(Box::new(sub_inbound_rx));
        let next_proto_id = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(1));
        let subscriber =
            crate::config::RibSubscriber::for_test(rib_tx, rib_inbound_tx, next_proto_id);

        let (policy_tx, policy_rx) = mpsc::unbounded_channel();
        Box::leak(Box::new(policy_rx));
        Bgp::new(
            ctx,
            rib_rx,
            subscriber,
            policy_tx,
            None,
            None,
            mpsc::channel(1).0,
        )
    }

    /// Run the config callback of `path`, as a commit does for each line.
    pub(super) fn config(bgp: &mut Bgp, op: ConfigOp, path: &str, args: &[&str]) {
        let callback = *bgp.callbacks.get(path).unwrap_or_else(|| panic!("{path}"));
        let args = Args(args.iter().map(|s| s.to_string()).collect::<VecDeque<_>>());
        assert!(callback(bgp, args, op).is_some(), "{path} {op:?}");
        // A `network` takes effect at the end of the commit.
        bgp.networks_reconcile();
    }

    pub(super) fn set(bgp: &mut Bgp, path: &str, args: &[&str]) {
        config(bgp, ConfigOp::Set, path, args);
    }

    /// `router bgp bmp target c1` towards `station`, committed.
    pub(super) fn target_to(bgp: &mut Bgp, station: &Station) {
        let port = station.port().to_string();
        set(bgp, "/router/bgp/bmp/target", &["c1"]);
        set(bgp, "/router/bgp/bmp/target/address", &["c1", "127.0.0.1"]);
        set(bgp, "/router/bgp/bmp/target/port", &["c1", &port]);
        set(bgp, "/router/bgp/bmp/target/min-retry", &["c1", "1"]);
        bgp.apply_bmp_commit_diff();
    }

    /// Handle what is queued for the BGP task until `done` says so.
    pub(super) async fn run_until(bgp: &mut Bgp, mut done: impl FnMut(&Bgp) -> bool) {
        while !done(bgp) {
            let message = timeout(PATIENCE, bgp.rx.recv())
                .await
                .expect("the BGP task is sent what the test waits for")
                .unwrap();
            bgp.process_msg(message);
            bgp.event_upkeep();
        }
    }

    pub(super) fn neighbor(bgp: &Bgp) -> &peer::Peer {
        bgp.peers.get(&NEIGHBOR.parse().unwrap()).unwrap()
    }

    /// The neighbor's end of a BGP connection.
    pub(super) struct Far {
        pub(super) stream: TcpStream,
        buf: BytesMut,
    }

    impl Far {
        /// One BGP message off the connection, as its octets.
        async fn message(&mut self) -> Vec<u8> {
            loop {
                if self.buf.len() >= 19 {
                    let len = usize::from(u16::from_be_bytes([self.buf[16], self.buf[17]]));
                    if self.buf.len() >= len {
                        return self.buf.split_to(len).to_vec();
                    }
                }
                let n = timeout(PATIENCE, self.stream.read_buf(&mut self.buf))
                    .await
                    .expect("the router sends")
                    .unwrap();
                assert_ne!(n, 0, "the router closed the connection");
            }
        }

        pub(super) async fn send(&mut self, message: &[u8]) {
            self.stream.write_all(message).await.unwrap();
        }
    }

    /// The neighbor's OPEN, with a capability zebra-rs has no name for: a
    /// Peer Up must carry it all the same.
    fn neighbor_open(caps: BgpCap) -> Vec<u8> {
        let header = BgpHeader::new(BgpType::Open, BGP_HEADER_LEN + 10);
        let open = OpenPacket::new(header, 65002, 180, &Ipv4Addr::new(2, 2, 2, 2), caps);
        let mut bytes: BytesMut = open.into();
        // Optional parameter 2 (Capabilities): capability 239, 2 octets.
        let unknown = [2u8, 4, 239, 2, 0xbe, 0xef];
        let opt_len = bytes[28];
        bytes[28] = opt_len + unknown.len() as u8;
        bytes.extend_from_slice(&unknown);
        let len = bytes.len() as u16;
        bytes[16..18].copy_from_slice(&len.to_be_bytes());
        bytes.to_vec()
    }

    const KEEPALIVE: [u8; 19] = {
        let mut m = [0xff; 19];
        m[16] = 0;
        m[17] = 19;
        m[18] = 4;
        m
    };

    /// Configure the neighbor and bring its session up: the neighbor
    /// connects, both OPENs and the KEEPALIVE cross a real connection.
    /// Returns the neighbor's end and the OPEN each side sent.
    pub(super) async fn session_comes_up(bgp: &mut Bgp) -> (Far, Vec<u8>, Vec<u8>) {
        session_comes_up_with(bgp, BgpCap::default()).await
    }

    /// The neighbor, configured: AS 65002, and it is the one to connect.
    pub(super) fn configure_neighbor(bgp: &mut Bgp) {
        set(bgp, "/router/bgp/global/as", &["65001"]);
        set(bgp, "/router/bgp/global/router-id", &["1.1.1.1"]);
        set(bgp, "/router/bgp/neighbor", &[NEIGHBOR]);
        set(bgp, "/router/bgp/neighbor/remote-as", &[NEIGHBOR, "65002"]);
        set(
            bgp,
            "/router/bgp/neighbor/transport/passive-mode",
            &[NEIGHBOR, "true"],
        );
    }

    /// [`session_comes_up`] with a neighbor whose OPEN offers `caps`.
    pub(super) async fn session_comes_up_with(
        bgp: &mut Bgp,
        caps: BgpCap,
    ) -> (Far, Vec<u8>, Vec<u8>) {
        if bgp.peers.get(&NEIGHBOR.parse().unwrap()).is_none() {
            configure_neighbor(bgp);
        }
        // Passive, and past the idle hold: listening for the neighbor.
        let ident = neighbor(bgp).ident;
        bgp.peers.get_mut_by_idx(ident).unwrap().state = State::Active;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let far = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (near, from) = listener.accept().await.unwrap();
        bgp.process_msg(Message::Accept(near, from));
        assert_eq!(neighbor(bgp).state, State::OpenSent);

        let mut far = Far {
            stream: far,
            buf: BytesMut::new(),
        };
        let ours = far.message().await;
        assert_eq!(ours[18], 1, "the router's OPEN");
        let theirs = neighbor_open(caps);
        far.send(&theirs).await;
        far.send(&KEEPALIVE).await;
        run_until(bgp, |bgp| neighbor(bgp).state.is_established()).await;
        (far, ours, theirs)
    }

    /// We end the neighbor's session, and tell it why.
    pub(super) fn close_with_notification(bgp: &mut Bgp) {
        let ident = neighbor(bgp).ident;
        let conn = neighbor(bgp)
            .primary_conn_id
            .expect("an established session");
        let error = Event::UpdateError(conn, NotifyCode::UpdateMsgError, 2, vec![0x40, 0xff]);
        bgp.process_msg(Message::Event(ident, error));
        assert!(!neighbor(bgp).state.is_established());
    }

    pub(super) async fn station_session(bgp: &mut Bgp, station: &Station) -> Conn {
        let mut conn = station.accept().await;
        run_until(bgp, |bgp| bgp.bmp.targets["c1"].is_up()).await;
        assert!(matches!(conn.expect().await, BmpMessage::Initiation(_)));
        conn
    }

    #[tokio::test]
    async fn targets_follow_the_configuration_commit_by_commit() {
        let station = Station::new().await;
        let mut bgp = fresh_bgp();
        assert!(!bgp.bmp.is_active());

        // Staged, not committed: nothing runs.
        set(&mut bgp, "/router/bgp/bmp/target", &["c1"]);
        set(
            &mut bgp,
            "/router/bgp/bmp/target/address",
            &["c1", "127.0.0.1"],
        );
        assert!(!bgp.bmp.is_active());
        bgp.apply_bmp_commit_diff();
        assert!(bgp.bmp.is_active());
        assert_eq!(bgp.bmp.targets["c1"].config.port, None);

        // The port in a later commit: now there is somewhere to connect.
        let port = station.port().to_string();
        set(&mut bgp, "/router/bgp/bmp/target/port", &["c1", &port]);
        set(&mut bgp, "/router/bgp/bmp/target/min-retry", &["c1", "5"]);
        bgp.apply_bmp_commit_diff();
        let mut conn = station_session(&mut bgp, &station).await;
        let id = bgp.bmp.targets["c1"].id;

        // A leaf deleted goes back to its default; the task is the same.
        config(
            &mut bgp,
            ConfigOp::Delete,
            "/router/bgp/bmp/target/min-retry",
            &["c1"],
        );
        bgp.apply_bmp_commit_diff();
        assert_eq!(bgp.bmp.targets["c1"].config.min_retry, 30);
        assert_eq!(bgp.bmp.targets["c1"].id, id);

        // A commit that touches nothing of BMP leaves it alone.
        bgp.apply_bmp_commit_diff();
        assert_eq!(bgp.bmp.targets["c1"].id, id);

        // The whole target deleted, its leaves after it as a commit sends
        // them: it stays deleted.
        config(
            &mut bgp,
            ConfigOp::Delete,
            "/router/bgp/bmp/target",
            &["c1"],
        );
        let callback = bgp.callbacks["/router/bgp/bmp/target/port"];
        let args = Args(VecDeque::from(["c1".to_string()]));
        assert!(callback(&mut bgp, args, ConfigOp::Delete).is_none());
        bgp.apply_bmp_commit_diff();
        assert!(!bgp.bmp.is_active());
        assert!(bgp.bmp.config.is_empty());
        let rest = conn.rest().await;
        assert_eq!(
            rest.last().and_then(termination_reason),
            Some(TerminationReason::PermanentlyAdminClosed)
        );
    }

    /// The Peer Up carries the two OPENs as they were on the wire, and
    /// names the session by its own addresses and ports.
    #[tokio::test]
    async fn a_session_is_reported_up_with_the_opens_of_its_connection() {
        let station = Station::new().await;
        let mut bgp = fresh_bgp();
        target_to(&mut bgp, &station);
        let mut conn = station_session(&mut bgp, &station).await;

        let (far, ours, theirs) = session_comes_up(&mut bgp).await;
        let BmpMessage::PeerUp(up) = conn.expect().await else {
            panic!("a Peer Up");
        };
        assert_eq!(up.sent_open.as_bytes(), ours);
        assert_eq!(up.received_open.as_bytes(), theirs);
        assert_eq!(up.peer.peer_type, PeerType::GlobalInstance);
        assert_eq!(up.peer.address, NEIGHBOR.parse::<IpAddr>().unwrap());
        assert_eq!(up.peer.asn, 65002);
        assert_eq!(up.peer.bgp_id, Ipv4Addr::new(2, 2, 2, 2));
        assert_eq!(up.peer.distinguisher, [0; 8]);
        assert!(up.peer.time().is_some());
        assert_eq!(up.local_address, NEIGHBOR.parse::<IpAddr>().unwrap());
        assert_eq!(up.local_port, far.stream.peer_addr().unwrap().port());
        assert_eq!(up.remote_port, far.stream.local_addr().unwrap().port());
        assert_eq!(bgp.bmp.peers.len(), 1);
    }

    /// RFC 7854 §4.9, reason 3: the neighbor's NOTIFICATION, as received.
    #[tokio::test]
    async fn a_session_the_neighbor_closes_is_reported_with_its_notification() {
        let station = Station::new().await;
        let mut bgp = fresh_bgp();
        target_to(&mut bgp, &station);
        let mut conn = station_session(&mut bgp, &station).await;
        let (mut far, _, _) = session_comes_up(&mut bgp).await;
        let BmpMessage::PeerUp(up) = conn.expect().await else {
            panic!("a Peer Up");
        };

        // Cease, Administrative Shutdown, with a shutdown communication.
        let notification = notification_bytes(&NotificationPacket::new(
            NotifyCode::Cease,
            2,
            b"\x04down".to_vec(),
        ));
        far.send(&notification).await;
        run_until(&mut bgp, |bgp| !neighbor(bgp).state.is_established()).await;

        let BmpMessage::PeerDown(down) = conn.expect().await else {
            panic!("a Peer Down");
        };
        assert_eq!(
            down.reason,
            PeerDownReason::RemoteNotification(BgpPdu::new(notification).unwrap())
        );
        assert_eq!(down.peer.address, up.peer.address);
        assert_eq!(down.peer.bgp_id, up.peer.bgp_id);
        assert!(bgp.bmp.peers.is_empty());
    }

    /// Reason 4: the connection went away without a word.
    #[tokio::test]
    async fn a_session_whose_connection_dies_is_reported_down() {
        let station = Station::new().await;
        let mut bgp = fresh_bgp();
        target_to(&mut bgp, &station);
        let mut conn = station_session(&mut bgp, &station).await;
        let (far, _, _) = session_comes_up(&mut bgp).await;
        assert!(matches!(conn.expect().await, BmpMessage::PeerUp(_)));

        drop(far);
        run_until(&mut bgp, |bgp| !neighbor(bgp).state.is_established()).await;
        let BmpMessage::PeerDown(down) = conn.expect().await else {
            panic!("a Peer Down");
        };
        assert_eq!(down.reason, PeerDownReason::RemoteNoNotification);
    }

    /// Reason 1: we closed the session and said why. The Peer Down carries
    /// the NOTIFICATION the neighbor was sent.
    #[tokio::test]
    async fn a_session_we_close_is_reported_with_our_notification() {
        let station = Station::new().await;
        let mut bgp = fresh_bgp();
        target_to(&mut bgp, &station);
        let mut conn = station_session(&mut bgp, &station).await;
        let (mut far, _, _) = session_comes_up(&mut bgp).await;
        assert!(matches!(conn.expect().await, BmpMessage::PeerUp(_)));

        // What the reader makes of an UPDATE with an attribute it must
        // know and does not: the FSM answers with a NOTIFICATION.
        close_with_notification(&mut bgp);

        // After the KEEPALIVE and the End-of-RIB of a session that came up.
        let on_the_wire = loop {
            let message = far.message().await;
            if message[18] == 3 {
                break message;
            }
        };
        let BmpMessage::PeerDown(down) = conn.expect().await else {
            panic!("a Peer Down");
        };
        assert_eq!(
            down.reason,
            PeerDownReason::LocalNotification(BgpPdu::new(on_the_wire).unwrap())
        );
    }

    /// A NOTIFICATION sent while an earlier attempt was failing is not the
    /// one that ends the session that followed.
    #[tokio::test]
    async fn a_notification_of_an_earlier_attempt_is_not_this_sessions() {
        let station = Station::new().await;
        let mut bgp = fresh_bgp();
        target_to(&mut bgp, &station);
        let mut conn = station_session(&mut bgp, &station).await;

        // First attempt: up, and closed by us with a NOTIFICATION.
        let (first, _, _) = session_comes_up(&mut bgp).await;
        assert!(matches!(conn.expect().await, BmpMessage::PeerUp(_)));
        close_with_notification(&mut bgp);
        assert!(matches!(conn.expect().await, BmpMessage::PeerDown(_)));
        // One that no Peer Down took off the record, as when there was no
        // target at the time.
        let ident = neighbor(&bgp).ident;
        bgp.peers.get_mut_by_idx(ident).unwrap().notification_sent =
            Some(bytes::Bytes::from_static(b"stale"));
        drop(first);

        let (second, _, _) = session_comes_up(&mut bgp).await;
        assert!(matches!(conn.expect().await, BmpMessage::PeerUp(_)));
        assert_eq!(neighbor(&bgp).notification_sent, None);
        drop(second);
        run_until(&mut bgp, |bgp| !neighbor(bgp).state.is_established()).await;
        let BmpMessage::PeerDown(down) = conn.expect().await else {
            panic!("a Peer Down");
        };
        assert_eq!(down.reason, PeerDownReason::RemoteNoNotification);
    }

    /// A target configured while the session is already up learns of it:
    /// the OPENs are on record whether or not BMP was configured then.
    #[tokio::test]
    async fn a_target_configured_later_is_told_of_the_sessions_already_up() {
        let station = Station::new().await;
        let mut bgp = fresh_bgp();
        let (_far, ours, theirs) = session_comes_up(&mut bgp).await;
        assert!(bgp.bmp.peers.is_empty(), "nobody to tell yet");

        target_to(&mut bgp, &station);
        assert_eq!(bgp.bmp.peers.len(), 1);
        let mut conn = station_session(&mut bgp, &station).await;
        let BmpMessage::PeerUp(up) = conn.expect().await else {
            panic!("a Peer Up");
        };
        assert_eq!(up.sent_open.as_bytes(), ours);
        assert_eq!(up.received_open.as_bytes(), theirs);

        // And with the last target gone, nothing is kept.
        config(
            &mut bgp,
            ConfigOp::Delete,
            "/router/bgp/bmp/target",
            &["c1"],
        );
        bgp.apply_bmp_commit_diff();
        assert!(bgp.bmp.peers.is_empty());
    }

    /// The host name is the sysName of the Initiation: a session that is
    /// up is told when `router bgp hostname` changes it.
    #[tokio::test]
    async fn a_new_host_name_reaches_the_station() {
        let station = Station::new().await;
        let mut bgp = fresh_bgp();
        target_to(&mut bgp, &station);
        let mut conn = station_session(&mut bgp, &station).await;

        bgp.config_set_hostname(Some("r1-new".to_string()));
        let BmpMessage::Initiation(initiation) = conn.expect().await else {
            panic!("an Initiation");
        };
        assert!(
            initiation
                .tlvs
                .contains(&InitiationTlv::SysName("r1-new".to_string()))
        );
    }

    /// A neighbor deleted while its session is up: the connection is
    /// closed without a NOTIFICATION, and the station is told the session
    /// is over (reason 2, ManualStop).
    #[tokio::test]
    async fn a_deleted_neighbor_is_reported_down() {
        let station = Station::new().await;
        let mut bgp = fresh_bgp();
        target_to(&mut bgp, &station);
        let mut conn = station_session(&mut bgp, &station).await;
        let (_far, _, _) = session_comes_up(&mut bgp).await;
        assert!(matches!(conn.expect().await, BmpMessage::PeerUp(_)));

        config(
            &mut bgp,
            ConfigOp::Delete,
            "/router/bgp/neighbor",
            &[NEIGHBOR],
        );
        let BmpMessage::PeerDown(down) = conn.expect().await else {
            panic!("a Peer Down");
        };
        assert_eq!(
            down.reason,
            PeerDownReason::LocalNoNotification { fsm_event: 2 }
        );
        assert!(bgp.bmp.peers.is_empty());
    }
}
