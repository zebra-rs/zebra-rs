use super::*;

fn setup() -> (Peer, OpenPacket, mpsc::UnboundedReceiver<BytesMut>) {
    let mut peer = test_peer(false);
    peer.peer_type = PeerType::EBGP;
    peer.state = State::OpenSent;
    let (tx, rx) = mpsc::unbounded_channel();
    peer.packet_tx = Some(tx);
    let open = OpenPacket::new(
        BgpHeader::new(BgpType::Open, 29),
        65002,
        90,
        &Ipv4Addr::new(192, 0, 2, 1),
        BgpCap::default(),
    );
    (peer, open, rx)
}

#[tokio::test]
async fn version_error_includes_our_two_octet_version() {
    for version in [3, 5] {
        let (mut peer, mut open, mut rx) = setup();
        open.version = version;
        assert_eq!(fsm_bgp_open(&mut peer, ConnTag::Primary, open), State::Idle);
        assert_eq!(&rx.try_recv().unwrap()[18..], &[3, 2, 1, 0, 4]);
    }
}

#[tokio::test]
async fn hold_time_boundaries() {
    for time in [0, 1, 2, 3] {
        let (mut peer, mut open, mut rx) = setup();
        open.hold_time = time;
        let state = fsm_bgp_open(&mut peer, ConnTag::Primary, open);
        if matches!(time, 1 | 2) {
            assert_eq!(state, State::Idle);
            assert_eq!(&rx.try_recv().unwrap()[18..], &[3, 2, 6]);
        } else {
            assert_eq!(state, State::OpenConfirm);
        }
    }
}

#[tokio::test]
async fn external_peer_cannot_learn_as_zero() {
    for as4 in [false, true] {
        let (mut peer, mut open, mut rx) = setup();
        peer.config.remote_as_external = true;
        open.asn = if as4 { AS_TRANS } else { 0 };
        open.bgp_cap.as4 = as4.then(|| CapAs4::new(0));
        assert_eq!(fsm_bgp_open(&mut peer, ConnTag::Primary, open), State::Idle);
        assert_eq!(&rx.try_recv().unwrap()[18..], &[3, 2, 2]);
        assert_eq!(peer.remote_as, 65002);
    }
}

#[tokio::test]
async fn only_internal_peers_reject_the_same_identifier() {
    for internal in [true, false] {
        let (mut peer, mut open, mut rx) = setup();
        peer.local_identifier = Some(Ipv4Addr::from(open.bgp_id));
        if internal {
            peer.peer_type = PeerType::IBGP;
            peer.remote_as = peer.local_as;
            open.asn = peer.local_as as u16;
        }
        let state = fsm_bgp_open(&mut peer, ConnTag::Primary, open);
        if internal {
            assert_eq!(state, State::Idle);
            assert_eq!(&rx.try_recv().unwrap()[18..], &[3, 2, 3]);
        } else {
            assert_eq!(state, State::OpenConfirm);
        }
    }
}

#[tokio::test]
async fn error_data_and_notification_go_only_to_the_parked_connection() {
    let (mut peer, mut open, mut primary) = setup();
    let (tx, mut parked) = mpsc::unbounded_channel();
    peer.collision = Some(CollisionConn {
        snmp: Default::default(),
        conn_id: peer.alloc_conn_id(),
        packet_tx: tx,
        reader: Task::spawn(async {}),
        writer: Task::spawn(async {}),
        role: Role::Passive,
        local_addr: None,
        remote_addr: None,
        open: None,
        hold_timer: Timer::once(timer::OPEN_SENT_HOLD_TIME, || async {}),
    });
    open.version = 3;
    assert_eq!(
        fsm_bgp_open(&mut peer, ConnTag::Collision, open),
        State::OpenSent
    );
    assert!(peer.collision.is_none());
    assert!(primary.try_recv().is_err());
    assert_eq!(&parked.try_recv().unwrap()[18..], &[3, 2, 1, 0, 4]);
}
