use super::*;

/// An UPDATE for 10.0.0.1/32 that carries a VPNv4 MP_REACH_NLRI with a
/// 4-octet next-hop: no VPNv4 next-hop has that length, so it does not
/// parse.
const MP_REACH: [u8; 12] = [0x80, 0x0e, 0x09, 0x00, 0x01, 0x80, 0x04, 192, 0, 2, 1, 0x00];

fn malformed_update() -> Vec<u8> {
    let mut attrs = vec![0x40, 0x01, 0x01, 0x00, 0x40, 0x02, 0x00];
    attrs.extend_from_slice(&[0x40, 0x03, 0x04, 192, 0, 2, 1]);
    attrs.extend_from_slice(&MP_REACH);
    let nlri = [32, 10, 0, 0, 1];
    let len = 19 + 2 + 2 + attrs.len() + nlri.len();
    let mut pkt = vec![0xff; 16];
    pkt.extend_from_slice(&(len as u16).to_be_bytes());
    pkt.push(2);
    pkt.extend_from_slice(&[0, 0]);
    pkt.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    pkt.extend_from_slice(&attrs);
    pkt.extend_from_slice(&nlri);
    pkt
}

/// What the reader hands the FSM for `rx`, and what it returns.
async fn parse(rx: &[u8]) -> (Vec<Event>, Result<(), String>) {
    let (tx, mut events) = mpsc::channel::<Message>(8);
    let mut config = test_peer(false).config.clone();
    let mut opt = ParseOption::default();
    let result = peer_packet_parse(rx, 1, 42, tx, &mut config, &mut opt, "192.0.2.1").await;
    let mut out = Vec::new();
    while let Ok(Message::Event(_, event)) = events.try_recv() {
        out.push(event);
    }
    (out, result)
}

/// The reader answers an UPDATE that does not parse with the
/// NOTIFICATION RFC 4271 §6.3 asks for, on the connection it came by.
#[tokio::test]
async fn malformed_update_is_answered_on_its_connection() {
    let (events, result) = parse(&malformed_update()).await;
    let reason = result.expect_err("the UPDATE must not parse");
    assert!(
        reason.contains("Malformed MpReachNlri attribute"),
        "{reason}"
    );
    match events.as_slice() {
        [Event::UpdateError(conn, NotifyCode::UpdateMsgError, sub_code, data)] => {
            assert_eq!(*conn, 42);
            assert_eq!(*sub_code, u8::from(UpdateError::OptionalAttributeError));
            assert_eq!(data.as_slice(), MP_REACH);
        }
        other => panic!("expected one UpdateError, got {} events", other.len()),
    }
}

/// A message of another type that does not parse resets the session
/// as before, without an UPDATE Message Error.
#[tokio::test]
async fn malformed_route_refresh_sends_no_update_error() {
    // A ROUTE-REFRESH whose body is 1 octet instead of 4.
    let mut rx = vec![0xff; 16];
    rx.extend_from_slice(&20u16.to_be_bytes());
    rx.extend_from_slice(&[5, 0]);
    let (events, result) = parse(&rx).await;
    assert!(result.is_err());
    assert!(events.is_empty());
}

/// An established peer with its writer channel.
fn established(primary: ConnId) -> (Peer, mpsc::UnboundedReceiver<BytesMut>) {
    let mut peer = test_peer(false);
    let (packet_tx, packets) = mpsc::unbounded_channel();
    peer.packet_tx = Some(packet_tx);
    peer.primary_conn_id = Some(primary);
    peer.state = State::Established;
    (peer, packets)
}

fn update_error(conn: ConnId) -> Event {
    Event::UpdateError(
        conn,
        NotifyCode::UpdateMsgError,
        UpdateError::OptionalAttributeError.into(),
        MP_REACH.to_vec(),
    )
}

/// The NOTIFICATION goes down the session the UPDATE came by, which ends.
#[test]
fn update_error_on_the_primary_sends_the_notification() {
    let (mut peer, mut packets) = established(7);
    let (state, _) = fsm_next_state(&mut peer, update_error(7));
    assert_eq!(state, State::Idle);
    let sent = packets.try_recv().expect("a NOTIFICATION");
    assert_eq!(sent[18], 3, "NOTIFICATION");
    assert_eq!(
        &sent[19..21],
        &[3, 9],
        "UPDATE Message Error / Optional Attribute Error"
    );
    assert_eq!(&sent[21..], MP_REACH);
}

/// An error on another connection (a collision conn, or one already
/// superseded) does not end the primary session or speak on it.
#[test]
fn update_error_on_another_connection_leaves_the_primary_alone() {
    let (mut peer, mut packets) = established(7);
    let (state, _) = fsm_next_state(&mut peer, update_error(8));
    assert_eq!(state, State::Established);
    assert!(packets.try_recv().is_err());
    assert_eq!(peer.counter[BgpType::Notification as usize].sent, 0);
}

#[tokio::test]
async fn unknown_open_parameter_is_answered_on_its_connection() {
    let mut wire = vec![0xff; 16];
    wire.extend_from_slice(&[0, 33, 1, 4, 0xfd, 0xe8, 0, 90, 192, 0, 2, 1, 4, 99, 2, 2, 0]);
    let (mut events, result) = parse(&wire).await;
    assert!(result.is_err());
    assert_eq!(events.len(), 1);
    let (mut peer, mut packets) = established(42);
    peer.state = State::OpenSent;
    let (state, _) = fsm_next_state(&mut peer, events.pop().unwrap());
    assert_eq!(state, State::Idle);
    assert_eq!(&packets.try_recv().unwrap()[18..], &[3, 2, 4]);
}
