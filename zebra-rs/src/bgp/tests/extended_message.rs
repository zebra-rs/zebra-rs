use super::*;

#[tokio::test]
async fn receive_limit_depends_on_our_advertisement_and_send_requires_theirs() {
    for (local, remote) in [(true, false), (false, true), (true, true), (false, false)] {
        let mut peer = test_peer(false);
        peer.config.extended_message = local;
        peer.state = State::OpenSent;
        let _ = build_open_packet(&mut peer);
        assert_eq!(peer.cap_send.extended.is_some(), local);

        let caps = BgpCap {
            extended: remote.then(CapExtended::default),
            ..Default::default()
        };
        let open = OpenPacket::new(
            BgpHeader::new(BgpType::Open, 29),
            65002,
            90,
            &Ipv4Addr::new(192, 0, 2, 2),
            caps,
        );
        let wire: BytesMut = open.into();
        let mut opt = reader_parse_option(&peer);
        let (tx, mut rx) = mpsc::channel(2);
        peer_packet_parse(&wire, 1, 42, tx, &mut peer.config, &mut opt, "test")
            .await
            .unwrap();
        let expected = if local {
            BGP_EXTENDED_PACKET_LEN
        } else {
            BGP_PACKET_LEN
        };
        assert_eq!(receive_limit(&opt, BgpType::Update as u8), expected);
        assert_eq!(receive_limit(&opt, BgpType::Open as u8), 4096);
        assert_eq!(receive_limit(&opt, BgpType::Keepalive as u8), 19);

        assert!(matches!(
            rx.try_recv(),
            Ok(Message::Event(_, Event::BGPOpenRaw(..)))
        ));
        let Message::Event(_, Event::BGPOpen(_, parsed)) = rx.try_recv().unwrap() else {
            panic!("expected the parsed OPEN");
        };
        assert_eq!(
            fsm_bgp_open(&mut peer, ConnTag::Primary, parsed),
            State::OpenConfirm
        );
        assert_eq!(
            peer.max_packet_size(),
            if local && remote { 65535 } else { 4096 }
        );
    }
}
