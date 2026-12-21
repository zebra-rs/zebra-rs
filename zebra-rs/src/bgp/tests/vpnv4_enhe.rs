use super::*;

fn advertised(peer: &mut Peer) -> Option<CapExtendedNextHop> {
    let bytes = build_open_packet(peer);
    let (_, open) = OpenPacket::parse_packet(&bytes).expect("parse serialized OPEN");
    open.bgp_cap.extended_nexthop
}

#[tokio::test]
async fn vpnv4_on_an_ipv6_peer_advertises_only_the_vpn_tuple() {
    let mut peer = test_peer(false);
    peer.address = "2001:db8::1".parse().unwrap();
    peer.config
        .mp
        .set(AfiSafi::new(Afi::Ip, Safi::Unicast), true);
    peer.config
        .mp
        .set(AfiSafi::new(Afi::Ip6, Safi::MplsVpn), true);
    assert_eq!(advertised(&mut peer), None);

    let vpnv4 = AfiSafi::new(Afi::Ip, Safi::MplsVpn);
    peer.config.mp.set(vpnv4, true);
    let bytes = build_open_packet(&mut peer);
    assert!(bytes.windows(8).any(|w| w == [5, 6, 0, 1, 0, 128, 0, 2]));
    assert_eq!(
        advertised(&mut peer).unwrap().values,
        [ExtendedNextHopValue::new(Afi::Ip, Safi::MplsVpn, Afi::Ip6)]
    );
    peer.config.mp.remove(&vpnv4);
    assert_eq!(advertised(&mut peer), None);
}

#[tokio::test]
async fn ipv4_transport_keeps_the_existing_vpnv4_open() {
    let mut peer = test_peer(false);
    peer.config
        .mp
        .set(AfiSafi::new(Afi::Ip, Safi::MplsVpn), true);
    assert_eq!(advertised(&mut peer), None);
}

#[tokio::test]
async fn unnumbered_peer_keeps_both_enabled_tuples() {
    let mut peer = test_peer(false);
    peer.address = "fe80::1".parse().unwrap();
    peer.origin = PeerOrigin::Interface { ifindex: 1 };
    peer.config
        .mp
        .set(AfiSafi::new(Afi::Ip, Safi::Unicast), true);
    peer.config
        .mp
        .set(AfiSafi::new(Afi::Ip, Safi::MplsVpn), true);
    assert_eq!(
        advertised(&mut peer).unwrap().values,
        [
            ExtendedNextHopValue::new(Afi::Ip, Safi::Unicast, Afi::Ip6),
            ExtendedNextHopValue::new(Afi::Ip, Safi::MplsVpn, Afi::Ip6),
        ]
    );
}
