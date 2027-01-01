use super::*;
use bgp_packet::{BGP_EXTENDED_PACKET_LEN, BGP_PACKET_LEN, Direct, ParseOption};

fn attrs(afi: Afi, n: u32) -> Arc<BgpAttr> {
    let mut attr = BgpAttr::new();
    attr.nexthop = Some(if afi == Afi::Ip {
        BgpNexthop::Ipv4("192.0.2.2".parse().unwrap())
    } else {
        BgpNexthop::Ipv6("2001:db8::2".parse().unwrap())
    });
    attr.com = Some((1..=n).collect());
    Arc::new(attr)
}

fn decode(buf: &[u8], afi: Afi) -> UpdatePacket {
    assert_eq!(
        buf.len(),
        usize::from(u16::from_be_bytes([buf[16], buf[17]]))
    );
    let mut opt = ParseOption::default();
    opt.add_path.insert(
        AfiSafi::new(afi, Safi::Unicast),
        Direct {
            recv: true,
            send: false,
        },
    );
    let (rest, update) = UpdatePacket::parse_packet(buf, true, Some(opt)).unwrap();
    assert!(rest.is_empty());
    update
}

#[test]
fn oversized_ipv4_stops_and_withdraws_on_classic_and_extended_next_hops() {
    let attr = attrs(Afi::Ip, 1011);
    let nlri = Ipv4Nlri {
        id: 7,
        prefix: "192.0.2.1/32".parse().unwrap(),
    };
    let mut packet = UpdatePacket::new();
    packet.bgp_attr = Some((*attr).clone());
    packet.ipv4_update.push(nlri.clone());
    // Check progress before calling the batch encoder, so a regression
    // fails here without accumulating an unbounded number of packets.
    assert!(packet.pop_ipv4().is_none());
    assert_eq!(packet.ipv4_update, std::slice::from_ref(&nlri));
    for nh in [
        None,
        Some(Ipv4MpReachNextHop::LinkLocal("fe80::1".parse().unwrap())),
    ] {
        let routes = std::slice::from_ref(&nlri);
        let small = encode_ipv4_update(&attr, routes, BGP_PACKET_LEN, true, nh);
        assert_eq!(small.len(), 1);
        assert!(small[0].len() <= BGP_PACKET_LEN);
        assert_eq!(decode(&small[0], Afi::Ip).ipv4_withdraw, routes);
        let large = encode_ipv4_update(&attr, routes, BGP_EXTENDED_PACKET_LEN, true, nh);
        assert_eq!(large.len(), 1);
        assert!(large[0].len() > BGP_PACKET_LEN);
        let update = decode(&large[0], Afi::Ip);
        if let Some(MpReachAttr::Ipv4 { updates, .. }) = update.mp_update {
            assert_eq!(updates, routes);
        } else {
            assert_eq!(update.ipv4_update, routes);
        }
    }
}

#[test]
fn oversized_prefix_does_not_hide_a_shorter_ipv4_prefix() {
    let attr = attrs(Afi::Ip, 1000);
    let short = Ipv4Nlri {
        id: 7,
        prefix: "0.0.0.0/0".parse().unwrap(),
    };
    let long = Ipv4Nlri {
        id: 9,
        prefix: "192.0.2.1/32".parse().unwrap(),
    };
    let exact = encode_ipv4_update(&attr, std::slice::from_ref(&short), 4096, true, None)[0].len();
    let mut single = UpdatePacket::with_max_packet_size(exact);
    single.bgp_attr = Some((*attr).clone());
    single.ipv4_update.push(long.clone());
    assert!(single.pop_ipv4().is_none());
    let pages = encode_ipv4_update(&attr, &[short.clone(), long.clone()], exact, true, None);
    assert_eq!(pages.len(), 2);
    assert_eq!(decode(&pages[0], Afi::Ip).ipv4_withdraw, [long]);
    assert_eq!(pages[1].len(), exact);
    assert_eq!(decode(&pages[1], Afi::Ip).ipv4_update, [short]);
}

#[test]
fn ipv6_pages_respect_the_peer_limit_and_preserve_addpath_ids() {
    let routes: Vec<_> = (1..=40)
        .map(|id| Ipv6Nlri {
            id,
            prefix: "2001:db8::1/128".parse().unwrap(),
        })
        .collect();
    let pages = encode_ipv6_update(&attrs(Afi::Ip6, 930), &routes, BGP_PACKET_LEN, true);
    assert!(pages.len() > 1);
    let mut received = Vec::new();
    for page in pages {
        assert!(page.len() <= BGP_PACKET_LEN);
        let Some(MpReachAttr::Ipv6 { updates, .. }) = decode(&page, Afi::Ip6).mp_update else {
            panic!("expected MP_REACH")
        };
        received.extend(updates);
    }
    assert_eq!(received, routes);
    let large = attrs(Afi::Ip6, 1011);
    let pages = encode_ipv6_update(&large, &routes[..1], BGP_PACKET_LEN, true);
    assert_eq!(pages.len(), 1);
    let Some(MpUnreachAttr::Ipv6Nlri(withdraws)) = decode(&pages[0], Afi::Ip6).mp_withdraw else {
        panic!("expected MP_UNREACH")
    };
    assert_eq!(withdraws, routes[..1]);
    let pages = encode_ipv6_update(&large, &routes, BGP_EXTENDED_PACKET_LEN, true);
    assert_eq!(pages.len(), 1);
    assert!(pages[0].len() > BGP_PACKET_LEN);
}
