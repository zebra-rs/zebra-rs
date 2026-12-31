use bgp_packet::*;
use hex_literal::hex;

/// The OPEN of FRR 10.4.1 on an unnumbered session with IPv4 unicast and
/// VPNv4. It has the Extended Next Hop capability (code 5) twice, with one
/// tuple each: `<1, 1, 2>` and then `<1, 128, 2>`.
const FRR_OPEN: &[u8] = &hex!(
    "
ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff
00 fd 01 04 5b a0 00 08 0a 00 01 12 e0 02 06 01
04 00 01 00 01 02 08 05 06 00 01 00 01 00 02 02
06 01 04 00 01 00 80 02 08 05 06 00 01 00 80 00
02 02 06 01 04 00 02 00 01 02 06 01 04 00 02 00
80 02 06 01 04 00 19 00 46 02 02 02 00 02 02 46
00 02 06 41 04 fa 56 ea 1c 02 02 06 00 02 16 45
14 00 01 01 01 00 01 80 01 00 02 01 01 00 02 80
01 00 19 46 01 02 1b 4c 19 00 01 01 00 00 00 01
80 00 00 00 02 01 00 00 00 02 80 00 00 00 19 46
00 00 02 02 43 00 02 02 4d 00 02 0b 49 09 07 65
78 69 74 2d 62 32 00 02 04 40 02 40 78 02 25 47
23 00 01 01 80 00 00 00 00 01 80 80 00 00 00 00
02 01 80 00 00 00 00 02 80 80 00 00 00 00 19 46
80 00 00 00 02 17 4b 15 14 46 52 52 6f 75 74 69
6e 67 2f 31 30 2e 34 2e 31 5f 67 69 74
"
);

fn next_hops(packet: &[u8]) -> CapExtendedNextHop {
    let Ok((_, BgpPacket::Open(open))) = BgpPacket::parse_packet(packet, true, None) else {
        panic!("an OPEN");
    };
    open.bgp_cap.extended_nexthop.expect("the capability")
}

/// RFC 5492 section 4 lets a speaker send a capability more than once with
/// different values. The tuples of all of them count, not of the last alone.
#[test]
fn extended_next_hop_tuples_of_every_instance_count() {
    let cap = next_hops(FRR_OPEN);
    assert!(cap.supports_v6_nexthop_for(Afi::Ip, Safi::Unicast));
    assert!(cap.supports_v6_nexthop_for(Afi::Ip, Safi::MplsVpn));
    assert_eq!(cap.values.len(), 2);
}

/// The same instance twice changes nothing.
#[test]
fn an_extended_next_hop_instance_sent_twice_counts_once() {
    let mut packet = FRR_OPEN.to_vec();
    // The second one, `<1, 128, 2>`, made the first again.
    let second = hex!("05 06 00 01 00 80 00 02");
    let at = packet
        .windows(second.len())
        .position(|bytes| bytes == second)
        .expect("the second instance");
    packet[at + 5] = 1;
    let cap = next_hops(&packet);
    assert!(cap.supports_v6_nexthop_for(Afi::Ip, Safi::Unicast));
    assert!(!cap.supports_v6_nexthop_for(Afi::Ip, Safi::MplsVpn));
    assert_eq!(cap.values.len(), 1);
}
