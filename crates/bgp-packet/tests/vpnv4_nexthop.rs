//! The VPNv4 MP_REACH next-hop forms a receiver accepts: RFC 4364's
//! IPv4 (12 octets), RFC 8950's IPv6 (24 / 48 octets, each address with
//! a zero RD) and RFC 5549's IPv6 without the RDs (16 / 32 octets), which
//! pre-RFC 8950 implementations still send.
use bgp_packet::*;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// An UPDATE carrying one VPNv4 route (RD 65000:1, label 16,
/// 10.2.0.0/24) whose MP_REACH next-hop field is `nh`.
fn vpnv4_update(nh: &[u8]) -> Vec<u8> {
    // 112 bits = label (24) + RD (64) + prefix (24).
    let nlri = [
        0x70, 0x00, 0x01, 0x01, 0, 0, 0xfd, 0xe8, 0, 0, 0, 1, 10, 2, 0,
    ];
    let mut mp = vec![0x00, 0x01, 0x80, nh.len() as u8];
    mp.extend_from_slice(nh);
    mp.push(0); // reserved
    mp.extend_from_slice(&nlri);
    let mut attrs = vec![0x40, 0x01, 0x01, 0x00, 0x40, 0x02, 0x00];
    attrs.extend_from_slice(&[0x80, 0x0e, mp.len() as u8]);
    attrs.extend_from_slice(&mp);
    let len = 19 + 2 + 2 + attrs.len();
    let mut pkt = vec![0xff; 16];
    pkt.extend_from_slice(&(len as u16).to_be_bytes());
    pkt.push(2);
    pkt.extend_from_slice(&[0, 0]);
    pkt.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    pkt.extend_from_slice(&attrs);
    pkt
}

/// The next-hop and the routes of the parsed VPNv4 MP_REACH.
fn parsed(nh: &[u8]) -> (IpAddr, usize) {
    let buf = vpnv4_update(nh);
    let (_, packet) = BgpPacket::parse_packet(&buf, true, None).expect("UPDATE must parse");
    let BgpPacket::Update(update) = packet else {
        panic!("not an UPDATE");
    };
    let Some(MpReachAttr::Vpnv4(reach)) = update.mp_update else {
        panic!("no VPNv4 MP_REACH: {:?}", update.mp_update);
    };
    assert_eq!(reach.nhop.rd, RouteDistinguisher::default());
    (reach.nhop.nhop, reach.updates.len())
}

fn global() -> Ipv6Addr {
    "2001:db8::3".parse().unwrap()
}

fn link_local() -> Ipv6Addr {
    "fe80::1".parse().unwrap()
}

#[test]
fn rfc4364_ipv4_next_hop() {
    let mut nh = vec![0u8; 8];
    nh.extend_from_slice(&[192, 0, 2, 1]);
    assert_eq!(parsed(&nh), (IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 1));
}

#[test]
fn rfc8950_ipv6_next_hop() {
    let mut nh = vec![0u8; 8];
    nh.extend_from_slice(&global().octets());
    assert_eq!(parsed(&nh), (IpAddr::V6(global()), 1));

    nh.extend_from_slice(&[0u8; 8]);
    nh.extend_from_slice(&link_local().octets());
    assert_eq!(parsed(&nh), (IpAddr::V6(global()), 1));
}

#[test]
fn rfc5549_ipv6_next_hop_without_rds() {
    assert_eq!(parsed(&global().octets()), (IpAddr::V6(global()), 1));

    let mut nh = global().octets().to_vec();
    nh.extend_from_slice(&link_local().octets());
    assert_eq!(parsed(&nh), (IpAddr::V6(global()), 1));
}

#[test]
fn other_next_hop_lengths_are_still_refused() {
    for len in [0usize, 4, 8, 20, 40] {
        let buf = vpnv4_update(&vec![0u8; len]);
        assert!(
            BgpPacket::parse_packet(&buf, true, None).is_err(),
            "a {len}-octet VPNv4 next-hop must not parse"
        );
    }
}
