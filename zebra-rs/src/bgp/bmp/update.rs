//! The UPDATE inside a Route Monitoring message.
//!
//! It is made from a row of the RIB, never copied from what a neighbor
//! sent (RFC 7854 §5), and one way whatever the row is of: 4-octet AS
//! numbers (RFC 7854 §4.2 lets the router choose, and a station then needs
//! no AS4_PATH), one prefix, no path identifier.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use bgp_packet::{
    BgpAttr, BgpNexthop, Ipv4MpReachNextHop, Ipv4Nlri, Ipv6Nlri, MpReachAttr, MpUnreachAttr,
    UpdatePacket,
};
use bmp_packet::BgpPdu;
use bytes::BytesMut;
use ipnet::IpNet;

use super::config::BmpFamily;
use super::event::BmpRoute;

fn pdu(bytes: BytesMut) -> Option<BgpPdu> {
    BgpPdu::new(bytes.freeze()).ok()
}

/// The UPDATE that announces or withdraws the prefix of `route`. `None`
/// when it has no encoding: attributes too long for any BGP message.
pub fn route(route: &BmpRoute) -> Option<BgpPdu> {
    let mut packet = UpdatePacket::new();
    let bytes = match (route.prefix, &route.attr) {
        (IpNet::V4(prefix), None) => {
            packet.ipv4_withdraw.push(Ipv4Nlri { id: 0, prefix });
            packet.try_emit().ok()?
        }
        (IpNet::V6(prefix), None) => {
            packet.mp_withdraw = Some(MpUnreachAttr::Ipv6Nlri(vec![Ipv6Nlri { id: 0, prefix }]));
            packet.try_emit().ok()?
        }
        (IpNet::V4(prefix), Some(attr)) => {
            let mut attr = BgpAttr::clone(attr);
            packet.ipv4_update.push(Ipv4Nlri { id: 0, prefix });
            match route.nexthop6 {
                // RFC 8950: the prefix and its IPv6 next hop travel in
                // MP_REACH_NLRI, as they did when the route was learned.
                Some(nexthop) => {
                    packet.bgp_attr = Some(attr);
                    packet.pop_ipv4_mp_reach(Ipv4MpReachNextHop::LinkLocal(nexthop))?
                }
                None => {
                    // NEXT_HOP is mandatory beside an IPv4 prefix. A
                    // route the router originates has none: it says
                    // 0.0.0.0, as the route does in `show bgp`.
                    if !matches!(attr.nexthop, Some(BgpNexthop::Ipv4(_))) {
                        attr.nexthop = Some(BgpNexthop::Ipv4(Ipv4Addr::UNSPECIFIED));
                    }
                    packet.bgp_attr = Some(attr);
                    packet.try_emit().ok()?
                }
            }
        }
        (IpNet::V6(prefix), Some(attr)) => {
            let nexthop = match attr.nexthop {
                Some(BgpNexthop::Ipv6(nexthop)) => nexthop,
                // Originated here: `::`.
                _ => Ipv6Addr::UNSPECIFIED,
            };
            packet.mp_update = Some(MpReachAttr::Ipv6 {
                snpa: 0,
                nhop: IpAddr::V6(nexthop),
                updates: vec![Ipv6Nlri { id: 0, prefix }],
            });
            packet.bgp_attr = Some(BgpAttr::clone(attr));
            packet.try_emit().ok()?
        }
    };
    pdu(bytes)
}

/// The End-of-RIB marker of `family` (RFC 4724 §2): an UPDATE with
/// nothing in it for IPv4 unicast, an empty MP_UNREACH_NLRI for another
/// family.
pub fn end_of_rib(family: BmpFamily) -> Option<BgpPdu> {
    let mut packet = UpdatePacket::new();
    match family {
        BmpFamily::Ipv4 => {}
        BmpFamily::Ipv6 => packet.mp_withdraw = Some(MpUnreachAttr::Ipv6Eor),
    }
    pdu(packet.try_emit().ok()?)
}

#[cfg(test)]
pub(super) mod tests {
    use std::str::FromStr;
    use std::sync::Arc;

    use bgp_packet::{As4Path, BgpPacket, Origin, ParseOption, UpdatePacket};

    use super::super::event::BmpPeerId;
    use super::*;

    fn bmp_route(prefix: &str, attr: Option<BgpAttr>, nexthop6: Option<&str>) -> BmpRoute {
        BmpRoute {
            peer: BmpPeerId::LocRib,
            epoch: 1,
            prefix: prefix.parse().unwrap(),
            attr: attr.map(Arc::new),
            nexthop6: nexthop6.map(|a| a.parse().unwrap()),
            time: None,
        }
    }

    fn attr(path: &str, nexthop: Option<BgpNexthop>) -> BgpAttr {
        BgpAttr {
            origin: Some(Origin::Igp),
            aspath: Some(As4Path::from_str(path).unwrap()),
            nexthop,
            ..Default::default()
        }
    }

    /// Read the UPDATE back as a station does: with 4-octet AS numbers
    /// and no ADD-PATH, which is what the Loc-RIB's OPEN promises.
    pub(in crate::bgp::bmp) fn decode(pdu: &BgpPdu) -> UpdatePacket {
        let option = ParseOption {
            as4: bgp_packet::Direct {
                send: true,
                recv: true,
            },
            ..Default::default()
        };
        let (rest, packet) =
            BgpPacket::parse_packet(pdu.as_bytes(), true, Some(option)).expect("it parses");
        assert!(rest.is_empty());
        let BgpPacket::Update(update) = packet else {
            panic!("not an UPDATE");
        };
        *update
    }

    #[test]
    fn an_ipv4_route_carries_its_next_hop_and_a_four_octet_as_path() {
        let nexthop = BgpNexthop::Ipv4("192.0.2.1".parse().unwrap());
        let route = bmp_route(
            "10.1.0.0/16",
            Some(attr("65001 4200000001", Some(nexthop))),
            None,
        );
        let update = decode(&super::route(&route).unwrap());

        assert_eq!(update.ipv4_update.len(), 1);
        assert_eq!(update.ipv4_update[0].prefix.to_string(), "10.1.0.0/16");
        assert_eq!(update.ipv4_update[0].id, 0);
        let attr = update.bgp_attr.unwrap();
        assert_eq!(
            attr.nexthop,
            Some(BgpNexthop::Ipv4("192.0.2.1".parse().unwrap()))
        );
        // Both AS numbers whole: the second does not fit two octets.
        assert_eq!(
            attr.aspath.unwrap(),
            As4Path::from_str("65001 4200000001").unwrap()
        );
    }

    #[test]
    fn a_route_originated_here_says_next_hop_zero() {
        let route = bmp_route("10.2.0.0/16", Some(attr("", None)), None);
        let update = decode(&super::route(&route).unwrap());
        assert_eq!(
            update.bgp_attr.unwrap().nexthop,
            Some(BgpNexthop::Ipv4(Ipv4Addr::UNSPECIFIED))
        );
        assert_eq!(update.ipv4_update.len(), 1);
    }

    #[test]
    fn an_ipv4_route_with_an_ipv6_next_hop_goes_in_mp_reach() {
        let route = bmp_route("10.3.0.0/16", Some(attr("65001", None)), Some("fe80::1"));
        let update = decode(&super::route(&route).unwrap());
        assert!(update.ipv4_update.is_empty(), "not in the IPv4 NLRI field");
        let Some(MpReachAttr::Ipv4 { nhop, updates, .. }) = update.mp_update else {
            panic!("MP_REACH_NLRI for IPv4 unicast");
        };
        assert_eq!(nhop, "fe80::1".parse::<IpAddr>().unwrap());
        assert_eq!(updates[0].prefix.to_string(), "10.3.0.0/16");
    }

    #[test]
    fn an_ipv6_route_goes_in_mp_reach_with_its_next_hop() {
        let nexthop = BgpNexthop::Ipv6("2001:db8::1".parse().unwrap());
        let route = bmp_route("2001:db8:1::/48", Some(attr("65001", Some(nexthop))), None);
        let update = decode(&super::route(&route).unwrap());
        let Some(MpReachAttr::Ipv6 { nhop, updates, .. }) = update.mp_update else {
            panic!("MP_REACH_NLRI for IPv6 unicast");
        };
        assert_eq!(nhop, "2001:db8::1".parse::<IpAddr>().unwrap());
        assert_eq!(updates[0].prefix.to_string(), "2001:db8:1::/48");
    }

    #[test]
    fn a_withdraw_names_the_prefix_and_nothing_else() {
        let update = decode(&super::route(&bmp_route("10.1.0.0/16", None, None)).unwrap());
        assert_eq!(update.ipv4_withdraw[0].prefix.to_string(), "10.1.0.0/16");
        assert!(update.ipv4_update.is_empty());
        assert!(update.bgp_attr.is_none());

        let update = decode(&super::route(&bmp_route("2001:db8:1::/48", None, None)).unwrap());
        let Some(MpUnreachAttr::Ipv6Nlri(withdrawn)) = update.mp_withdraw else {
            panic!("MP_UNREACH_NLRI for IPv6 unicast");
        };
        assert_eq!(withdrawn[0].prefix.to_string(), "2001:db8:1::/48");
    }

    #[test]
    fn the_end_of_rib_is_the_marker_of_its_family() {
        // IPv4 unicast: the UPDATE with nothing in it, 23 octets.
        let v4 = end_of_rib(BmpFamily::Ipv4).unwrap();
        assert_eq!(v4.as_bytes().len(), 23);
        let v6 = decode(&end_of_rib(BmpFamily::Ipv6).unwrap());
        assert!(matches!(v6.mp_withdraw, Some(MpUnreachAttr::Ipv6Eor)));
    }
}
