//! The UPDATE inside a Route Monitoring message.
//!
//! It is made from a row of the RIB, never copied from what a neighbor
//! sent (RFC 7854 §5), and one way whatever the row is of: 4-octet AS
//! numbers (RFC 7854 §4.2 lets the router choose, and a station then needs
//! no AS4_PATH) and one prefix.
//!
//! The message is put together here, not by the encoders the sessions
//! use, for the sake of the path identifier. A station reads an UPDATE
//! as the OPENs of the Peer Up say, so the route of a neighbor that sends
//! path identifiers (ADD-PATH, RFC 7911) has one, whatever its value;
//! those encoders write one when it is not zero, which is right for the
//! identifiers the router hands out itself and wrong for a neighbor's.

use std::net::{Ipv4Addr, Ipv6Addr};

use bgp_packet::{
    Afi, AttrFlags, AttrType, BGP_HEADER_LEN, BgpAttr, BgpNexthop, BgpType, Safi, nlri_psize,
};
use bmp_packet::BgpPdu;
use bytes::{BufMut, BytesMut};
use ipnet::IpNet;

use super::config::BmpFamily;
use super::event::BmpRoute;

/// One NLRI: the path identifier of a neighbor that sends them, the
/// length of the prefix, and the octets of it the length covers.
fn put_nlri(buf: &mut BytesMut, path_id: Option<u32>, prefix: IpNet) {
    if let Some(id) = path_id {
        buf.put_u32(id);
    }
    let len = prefix.prefix_len();
    buf.put_u8(len);
    let octets = nlri_psize(len);
    match prefix {
        IpNet::V4(prefix) => buf.put_slice(&prefix.addr().octets()[..octets]),
        IpNet::V6(prefix) => buf.put_slice(&prefix.addr().octets()[..octets]),
    }
}

/// MP_REACH_NLRI or MP_UNREACH_NLRI (RFC 4760) around `value`: optional,
/// with a two-octet length whatever the length is.
fn put_mp(buf: &mut BytesMut, typ: AttrType, value: &[u8]) -> Option<()> {
    let flags = AttrFlags::new().with_optional(true).with_extended(true);
    buf.put_u8(flags.into());
    buf.put_u8(typ.into());
    buf.put_u16(u16::try_from(value.len()).ok()?);
    buf.put_slice(value);
    Some(())
}

/// The value of an MP_REACH_NLRI of unicast `afi`: the next hop, no
/// SNPA, one NLRI.
fn mp_reach(afi: Afi, nexthop: Ipv6Addr, nlri: &[u8]) -> BytesMut {
    let mut value = BytesMut::new();
    value.put_u16(afi.into());
    value.put_u8(Safi::Unicast.into());
    value.put_u8(16);
    value.put_slice(&nexthop.octets());
    value.put_u8(0);
    value.put_slice(nlri);
    value
}

/// The UPDATE: header, withdrawn routes, path attributes, NLRI. `None`
/// when a length does not fit its field.
fn message(withdrawn: &[u8], attrs: &[u8], nlri: &[u8]) -> Option<BgpPdu> {
    let len = usize::from(BGP_HEADER_LEN) + 2 + withdrawn.len() + 2 + attrs.len() + nlri.len();
    let mut buf = BytesMut::with_capacity(len);
    buf.put_slice(&[0xff; 16]);
    buf.put_u16(u16::try_from(len).ok()?);
    buf.put_u8(BgpType::Update as u8);
    buf.put_u16(u16::try_from(withdrawn.len()).ok()?);
    buf.put_slice(withdrawn);
    buf.put_u16(u16::try_from(attrs.len()).ok()?);
    buf.put_slice(attrs);
    buf.put_slice(nlri);
    BgpPdu::new(buf.freeze()).ok()
}

/// The UPDATE that announces or withdraws the prefix of `route`. `None`
/// when it has no encoding: attributes too long for any BGP message.
pub fn route(route: &BmpRoute) -> Option<BgpPdu> {
    let mut nlri = BytesMut::new();
    put_nlri(&mut nlri, route.path_id, route.prefix);
    let mut attrs = BytesMut::new();
    match (route.prefix, &route.attr) {
        (IpNet::V4(_), None) => message(&nlri, &[], &[]),
        (IpNet::V6(_), None) => {
            let mut value = BytesMut::new();
            value.put_u16(Afi::Ip6.into());
            value.put_u8(Safi::Unicast.into());
            value.put_slice(&nlri);
            put_mp(&mut attrs, AttrType::MpUnreachNlri, &value)?;
            message(&[], &attrs, &[])
        }
        (IpNet::V4(_), Some(attr)) => match route.nexthop6 {
            // RFC 8950: the prefix and its IPv6 next hop travel in
            // MP_REACH_NLRI, as they did when the route was learned. The
            // NEXT_HOP beside it, if the row has one, is what the
            // neighbor sent and a receiver ignores.
            Some(nexthop) => {
                attr.attr_emit_opt(&mut attrs, true);
                put_mp(
                    &mut attrs,
                    AttrType::MpReachNlri,
                    &mp_reach(Afi::Ip, nexthop, &nlri),
                )?;
                message(&[], &attrs, &[])
            }
            None => {
                // NEXT_HOP is mandatory beside an IPv4 prefix. A route
                // the router originates has none: it says 0.0.0.0, as
                // the route does in `show bgp`.
                if matches!(attr.nexthop, Some(BgpNexthop::Ipv4(_))) {
                    attr.attr_emit_opt(&mut attrs, true);
                } else {
                    let mut attr = BgpAttr::clone(attr);
                    attr.nexthop = Some(BgpNexthop::Ipv4(Ipv4Addr::UNSPECIFIED));
                    attr.attr_emit_opt(&mut attrs, true);
                }
                message(&[], &attrs, &nlri)
            }
        },
        (IpNet::V6(_), Some(attr)) => {
            let nexthop = match attr.nexthop {
                Some(BgpNexthop::Ipv6(nexthop)) => nexthop,
                // Originated here: `::`.
                _ => Ipv6Addr::UNSPECIFIED,
            };
            attr.attr_emit_opt(&mut attrs, true);
            put_mp(
                &mut attrs,
                AttrType::MpReachNlri,
                &mp_reach(Afi::Ip6, nexthop, &nlri),
            )?;
            message(&[], &attrs, &[])
        }
    }
}

/// The End-of-RIB marker of `family` (RFC 4724 §2): an UPDATE with
/// nothing in it for IPv4 unicast, an empty MP_UNREACH_NLRI for another
/// family.
pub fn end_of_rib(family: BmpFamily) -> Option<BgpPdu> {
    let mut attrs = BytesMut::new();
    match family {
        BmpFamily::Ipv4 => {}
        BmpFamily::Ipv6 => {
            let mut value = BytesMut::new();
            value.put_u16(Afi::Ip6.into());
            value.put_u8(Safi::Unicast.into());
            put_mp(&mut attrs, AttrType::MpUnreachNlri, &value)?;
        }
    }
    message(&[], &attrs, &[])
}

#[cfg(test)]
pub(super) mod tests {
    use std::str::FromStr;
    use std::sync::Arc;

    use std::net::IpAddr;

    use bgp_packet::{
        AfiSafi, As4Path, BgpPacket, Direct, MpReachAttr, MpUnreachAttr, Origin, ParseOption,
        UpdatePacket,
    };

    use super::super::event::BmpPeerId;
    use super::*;

    fn bmp_route(prefix: &str, attr: Option<BgpAttr>, nexthop6: Option<&str>) -> BmpRoute {
        BmpRoute {
            peer: BmpPeerId::LocRib,
            epoch: 1,
            post_policy: false,
            prefix: prefix.parse().unwrap(),
            path_id: None,
            attr: attr.map(Arc::new),
            nexthop6: nexthop6.map(|a| a.parse().unwrap()),
            time: None,
        }
    }

    /// The same route as a neighbor that sends path identifiers sent it.
    fn with_path_id(mut route: BmpRoute, id: u32) -> BmpRoute {
        route.path_id = Some(id);
        route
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
        decode_as(pdu, false)
    }

    /// Read the UPDATE back as a station does for a neighbor that sends
    /// path identifiers in both families.
    pub(in crate::bgp::bmp) fn decode_add_path(pdu: &BgpPdu) -> UpdatePacket {
        decode_as(pdu, true)
    }

    fn decode_as(pdu: &BgpPdu, add_path: bool) -> UpdatePacket {
        let both = || Direct {
            send: true,
            recv: true,
        };
        let mut option = ParseOption {
            as4: both(),
            ..Default::default()
        };
        if add_path {
            for afi in [Afi::Ip, Afi::Ip6] {
                option
                    .add_path
                    .insert(AfiSafi::new(afi, Safi::Unicast), both());
            }
        }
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

    /// Every shape of UPDATE, with a path identifier: read back with
    /// ADD-PATH it gives the identifier and the prefix, and the identifier
    /// is there when it is zero, which is as good a value as any.
    #[test]
    fn a_neighbor_that_sends_path_identifiers_is_reported_with_them() {
        let v4 = BgpNexthop::Ipv4("192.0.2.1".parse().unwrap());
        let v6 = BgpNexthop::Ipv6("2001:db8::1".parse().unwrap());
        for id in [0, 7, u32::MAX] {
            let route = bmp_route("10.1.0.0/16", Some(attr("65001", Some(v4.clone()))), None);
            let update = decode_add_path(&super::route(&with_path_id(route, id)).unwrap());
            assert_eq!(update.ipv4_update.len(), 1);
            assert_eq!(update.ipv4_update[0].id, id);
            assert_eq!(update.ipv4_update[0].prefix.to_string(), "10.1.0.0/16");

            let route = bmp_route("10.3.0.0/16", Some(attr("65001", None)), Some("fe80::1"));
            let update = decode_add_path(&super::route(&with_path_id(route, id)).unwrap());
            let Some(MpReachAttr::Ipv4 { updates, .. }) = update.mp_update else {
                panic!("MP_REACH_NLRI for IPv4 unicast");
            };
            assert_eq!((updates.len(), updates[0].id), (1, id));
            assert_eq!(updates[0].prefix.to_string(), "10.3.0.0/16");

            let route = bmp_route(
                "2001:db8:1::/48",
                Some(attr("65001", Some(v6.clone()))),
                None,
            );
            let update = decode_add_path(&super::route(&with_path_id(route, id)).unwrap());
            let Some(MpReachAttr::Ipv6 { updates, .. }) = update.mp_update else {
                panic!("MP_REACH_NLRI for IPv6 unicast");
            };
            assert_eq!((updates.len(), updates[0].id), (1, id));
            assert_eq!(updates[0].prefix.to_string(), "2001:db8:1::/48");

            let route = with_path_id(bmp_route("10.1.0.0/16", None, None), id);
            let update = decode_add_path(&super::route(&route).unwrap());
            assert_eq!(update.ipv4_withdraw.len(), 1);
            assert_eq!(update.ipv4_withdraw[0].id, id);
            assert_eq!(update.ipv4_withdraw[0].prefix.to_string(), "10.1.0.0/16");

            let route = with_path_id(bmp_route("2001:db8:1::/48", None, None), id);
            let update = decode_add_path(&super::route(&route).unwrap());
            let Some(MpUnreachAttr::Ipv6Nlri(withdrawn)) = update.mp_withdraw else {
                panic!("MP_UNREACH_NLRI for IPv6 unicast");
            };
            assert_eq!((withdrawn.len(), withdrawn[0].id), (1, id));
            assert_eq!(withdrawn[0].prefix.to_string(), "2001:db8:1::/48");
        }
    }

    /// Without one the NLRI is the prefix alone: four octets shorter.
    #[test]
    fn a_route_without_a_path_identifier_has_none_on_the_wire() {
        let nexthop = BgpNexthop::Ipv4("192.0.2.1".parse().unwrap());
        let plain = bmp_route("10.1.0.0/16", Some(attr("65001", Some(nexthop))), None);
        let with_id = with_path_id(plain.clone(), 0);
        let plain = super::route(&plain).unwrap();
        let with_id = super::route(&with_id).unwrap();
        assert_eq!(with_id.as_bytes().len(), plain.as_bytes().len() + 4);
    }

    /// Every prefix length keeps the octets it covers and no more.
    #[test]
    fn a_prefix_is_as_many_octets_as_its_length_covers() {
        for prefix in ["0.0.0.0/0", "10.0.0.0/8", "10.128.0.0/9", "192.0.2.1/32"] {
            let update = decode(&super::route(&bmp_route(prefix, None, None)).unwrap());
            assert_eq!(update.ipv4_withdraw[0].prefix.to_string(), prefix);
        }
        for prefix in ["::/0", "2001:db8::/33", "2001:db8::1/128"] {
            let update = decode(&super::route(&bmp_route(prefix, None, None)).unwrap());
            let Some(MpUnreachAttr::Ipv6Nlri(withdrawn)) = update.mp_withdraw else {
                panic!("MP_UNREACH_NLRI for IPv6 unicast");
            };
            assert_eq!(withdrawn[0].prefix.to_string(), prefix);
        }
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
