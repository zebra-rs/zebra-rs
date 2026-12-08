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
    AfiSafi, AttrFlags, AttrType, BGP_HEADER_LEN, BgpAttr, BgpNexthop, BgpType, Label, nlri_psize,
};
use bmp_packet::BgpPdu;
use bytes::{BufMut, BytesMut};
use ipnet::IpNet;

use super::config::BmpFamily;
use super::event::BmpRoute;

/// What the label field of a labeled route that is withdrawn says: it
/// names no label (RFC 8277 §2.4).
const WITHDRAWN_LABEL: [u8; 3] = [0x80, 0x00, 0x00];

/// The label a labeled route goes under when its path has none on
/// record: implicit null, as the router sends such a path itself.
const IMPLICIT_NULL: Label = Label {
    label: 3,
    exp: 0,
    bos: true,
};

/// What stands in the label field of a labeled route.
#[derive(Clone, Copy)]
enum LabelField {
    /// The family has none.
    None,
    /// The label of a route that is announced.
    Bound(Label),
    /// A route that is withdrawn.
    Withdrawn,
}

impl LabelField {
    fn of(route: &BmpRoute) -> Self {
        match (route.family.is_labeled(), &route.attr) {
            (false, _) => LabelField::None,
            (true, Some(_)) => LabelField::Bound(route.label.unwrap_or(IMPLICIT_NULL)),
            (true, None) => LabelField::Withdrawn,
        }
    }

    fn octets(self) -> Option<[u8; 3]> {
        match self {
            LabelField::None => None,
            LabelField::Bound(label) => Some(label.to_bytes()),
            LabelField::Withdrawn => Some(WITHDRAWN_LABEL),
        }
    }
}

/// One NLRI: the path identifier of a neighbor that sends them, the
/// length, the label of a labeled route — which the length counts (RFC
/// 8277 §2.2) — and the octets of the prefix its length covers.
fn put_nlri(buf: &mut BytesMut, path_id: Option<u32>, label: LabelField, prefix: IpNet) {
    if let Some(id) = path_id {
        buf.put_u32(id);
    }
    let len = prefix.prefix_len();
    let label = label.octets();
    buf.put_u8(len + label.map_or(0, |_| 24));
    if let Some(label) = label {
        buf.put_slice(&label);
    }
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

/// The first three octets of the value of both: the family.
fn put_family(value: &mut BytesMut, family: BmpFamily) {
    let AfiSafi { afi, safi } = family.afi_safi();
    value.put_u16(afi.into());
    value.put_u8(safi.into());
}

/// A next hop, as MP_REACH_NLRI carries it.
enum Nexthop {
    V4(Ipv4Addr),
    V6(Ipv6Addr),
}

/// The value of an MP_REACH_NLRI of `family`: the next hop, no SNPA, one
/// NLRI.
fn mp_reach(family: BmpFamily, nexthop: Nexthop, nlri: &[u8]) -> BytesMut {
    let mut value = BytesMut::new();
    put_family(&mut value, family);
    match nexthop {
        Nexthop::V4(nexthop) => {
            value.put_u8(4);
            value.put_slice(&nexthop.octets());
        }
        Nexthop::V6(nexthop) => {
            value.put_u8(16);
            value.put_slice(&nexthop.octets());
        }
    }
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

/// The UPDATE whose MP_REACH_NLRI announces `nlri` of `family` with
/// `nexthop`, beside the attributes `attr`.
fn reach(family: BmpFamily, attr: &BgpAttr, nexthop: Nexthop, nlri: &[u8]) -> Option<BgpPdu> {
    let mut attrs = BytesMut::new();
    attr.attr_emit_opt(&mut attrs, true);
    put_mp(
        &mut attrs,
        AttrType::MpReachNlri,
        &mp_reach(family, nexthop, nlri),
    )?;
    message(&[], &attrs, &[])
}

/// The UPDATE that announces or withdraws the prefix of `route`. `None`
/// when it has no encoding: attributes too long for any BGP message.
pub fn route(route: &BmpRoute) -> Option<BgpPdu> {
    let family = route.family;
    let mut nlri = BytesMut::new();
    put_nlri(
        &mut nlri,
        route.path_id,
        LabelField::of(route),
        route.prefix,
    );
    let Some(attr) = &route.attr else {
        // The withdrawn routes field is IPv4 unicast's alone.
        if family == BmpFamily::Ipv4 {
            return message(&nlri, &[], &[]);
        }
        let mut value = BytesMut::new();
        put_family(&mut value, family);
        value.put_slice(&nlri);
        let mut attrs = BytesMut::new();
        put_mp(&mut attrs, AttrType::MpUnreachNlri, &value)?;
        return message(&[], &attrs, &[]);
    };
    match family {
        BmpFamily::Ipv4 => match route.nexthop6 {
            // RFC 8950: the prefix and its IPv6 next hop travel in
            // MP_REACH_NLRI, as they did when the route was learned. The
            // NEXT_HOP beside it, if the row has one, is what the
            // neighbor sent and a receiver ignores.
            Some(nexthop) => reach(family, attr, Nexthop::V6(nexthop), &nlri),
            None => {
                // NEXT_HOP is mandatory beside an IPv4 prefix. A route
                // the router originates has none: it says 0.0.0.0, as
                // the route does in `show bgp`.
                let mut attrs = BytesMut::new();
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
        BmpFamily::Ipv6 => {
            let nexthop = match attr.nexthop {
                Some(BgpNexthop::Ipv6(nexthop)) => nexthop,
                // Originated here: `::`.
                _ => Ipv6Addr::UNSPECIFIED,
            };
            reach(family, attr, Nexthop::V6(nexthop), &nlri)
        }
        // A labeled route keeps the next hop it was learned with in its
        // attributes, whichever family that is of: an IPv4 route may
        // have an IPv6 one (RFC 8950), and an IPv6 route learned over
        // IPv4 has an IPv4-mapped one (RFC 4798). One the router
        // originates has none, and says the unspecified address of its
        // family.
        BmpFamily::LabelV4 => match attr.nexthop {
            Some(BgpNexthop::Ipv6(nexthop)) => reach(family, attr, Nexthop::V6(nexthop), &nlri),
            Some(BgpNexthop::Ipv4(nexthop)) => {
                // In MP_REACH_NLRI, not in a NEXT_HOP beside it (RFC
                // 4760 §3).
                let mut attr = BgpAttr::clone(attr);
                attr.nexthop = None;
                reach(family, &attr, Nexthop::V4(nexthop), &nlri)
            }
            _ => reach(family, attr, Nexthop::V4(Ipv4Addr::UNSPECIFIED), &nlri),
        },
        BmpFamily::LabelV6 => match attr.nexthop {
            Some(BgpNexthop::Ipv6(nexthop)) => reach(family, attr, Nexthop::V6(nexthop), &nlri),
            Some(BgpNexthop::Ipv4(nexthop)) => {
                let mut attr = BgpAttr::clone(attr);
                attr.nexthop = None;
                reach(family, &attr, Nexthop::V6(nexthop.to_ipv6_mapped()), &nlri)
            }
            _ => reach(family, attr, Nexthop::V6(Ipv6Addr::UNSPECIFIED), &nlri),
        },
    }
}

/// The End-of-RIB marker of `family` (RFC 4724 §2): an UPDATE with
/// nothing in it for IPv4 unicast, an empty MP_UNREACH_NLRI for another
/// family.
pub fn end_of_rib(family: BmpFamily) -> Option<BgpPdu> {
    let mut attrs = BytesMut::new();
    if family != BmpFamily::Ipv4 {
        let mut value = BytesMut::new();
        put_family(&mut value, family);
        put_mp(&mut attrs, AttrType::MpUnreachNlri, &value)?;
    }
    message(&[], &attrs, &[])
}

#[cfg(test)]
pub(super) mod tests {
    use std::str::FromStr;
    use std::sync::Arc;

    use std::net::IpAddr;

    use bgp_packet::{
        As4Path, BgpPacket, Direct, MpReachAttr, MpUnreachAttr, Origin, ParseOption, UpdatePacket,
    };

    use super::super::event::BmpPeerId;
    use super::*;

    fn bmp_route(prefix: &str, attr: Option<BgpAttr>, nexthop6: Option<&str>) -> BmpRoute {
        let prefix: IpNet = prefix.parse().unwrap();
        BmpRoute {
            peer: BmpPeerId::LocRib,
            epoch: 1,
            post_policy: false,
            family: match prefix {
                IpNet::V4(_) => BmpFamily::Ipv4,
                IpNet::V6(_) => BmpFamily::Ipv6,
            },
            prefix,
            label: None,
            path_id: None,
            attr: attr.map(Arc::new),
            nexthop6: nexthop6.map(|a| a.parse().unwrap()),
            time: None,
        }
    }

    /// A route of the labeled family of `prefix`, under `label`.
    fn labeled(prefix: &str, attr: Option<BgpAttr>, label: Option<u32>) -> BmpRoute {
        let mut route = bmp_route(prefix, attr, None);
        route.family = match route.prefix {
            IpNet::V4(_) => BmpFamily::LabelV4,
            IpNet::V6(_) => BmpFamily::LabelV6,
        };
        route.label = label.map(|label| Label::new(label, 0, true));
        route
    }

    /// The path attributes of an UPDATE, each its type and its value.
    fn attributes(pdu: &BgpPdu) -> Vec<(u8, Vec<u8>)> {
        let body = &pdu.as_bytes()[usize::from(BGP_HEADER_LEN)..];
        let withdrawn = usize::from(u16::from_be_bytes([body[0], body[1]]));
        let at = 2 + withdrawn;
        let len = usize::from(u16::from_be_bytes([body[at], body[at + 1]]));
        let mut attrs = &body[at + 2..at + 2 + len];
        let mut all = Vec::new();
        while !attrs.is_empty() {
            let (flags, typ) = (attrs[0], attrs[1]);
            let (head, len) = if flags & 0x10 != 0 {
                (4, usize::from(u16::from_be_bytes([attrs[2], attrs[3]])))
            } else {
                (3, usize::from(attrs[2]))
            };
            all.push((typ, attrs[head..head + len].to_vec()));
            attrs = &attrs[head + len..];
        }
        all
    }

    /// The value of the one attribute of type `typ` the UPDATE has.
    fn attribute(pdu: &BgpPdu, typ: u8) -> Vec<u8> {
        let mut found = attributes(pdu).into_iter().filter(|(t, _)| *t == typ);
        let (_, value) = found.next().expect("the attribute is there");
        assert!(found.next().is_none(), "and once");
        value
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
            for family in BmpFamily::ALL {
                option.add_path.insert(family.afi_safi(), both());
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
        // A labeled family: an MP_UNREACH_NLRI that names the family and
        // nothing else.
        let label_v4 = end_of_rib(BmpFamily::LabelV4).unwrap();
        assert_eq!(attributes(&label_v4), [(15, vec![0, 1, 4])]);
        let label_v4 = decode(&label_v4);
        assert!(matches!(
            label_v4.mp_withdraw,
            Some(MpUnreachAttr::Labelv4Eor)
        ));
        let label_v6 = end_of_rib(BmpFamily::LabelV6).unwrap();
        assert_eq!(attributes(&label_v6), [(15, vec![0, 2, 4])]);
        let label_v6 = decode(&label_v6);
        assert!(matches!(
            label_v6.mp_withdraw,
            Some(MpUnreachAttr::Labelv6Eor)
        ));
    }

    /// RFC 8277 §2.2: the label stands between the length, which counts
    /// it, and the prefix, in an MP_REACH_NLRI of SAFI 4 whose next hop
    /// is the route's. There is no NEXT_HOP attribute beside it (RFC
    /// 4760 §3), though the row keeps the next hop where one is read
    /// from.
    #[test]
    fn a_labeled_route_carries_its_label_before_the_prefix() {
        let nexthop = BgpNexthop::Ipv4("192.0.2.1".parse().unwrap());
        let route = labeled("10.1.0.0/16", Some(attr("65001", Some(nexthop))), Some(100));
        let pdu = super::route(&route).unwrap();

        // AFI 1, SAFI 4; a next hop of 4 octets; no SNPA; 24 + 16 bits:
        // label 100 with the bottom-of-stack bit, then 10.1.
        assert_eq!(
            attribute(&pdu, 14),
            [0, 1, 4, 4, 192, 0, 2, 1, 0, 40, 0x00, 0x06, 0x41, 10, 1]
        );
        let types: Vec<u8> = attributes(&pdu).into_iter().map(|(typ, _)| typ).collect();
        assert_eq!(types, [1, 2, 14], "ORIGIN, AS_PATH, MP_REACH_NLRI");

        let update = decode(&pdu);
        assert!(update.ipv4_update.is_empty(), "not in the IPv4 NLRI field");
        let Some(MpReachAttr::Labelv4 { nhop, updates, .. }) = update.mp_update else {
            panic!("MP_REACH_NLRI for IPv4 labeled unicast");
        };
        assert_eq!(nhop, "192.0.2.1".parse::<IpAddr>().unwrap());
        assert_eq!(updates.len(), 1);
        assert_eq!(updates[0].nlri.prefix.to_string(), "10.1.0.0/16");
        assert_eq!(updates[0].label, Label::new(100, 0, true));
        assert_eq!(
            update.bgp_attr.unwrap().aspath.unwrap(),
            As4Path::from_str("65001").unwrap()
        );
    }

    /// The next hop is of the family the route was learned with: an IPv4
    /// labeled route may have an IPv6 one (RFC 8950).
    #[test]
    fn a_labeled_ipv4_route_with_an_ipv6_next_hop_keeps_it() {
        let nexthop = BgpNexthop::Ipv6("2001:db8::1".parse().unwrap());
        let route = labeled("10.1.0.0/16", Some(attr("65001", Some(nexthop))), Some(100));
        let update = decode(&super::route(&route).unwrap());
        let Some(MpReachAttr::Labelv4 { nhop, updates, .. }) = update.mp_update else {
            panic!("MP_REACH_NLRI for IPv4 labeled unicast");
        };
        assert_eq!(nhop, "2001:db8::1".parse::<IpAddr>().unwrap());
        assert_eq!(updates[0].nlri.prefix.to_string(), "10.1.0.0/16");
    }

    /// An IPv6 labeled route: its next hop is 16 octets, and one that
    /// the row holds as an IPv4 address goes as the IPv4-mapped address
    /// it was learned as (RFC 4798).
    #[test]
    fn a_labeled_ipv6_route_has_an_ipv6_next_hop() {
        let nexthop = BgpNexthop::Ipv6("2001:db8::1".parse().unwrap());
        let route = labeled(
            "2001:db8:1::/48",
            Some(attr("65001", Some(nexthop))),
            Some(200),
        );
        let update = decode(&super::route(&route).unwrap());
        let Some(MpReachAttr::Labelv6 { nhop, updates, .. }) = update.mp_update else {
            panic!("MP_REACH_NLRI for IPv6 labeled unicast");
        };
        assert_eq!(nhop, "2001:db8::1".parse::<IpAddr>().unwrap());
        assert_eq!(updates[0].nlri.prefix.to_string(), "2001:db8:1::/48");
        assert_eq!(updates[0].label, Label::new(200, 0, true));

        let nexthop = BgpNexthop::Ipv4("192.0.2.1".parse().unwrap());
        let route = labeled(
            "2001:db8:1::/48",
            Some(attr("65001", Some(nexthop))),
            Some(200),
        );
        let pdu = super::route(&route).unwrap();
        let types: Vec<u8> = attributes(&pdu).into_iter().map(|(typ, _)| typ).collect();
        assert_eq!(types, [1, 2, 14], "no NEXT_HOP beside the MP_REACH_NLRI");
        let Some(MpReachAttr::Labelv6 { nhop, .. }) = decode(&pdu).mp_update else {
            panic!("MP_REACH_NLRI for IPv6 labeled unicast");
        };
        assert_eq!(nhop, "::ffff:192.0.2.1".parse::<IpAddr>().unwrap());
    }

    /// A labeled route the router originates has no next hop: it says
    /// the unspecified address of its family. One whose path has no
    /// label on record goes under implicit null, as the router sends it.
    #[test]
    fn a_labeled_route_originated_here_says_next_hop_zero() {
        let route = labeled("10.2.0.0/16", Some(attr("", None)), Some(3));
        let Some(MpReachAttr::Labelv4 { nhop, updates, .. }) =
            decode(&super::route(&route).unwrap()).mp_update
        else {
            panic!("MP_REACH_NLRI for IPv4 labeled unicast");
        };
        assert_eq!(nhop, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        assert_eq!(updates[0].label, Label::new(3, 0, true));

        let route = labeled("2001:db8:2::/48", Some(attr("", None)), None);
        let Some(MpReachAttr::Labelv6 { nhop, updates, .. }) =
            decode(&super::route(&route).unwrap()).mp_update
        else {
            panic!("MP_REACH_NLRI for IPv6 labeled unicast");
        };
        assert_eq!(nhop, IpAddr::V6(Ipv6Addr::UNSPECIFIED));
        assert_eq!(updates[0].label, Label::new(3, 0, true), "implicit null");
    }

    /// RFC 8277 §2.4: a labeled route is withdrawn in MP_UNREACH_NLRI —
    /// IPv4 too, the withdrawn routes field is unicast's — with 0x800000
    /// where its label was, whatever the label was.
    #[test]
    fn a_labeled_withdraw_names_no_label() {
        let pdu = super::route(&labeled("10.1.0.0/16", None, Some(100))).unwrap();
        assert_eq!(
            attributes(&pdu),
            [(15, vec![0, 1, 4, 40, 0x80, 0x00, 0x00, 10, 1])]
        );
        let update = decode(&pdu);
        assert!(update.ipv4_withdraw.is_empty());
        let Some(MpUnreachAttr::Labelv4(withdrawn)) = update.mp_withdraw else {
            panic!("MP_UNREACH_NLRI for IPv4 labeled unicast");
        };
        assert_eq!(withdrawn.len(), 1);
        assert_eq!(withdrawn[0].nlri.prefix.to_string(), "10.1.0.0/16");

        let pdu = super::route(&labeled("2001:db8:1::/48", None, None)).unwrap();
        assert_eq!(
            attributes(&pdu),
            [(
                15,
                vec![
                    0, 2, 4, 72, 0x80, 0x00, 0x00, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01
                ]
            )]
        );
        let Some(MpUnreachAttr::Labelv6(withdrawn)) = decode(&pdu).mp_withdraw else {
            panic!("MP_UNREACH_NLRI for IPv6 labeled unicast");
        };
        assert_eq!(withdrawn[0].nlri.prefix.to_string(), "2001:db8:1::/48");
    }

    /// The path identifier of a labeled route comes first, before the
    /// length (RFC 7911 §3), announced or withdrawn.
    #[test]
    fn a_labeled_route_of_a_neighbor_that_sends_path_identifiers_has_one() {
        let nexthop = BgpNexthop::Ipv4("192.0.2.1".parse().unwrap());
        for id in [0, 7, u32::MAX] {
            let route = labeled(
                "10.1.0.0/16",
                Some(attr("65001", Some(nexthop.clone()))),
                Some(100),
            );
            let update = decode_add_path(&super::route(&with_path_id(route, id)).unwrap());
            let Some(MpReachAttr::Labelv4 { updates, .. }) = update.mp_update else {
                panic!("MP_REACH_NLRI for IPv4 labeled unicast");
            };
            assert_eq!((updates.len(), updates[0].nlri.id), (1, id));
            assert_eq!(updates[0].nlri.prefix.to_string(), "10.1.0.0/16");
            assert_eq!(updates[0].label, Label::new(100, 0, true));

            let route = with_path_id(labeled("2001:db8:1::/48", None, None), id);
            let update = decode_add_path(&super::route(&route).unwrap());
            let Some(MpUnreachAttr::Labelv6(withdrawn)) = update.mp_withdraw else {
                panic!("MP_UNREACH_NLRI for IPv6 labeled unicast");
            };
            assert_eq!((withdrawn.len(), withdrawn[0].nlri.id), (1, id));
            assert_eq!(withdrawn[0].nlri.prefix.to_string(), "2001:db8:1::/48");
        }
    }

    /// A prefix of any length follows its label whole.
    #[test]
    fn a_labeled_prefix_is_as_many_octets_as_its_length_covers() {
        for prefix in ["0.0.0.0/0", "10.128.0.0/9", "192.0.2.1/32"] {
            let update = decode(&super::route(&labeled(prefix, None, None)).unwrap());
            let Some(MpUnreachAttr::Labelv4(withdrawn)) = update.mp_withdraw else {
                panic!("MP_UNREACH_NLRI for IPv4 labeled unicast");
            };
            assert_eq!(withdrawn[0].nlri.prefix.to_string(), prefix);
        }
        for prefix in ["::/0", "2001:db8::/33", "2001:db8::1/128"] {
            let update = decode(&super::route(&labeled(prefix, None, None)).unwrap());
            let Some(MpUnreachAttr::Labelv6(withdrawn)) = update.mp_withdraw else {
                panic!("MP_UNREACH_NLRI for IPv6 labeled unicast");
            };
            assert_eq!(withdrawn[0].nlri.prefix.to_string(), prefix);
        }
    }
}
