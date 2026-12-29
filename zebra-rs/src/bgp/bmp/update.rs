//! The UPDATE inside a Route Monitoring message.
//!
//! It is made from a row of the RIB, never copied from what a neighbor
//! sent (RFC 7854 §5), and one way whatever the row is of: 4-octet AS
//! numbers (RFC 7854 §4.2 lets the router choose, and a station then needs
//! no AS4_PATH) and one route.
//!
//! The message is put together here, not by the encoders the sessions
//! use, for the sake of the path identifier. A station reads an UPDATE
//! as the OPENs of the Peer Up say, so the route of a neighbor that sends
//! path identifiers (ADD-PATH, RFC 7911) has one, whatever its value;
//! those encoders write one when it is not zero, which is right for the
//! identifiers the router hands out itself and wrong for a neighbor's.
//! An EVPN route, a MUP route, a flow specification and a Link-State
//! object are the NLRI the codec does write
//! ([`EvpnRoute::nlri_emit`](bgp_packet::EvpnRoute::nlri_emit),
//! [`MupRoute::nlri_emit`](bgp_packet::MupRoute::nlri_emit),
//! [`FlowspecNlri::nlri_emit`](bgp_packet::FlowspecNlri::nlri_emit),
//! [`bgpls_nlri_emit`]): each comes here without an identifier, and the
//! identifier is put in front of it as for every other family.

use std::borrow::Cow;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use bgp_packet::{
    AfiSafi, AttrFlags, AttrType, BGP_HEADER_LEN, BgpAttr, BgpNexthop, BgpType, FlowspecNlri,
    Label, RouteDistinguisher, bgpls_nlri_emit, nlri_psize,
};
use bmp_packet::BgpPdu;
use bytes::{BufMut, BytesMut};
use ipnet::IpNet;

use super::config::BmpFamily;
use super::event::{BmpNlri, BmpRoute, rd_octets};

/// What the label field of a route that is withdrawn says: it names no
/// label (RFC 8277 §2.4).
const WITHDRAWN_LABEL: [u8; 3] = [0x80, 0x00, 0x00];

/// The label a labeled-unicast route goes under when its path has none
/// on record: implicit null, as the router sends such a path itself.
const IMPLICIT_NULL: Label = Label {
    label: 3,
    exp: 0,
    bos: true,
};

/// The same for a VPN route: label zero, which is what the router sends
/// for a path that has none — one that goes over SRv6 says where to in
/// an attribute, not in a label.
const NO_LABEL: Label = Label {
    label: 0,
    exp: 0,
    bos: true,
};

/// What stands in the label field of a route of a family that has one.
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
    /// Of a route of `family` whose path has `label` on record:
    /// `announced`, or withdrawn.
    fn of(family: BmpFamily, label: Option<Label>, announced: bool) -> Self {
        let unlabeled = match family.is_vpn() {
            true => NO_LABEL,
            false => IMPLICIT_NULL,
        };
        match (family.is_labeled(), announced) {
            (false, _) => LabelField::None,
            (true, true) => LabelField::Bound(label.unwrap_or(unlabeled)),
            (true, false) => LabelField::Withdrawn,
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
/// length, the label of a route that has one (RFC 8277 §2.2), the route
/// distinguisher of a VPN route (RFC 4364 §4.3.4) — the length counts
/// both — and the octets of the prefix its length covers.
fn put_nlri(
    buf: &mut BytesMut,
    path_id: Option<u32>,
    label: LabelField,
    rd: Option<RouteDistinguisher>,
    prefix: IpNet,
) {
    if let Some(id) = path_id {
        buf.put_u32(id);
    }
    let len = prefix.prefix_len();
    let label = label.octets();
    buf.put_u8(len + label.map_or(0, |_| 24) + rd.map_or(0, |_| 64));
    if let Some(label) = label {
        buf.put_slice(&label);
    }
    if let Some(rd) = rd {
        buf.put_slice(&rd_octets(rd));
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
    /// A global IPv6 address and the link-local one of the same
    /// interface behind it: 32 octets (RFC 8950 §3).
    V6Both(Ipv6Addr, Ipv6Addr),
    /// Of a family whose routes have none: a length of zero, and
    /// nothing after it (RFC 8955 §4).
    None,
}

/// The value of an MP_REACH_NLRI of `family`: the next hop, no SNPA, one
/// NLRI. The next hop of a VPN route is a VPN address too: it has a
/// route distinguisher in front, which is zero (RFC 4364 §4.3.2).
fn mp_reach(family: BmpFamily, nexthop: Nexthop, nlri: &[u8]) -> BytesMut {
    let mut value = BytesMut::new();
    put_family(&mut value, family);
    let rd: &[u8] = match family.is_vpn() {
        true => &[0; 8],
        false => &[],
    };
    match nexthop {
        Nexthop::V4(nexthop) => {
            value.put_u8(rd.len() as u8 + 4);
            value.put_slice(rd);
            value.put_slice(&nexthop.octets());
        }
        Nexthop::V6(nexthop) => {
            value.put_u8(rd.len() as u8 + 16);
            value.put_slice(rd);
            value.put_slice(&nexthop.octets());
        }
        Nexthop::V6Both(global, link_local) => {
            value.put_u8(32);
            value.put_slice(&global.octets());
            value.put_slice(&link_local.octets());
        }
        Nexthop::None => value.put_u8(0),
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

/// `attr`, to go beside an MP_REACH_NLRI: without a NEXT_HOP of its own
/// (RFC 4760 §3), which is what an IPv4 next hop in the attributes
/// would be written as.
fn beside_mp_reach(attr: &BgpAttr) -> Cow<'_, BgpAttr> {
    match attr.nexthop {
        Some(BgpNexthop::Ipv4(_)) => {
            let mut attr = attr.clone();
            attr.nexthop = None;
            Cow::Owned(attr)
        }
        _ => Cow::Borrowed(attr),
    }
}

/// The next hop of a VPN route: the one its row keeps, or — a row may
/// have it there instead — the one in its attributes.
fn vpn_nexthop(route: &BmpRoute, attr: &BgpAttr) -> Option<IpAddr> {
    route.nexthop.or(match &attr.nexthop {
        Some(BgpNexthop::Vpnv4(nexthop)) => Some(nexthop.nhop),
        Some(BgpNexthop::Vpnv6(nexthop)) => Some(IpAddr::V6(nexthop.nhop)),
        Some(BgpNexthop::Ipv4(nexthop)) => Some(IpAddr::V4(*nexthop)),
        Some(BgpNexthop::Ipv6(nexthop)) => Some(IpAddr::V6(*nexthop)),
        _ => None,
    })
}

/// The UPDATE that announces or withdraws `route`. `None` when it has
/// no encoding: attributes too long for any BGP message.
pub fn route(route: &BmpRoute) -> Option<BgpPdu> {
    let family = route.family;
    let mut nlri = BytesMut::new();
    let mut evpn_attr = None;
    match &route.nlri {
        BmpNlri::Prefix { rd, prefix, label } => put_nlri(
            &mut nlri,
            route.path_id,
            LabelField::of(family, *label, route.attr.is_some()),
            rd.filter(|_| family.is_vpn()),
            *prefix,
        ),
        // The path identifier of a neighbor that sends them, then the
        // route as the codec writes it (RFC 7432 §7: route type, length,
        // and what the type says).
        BmpNlri::Evpn(evpn) => {
            if let Some(id) = route.path_id {
                nlri.put_u32(id);
            }
            if let Some(attr) = &route.attr {
                evpn_attr = Some(attr.emit_evpn_announcement(evpn, &mut nlri));
            } else {
                evpn.nlri_emit(&mut nlri);
            }
        }
        // The same for a MUP route (draft-ietf-bess-mup-safi §3.1:
        // architecture type, route type, length, and what the type
        // says).
        BmpNlri::Mup(mup) => {
            if let Some(id) = route.path_id {
                nlri.put_u32(id);
            }
            mup.nlri_emit(&mut nlri);
        }
        // A flow specification (RFC 8955 §4.1: length, and the
        // components). The codec writes an identifier that is not zero
        // in front of one itself, so it is given none: the one a
        // neighbor sent is `path_id`, and is written above.
        BmpNlri::Flowspec(flow) => {
            if let Some(id) = route.path_id {
                nlri.put_u32(id);
            }
            match flow.id {
                0 => flow.nlri_emit(&mut nlri),
                _ => FlowspecNlri {
                    id: 0,
                    ..flow.clone()
                }
                .nlri_emit(&mut nlri),
            }
        }
        // A Link-State object (RFC 9552 §5.2: NLRI type, length, and
        // what describes the object).
        BmpNlri::LinkState(object) => {
            if let Some(id) = route.path_id {
                nlri.put_u32(id);
            }
            bgpls_nlri_emit(&mut nlri, object);
        }
    }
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
        BmpFamily::Ipv4 => match route.nexthop {
            // RFC 8950: the prefix and its IPv6 next hop travel in
            // MP_REACH_NLRI, as they did when the route was learned —
            // or as they do when it is sent, which may be with the
            // link-local address too. A NEXT_HOP beside it is reported
            // if the neighbor sent one. The router sends none, though
            // the row of its Adj-RIB-Out has an address there.
            Some(IpAddr::V6(nexthop)) => {
                let nexthop = match route.link_local {
                    Some(link_local) => Nexthop::V6Both(nexthop, link_local),
                    None => Nexthop::V6(nexthop),
                };
                let attr = if route.out {
                    beside_mp_reach(attr)
                } else {
                    Cow::Borrowed(&**attr)
                };
                reach(family, &attr, nexthop, &nlri)
            }
            _ => {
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
        // A VPN-IPv4 route has an IPv4 next hop (RFC 4364), or an IPv6
        // one (RFC 8950) — the address of a PE that is reached over
        // IPv6, as with SRv6. One the row has no next hop for says the
        // unspecified address.
        BmpFamily::VpnV4 => {
            let nexthop = match vpn_nexthop(route, attr) {
                Some(IpAddr::V4(nexthop)) => Nexthop::V4(nexthop),
                Some(IpAddr::V6(nexthop)) => Nexthop::V6(nexthop),
                None => Nexthop::V4(Ipv4Addr::UNSPECIFIED),
            };
            reach(family, &beside_mp_reach(attr), nexthop, &nlri)
        }
        // A VPN-IPv6 route has an IPv6 one, and that of a PE reached
        // over IPv4 is written IPv4-mapped (RFC 4659 §3.2.1.2).
        BmpFamily::VpnV6 => {
            let nexthop = match vpn_nexthop(route, attr) {
                Some(IpAddr::V6(nexthop)) => nexthop,
                Some(IpAddr::V4(nexthop)) => nexthop.to_ipv6_mapped(),
                None => Ipv6Addr::UNSPECIFIED,
            };
            reach(family, &beside_mp_reach(attr), Nexthop::V6(nexthop), &nlri)
        }
        // An EVPN route keeps its next hop in its attributes: the
        // address of the PE, IPv4 or IPv6, with nothing in front of it
        // (RFC 7432 §11). One the row has none for says 0.0.0.0.
        BmpFamily::Evpn => {
            let nexthop = match attr.nexthop {
                Some(BgpNexthop::Evpn(IpAddr::V4(nexthop))) => Nexthop::V4(nexthop),
                Some(BgpNexthop::Evpn(IpAddr::V6(nexthop))) => Nexthop::V6(nexthop),
                _ => Nexthop::V4(Ipv4Addr::UNSPECIFIED),
            };
            let attr = evpn_attr.as_deref().unwrap_or(attr);
            reach(family, &beside_mp_reach(attr), nexthop, &nlri)
        }
        // A MUP route keeps its next hop in its attributes too, as an
        // IPv4 or an IPv6 address with nothing in front of it, and of
        // either family whichever the route is of: an IPv4 MUP route
        // that goes over SRv6 has an IPv6 one. One the row has none for
        // — a route the router originates may be such — says the
        // unspecified address of the route's family.
        BmpFamily::MupV4 | BmpFamily::MupV6 => {
            let nexthop = match attr.nexthop {
                Some(BgpNexthop::Ipv4(nexthop)) => Nexthop::V4(nexthop),
                Some(BgpNexthop::Ipv6(nexthop)) => Nexthop::V6(nexthop),
                _ if family == BmpFamily::MupV6 => Nexthop::V6(Ipv6Addr::UNSPECIFIED),
                _ => Nexthop::V4(Ipv4Addr::UNSPECIFIED),
            };
            reach(family, &beside_mp_reach(attr), nexthop, &nlri)
        }
        // A flow specification has no next hop (RFC 8955 §4): what is
        // done with the traffic is in the extended communities, which
        // are among the attributes.
        BmpFamily::FlowspecV4 | BmpFamily::FlowspecV6 => {
            reach(family, &beside_mp_reach(attr), Nexthop::None, &nlri)
        }
        // A Link-State route keeps the next hop it was learned with in
        // its attributes, IPv4 or IPv6 (RFC 9552 §5.5). An object the
        // router originates has none, and says 0.0.0.0.
        BmpFamily::LinkState => {
            let nexthop = match attr.nexthop {
                Some(BgpNexthop::Ipv4(nexthop)) => Nexthop::V4(nexthop),
                Some(BgpNexthop::Ipv6(nexthop)) => Nexthop::V6(nexthop),
                _ => Nexthop::V4(Ipv4Addr::UNSPECIFIED),
            };
            reach(family, &beside_mp_reach(attr), nexthop, &nlri)
        }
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
        Afi, As4Path, BgpLsAttr, BgpLsNlri, BgpPacket, Direct, EvpnMac, EvpnRoute,
        FlowspecComponent, FlowspecOp, FlowspecPrefix, LsNodeDescSub, LsNodeDescriptor, LsNodeNlri,
        LsProtocolId, MpReachAttr, MpUnreachAttr, MupPrefix, MupSt1Fields, Origin, ParseOption,
        UpdatePacket,
    };

    use super::super::event::BmpPeerId;
    use super::*;

    fn bmp_route(prefix: &str, attr: Option<BgpAttr>, nexthop6: Option<&str>) -> BmpRoute {
        let prefix: IpNet = prefix.parse().unwrap();
        BmpRoute {
            peer: BmpPeerId::LocRib,
            epoch: 1,
            post_policy: false,
            out: false,
            family: match prefix {
                IpNet::V4(_) => BmpFamily::Ipv4,
                IpNet::V6(_) => BmpFamily::Ipv6,
            },
            nlri: BmpNlri::Prefix {
                rd: None,
                prefix,
                label: None,
            },
            path_id: None,
            attr: attr.map(Arc::new),
            nexthop: nexthop6.map(|a| IpAddr::V6(a.parse().unwrap())),
            link_local: None,
            time: None,
        }
    }

    /// A route of the labeled family of `prefix`, under `label`.
    fn labeled(prefix: &str, attr: Option<BgpAttr>, label: Option<u32>) -> BmpRoute {
        let mut route = bmp_route(prefix, attr, None);
        route.family = match route.nlri.prefix() {
            IpNet::V4(_) => BmpFamily::LabelV4,
            IpNet::V6(_) => BmpFamily::LabelV6,
        };
        route
            .nlri
            .set_label(label.map(|label| Label::new(label, 0, true)));
        route
    }

    /// The distinguisher the VPN routes here are under, 65000:1, as it
    /// is on the wire: type 0, a 2-octet AS, a 4-octet number.
    const RD: [u8; 8] = [0, 0, 0xfd, 0xe8, 0, 0, 0, 1];

    /// A route of the VPN family of `prefix` under 65000:1, with
    /// `label` and by way of `nexthop`, each as its row has it.
    fn vpn(
        prefix: &str,
        attr: Option<BgpAttr>,
        label: Option<u32>,
        nexthop: Option<&str>,
    ) -> BmpRoute {
        let mut route = bmp_route(prefix, attr, None);
        route.family = match route.nlri.prefix() {
            IpNet::V4(_) => BmpFamily::VpnV4,
            IpNet::V6(_) => BmpFamily::VpnV6,
        };
        route.nlri.set_rd(Some("65000:1".parse().unwrap()));
        route
            .nlri
            .set_label(label.map(|label| Label::new(label, 0, true)));
        route.nexthop = nexthop.map(|nexthop| nexthop.parse().unwrap());
        route
    }

    /// `parts` one after the other.
    fn octets(parts: &[&[u8]]) -> Vec<u8> {
        parts.concat()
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

    /// The router sends no NEXT_HOP beside the IPv6 next hop, though the
    /// row of its Adj-RIB-Out has one. A neighbor may, and it is reported.
    #[test]
    fn a_next_hop_beside_an_ipv6_one_is_reported_if_the_neighbor_sent_it() {
        let nexthop = BgpNexthop::Ipv4("192.0.2.1".parse().unwrap());
        let attr = attr("65001", Some(nexthop));
        let mut route = bmp_route("10.3.0.0/16", Some(attr), Some("fe80::1"));
        for (out, expected) in [(false, vec![1, 2, 3, 14]), (true, vec![1, 2, 14])] {
            route.out = out;
            let pdu = super::route(&route).unwrap();
            let types: Vec<u8> = attributes(&pdu).into_iter().map(|(typ, _)| typ).collect();
            assert_eq!(types, expected, "out: {out}");
        }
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
        // And a VPN family.
        let vpnv4 = end_of_rib(BmpFamily::VpnV4).unwrap();
        assert_eq!(attributes(&vpnv4), [(15, vec![0, 1, 128])]);
        assert!(matches!(
            decode(&vpnv4).mp_withdraw,
            Some(MpUnreachAttr::Vpnv4Eor)
        ));
        let vpnv6 = end_of_rib(BmpFamily::VpnV6).unwrap();
        assert_eq!(attributes(&vpnv6), [(15, vec![0, 2, 128])]);
        assert!(matches!(
            decode(&vpnv6).mp_withdraw,
            Some(MpUnreachAttr::Vpnv6Eor)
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

    /// RFC 4364 §4.3.4: a VPN-IPv4 route is its label, its route
    /// distinguisher and its prefix, behind a length that counts all
    /// three, in an MP_REACH_NLRI of SAFI 128. The next hop is a
    /// VPN-IPv4 address too, with a distinguisher of zero (§4.3.2), and
    /// it is the one the row keeps: the attributes of a VPN route have
    /// none.
    #[test]
    fn a_vpn_route_carries_its_label_and_its_distinguisher_before_the_prefix() {
        let route = vpn(
            "10.1.0.0/16",
            Some(attr("65001", None)),
            Some(100),
            Some("192.0.2.1"),
        );
        let pdu = super::route(&route).unwrap();

        // AFI 1, SAFI 128; a next hop of 8 + 4 octets; no SNPA; 24 + 64 +
        // 16 bits: label 100 with the bottom-of-stack bit, 65000:1, 10.1.
        assert_eq!(
            attribute(&pdu, 14),
            octets(&[
                &[0, 1, 128, 12],
                &[0; 8],
                &[192, 0, 2, 1, 0, 104, 0x00, 0x06, 0x41],
                &RD,
                &[10, 1],
            ])
        );
        let types: Vec<u8> = attributes(&pdu).into_iter().map(|(typ, _)| typ).collect();
        assert_eq!(types, [1, 2, 14], "ORIGIN, AS_PATH, MP_REACH_NLRI");

        let update = decode(&pdu);
        assert!(update.ipv4_update.is_empty(), "not in the IPv4 NLRI field");
        let Some(MpReachAttr::Vpnv4(reach)) = update.mp_update else {
            panic!("MP_REACH_NLRI for VPN-IPv4");
        };
        assert_eq!(reach.nhop.rd, RouteDistinguisher::default());
        assert_eq!(reach.nhop.nhop, "192.0.2.1".parse::<IpAddr>().unwrap());
        assert_eq!(reach.updates.len(), 1);
        assert_eq!(reach.updates[0].rd.to_string(), "65000:1");
        assert_eq!(reach.updates[0].nlri.prefix.to_string(), "10.1.0.0/16");
        assert_eq!(reach.updates[0].label, Label::new(100, 0, true));
        assert_eq!(
            update.bgp_attr.unwrap().aspath.unwrap(),
            As4Path::from_str("65001").unwrap()
        );
    }

    /// A row that has its next hop in its attributes and none beside
    /// them is reported with that one — in the MP_REACH_NLRI, and not
    /// in a NEXT_HOP beside it (RFC 4760 §3). The one beside the
    /// attributes is the route's when there are both.
    #[test]
    fn a_vpn_route_takes_the_next_hop_its_row_has() {
        let in_attr = BgpNexthop::Ipv4("192.0.2.9".parse().unwrap());
        let route = vpn(
            "10.1.0.0/16",
            Some(attr("65001", Some(in_attr.clone()))),
            Some(100),
            None,
        );
        let pdu = super::route(&route).unwrap();
        let types: Vec<u8> = attributes(&pdu).into_iter().map(|(typ, _)| typ).collect();
        assert_eq!(types, [1, 2, 14], "no NEXT_HOP beside the MP_REACH_NLRI");
        let Some(MpReachAttr::Vpnv4(reach)) = decode(&pdu).mp_update else {
            panic!("MP_REACH_NLRI for VPN-IPv4");
        };
        assert_eq!(reach.nhop.nhop, "192.0.2.9".parse::<IpAddr>().unwrap());

        let route = vpn(
            "10.1.0.0/16",
            Some(attr("65001", Some(in_attr))),
            Some(100),
            Some("192.0.2.1"),
        );
        let pdu = super::route(&route).unwrap();
        let types: Vec<u8> = attributes(&pdu).into_iter().map(|(typ, _)| typ).collect();
        assert_eq!(types, [1, 2, 14]);
        let Some(MpReachAttr::Vpnv4(reach)) = decode(&pdu).mp_update else {
            panic!("MP_REACH_NLRI for VPN-IPv4");
        };
        assert_eq!(reach.nhop.nhop, "192.0.2.1".parse::<IpAddr>().unwrap());

        // An IPv6 one in the attributes, as a VPN-IPv6 row has a copy
        // of its own there.
        let in_attr = BgpNexthop::Ipv6("2001:db8::9".parse().unwrap());
        let route = vpn(
            "2001:db8:1::/48",
            Some(attr("65001", Some(in_attr))),
            Some(300),
            None,
        );
        let Some(MpReachAttr::Vpnv6(reach)) = decode(&super::route(&route).unwrap()).mp_update
        else {
            panic!("MP_REACH_NLRI for VPN-IPv6");
        };
        assert_eq!(reach.nhop.nhop, "2001:db8::9".parse::<Ipv6Addr>().unwrap());
    }

    /// RFC 8950 §3: a VPN-IPv4 route may have an IPv6 next hop — that of
    /// a PE reached over IPv6, as with SRv6 — and then the next hop is
    /// 8 + 16 octets.
    #[test]
    fn a_vpn_ipv4_route_with_an_ipv6_next_hop_keeps_it() {
        let route = vpn(
            "10.1.0.0/16",
            Some(attr("65001", None)),
            Some(100),
            Some("2001:db8::1"),
        );
        let pdu = super::route(&route).unwrap();
        let nexthop: Ipv6Addr = "2001:db8::1".parse().unwrap();
        assert_eq!(
            attribute(&pdu, 14),
            octets(&[
                &[0, 1, 128, 24],
                &[0; 8],
                &nexthop.octets(),
                &[0, 104, 0x00, 0x06, 0x41],
                &RD,
                &[10, 1],
            ])
        );
        let Some(MpReachAttr::Vpnv4(reach)) = decode(&pdu).mp_update else {
            panic!("MP_REACH_NLRI for VPN-IPv4");
        };
        assert_eq!(reach.nhop.nhop, IpAddr::V6(nexthop));
        assert_eq!(reach.updates[0].nlri.prefix.to_string(), "10.1.0.0/16");
    }

    /// RFC 4659 §3.2.1: a VPN-IPv6 route has a next hop of 8 + 16
    /// octets, and that of a PE reached over IPv4 is the IPv4-mapped
    /// address. The copy of the next hop a VPN-IPv6 row has in its
    /// attributes is not written as an attribute.
    /// A row may keep the next hop of a VPN route in its attributes
    /// alone, as the VPN address it is on the wire: it is read there.
    /// An IPv4 one among the attributes of a VPN-IPv6 route goes in
    /// the MP_REACH_NLRI, IPv4-mapped, and not in a NEXT_HOP beside it.
    #[test]
    fn a_vpn_route_without_a_next_hop_of_its_own_takes_the_one_in_its_attributes() {
        let in_attr = BgpNexthop::Vpnv4(bgp_packet::Vpnv4Nexthop {
            rd: RouteDistinguisher::default(),
            nhop: "192.0.2.9".parse().unwrap(),
        });
        let route = vpn(
            "10.1.0.0/16",
            Some(attr("65001", Some(in_attr))),
            Some(100),
            None,
        );
        let pdu = super::route(&route).unwrap();
        let types: Vec<u8> = attributes(&pdu).into_iter().map(|(typ, _)| typ).collect();
        assert_eq!(types, [1, 2, 14]);
        let Some(MpReachAttr::Vpnv4(reach)) = decode(&pdu).mp_update else {
            panic!("MP_REACH_NLRI for VPN-IPv4");
        };
        assert_eq!(reach.nhop.nhop, "192.0.2.9".parse::<IpAddr>().unwrap());

        let in_attr = BgpNexthop::Vpnv6(bgp_packet::Vpnv6Nexthop {
            rd: RouteDistinguisher::default(),
            nhop: "2001:db8::9".parse().unwrap(),
        });
        let route = vpn(
            "2001:db8:1::/48",
            Some(attr("65001", Some(in_attr))),
            Some(300),
            None,
        );
        let pdu = super::route(&route).unwrap();
        let types: Vec<u8> = attributes(&pdu).into_iter().map(|(typ, _)| typ).collect();
        assert_eq!(types, [1, 2, 14]);
        let Some(MpReachAttr::Vpnv6(reach)) = decode(&pdu).mp_update else {
            panic!("MP_REACH_NLRI for VPN-IPv6");
        };
        assert_eq!(reach.nhop.nhop, "2001:db8::9".parse::<Ipv6Addr>().unwrap());

        let in_attr = BgpNexthop::Ipv4("192.0.2.9".parse().unwrap());
        let route = vpn(
            "2001:db8:1::/48",
            Some(attr("65001", Some(in_attr))),
            Some(300),
            None,
        );
        let pdu = super::route(&route).unwrap();
        let types: Vec<u8> = attributes(&pdu).into_iter().map(|(typ, _)| typ).collect();
        assert_eq!(types, [1, 2, 14], "no NEXT_HOP beside the MP_REACH_NLRI");
        let Some(MpReachAttr::Vpnv6(reach)) = decode(&pdu).mp_update else {
            panic!("MP_REACH_NLRI for VPN-IPv6");
        };
        assert_eq!(
            reach.nhop.nhop,
            "::ffff:192.0.2.9".parse::<Ipv6Addr>().unwrap()
        );
    }

    #[test]
    fn a_vpn_ipv6_route_has_an_ipv6_next_hop() {
        let nexthop: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let copy = BgpNexthop::Vpnv6(bgp_packet::Vpnv6Nexthop {
            rd: RouteDistinguisher::default(),
            nhop: nexthop,
        });
        let route = vpn(
            "2001:db8:1::/48",
            Some(attr("65001", Some(copy))),
            Some(300),
            Some("2001:db8::1"),
        );
        let pdu = super::route(&route).unwrap();
        // AFI 2, SAFI 128; 24 + 64 + 48 bits: label 300, 65000:1, the
        // six octets the length covers.
        assert_eq!(
            attribute(&pdu, 14),
            octets(&[
                &[0, 2, 128, 24],
                &[0; 8],
                &nexthop.octets(),
                &[0, 136, 0x00, 0x12, 0xc1],
                &RD,
                &[0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01],
            ])
        );
        let types: Vec<u8> = attributes(&pdu).into_iter().map(|(typ, _)| typ).collect();
        assert_eq!(types, [1, 2, 14]);
        let Some(MpReachAttr::Vpnv6(reach)) = decode(&pdu).mp_update else {
            panic!("MP_REACH_NLRI for VPN-IPv6");
        };
        assert_eq!(reach.nhop.rd, RouteDistinguisher::default());
        assert_eq!(reach.nhop.nhop, nexthop);
        assert_eq!(reach.updates[0].rd.to_string(), "65000:1");
        assert_eq!(reach.updates[0].nlri.prefix.to_string(), "2001:db8:1::/48");
        assert_eq!(reach.updates[0].label, Label::new(300, 0, true));

        let route = vpn(
            "2001:db8:1::/48",
            Some(attr("65001", None)),
            Some(300),
            Some("192.0.2.1"),
        );
        let Some(MpReachAttr::Vpnv6(reach)) = decode(&super::route(&route).unwrap()).mp_update
        else {
            panic!("MP_REACH_NLRI for VPN-IPv6");
        };
        assert_eq!(
            reach.nhop.nhop,
            "::ffff:192.0.2.1".parse::<Ipv6Addr>().unwrap()
        );
    }

    /// A VPN route whose path has no label on record — one a VRF that
    /// is reached over SRv6 exports — goes under label zero, which is
    /// what the router sends for it, and one that has no next hop
    /// anywhere says the unspecified address of its family.
    #[test]
    fn a_vpn_route_without_a_label_or_a_next_hop_says_zero() {
        let route = vpn("10.1.0.0/16", Some(attr("", None)), None, None);
        let Some(MpReachAttr::Vpnv4(reach)) = decode(&super::route(&route).unwrap()).mp_update
        else {
            panic!("MP_REACH_NLRI for VPN-IPv4");
        };
        assert_eq!(reach.nhop.nhop, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        assert_eq!(reach.updates[0].label, Label::new(0, 0, true));

        let route = vpn("2001:db8:1::/48", Some(attr("", None)), None, None);
        let Some(MpReachAttr::Vpnv6(reach)) = decode(&super::route(&route).unwrap()).mp_update
        else {
            panic!("MP_REACH_NLRI for VPN-IPv6");
        };
        assert_eq!(reach.nhop.nhop, Ipv6Addr::UNSPECIFIED);
        assert_eq!(reach.updates[0].label, Label::new(0, 0, true));
    }

    /// A route distinguisher is of a VPN route: one that a route of
    /// another family should come with is not written.
    #[test]
    fn a_distinguisher_is_written_for_a_vpn_route_alone() {
        let nexthop = BgpNexthop::Ipv4("192.0.2.1".parse().unwrap());
        let mut route = labeled("10.1.0.0/16", Some(attr("65001", Some(nexthop))), Some(100));
        route.nlri.set_rd(Some("65000:1".parse().unwrap()));
        assert_eq!(
            attribute(&super::route(&route).unwrap(), 14),
            [0, 1, 4, 4, 192, 0, 2, 1, 0, 40, 0x00, 0x06, 0x41, 10, 1]
        );
    }

    /// RFC 8277 §2.4 for SAFI 128: a VPN route is withdrawn in
    /// MP_UNREACH_NLRI with 0x800000 where its label was, whatever the
    /// label was, and with its distinguisher, which is what says which
    /// route goes.
    #[test]
    fn a_vpn_withdraw_names_no_label_and_keeps_its_distinguisher() {
        let pdu = super::route(&vpn("10.1.0.0/16", None, Some(100), None)).unwrap();
        assert_eq!(
            attributes(&pdu),
            [(
                15,
                octets(&[&[0, 1, 128, 104, 0x80, 0x00, 0x00], &RD, &[10, 1]])
            )]
        );
        let update = decode(&pdu);
        assert!(update.ipv4_withdraw.is_empty());
        let Some(MpUnreachAttr::Vpnv4(withdrawn)) = update.mp_withdraw else {
            panic!("MP_UNREACH_NLRI for VPN-IPv4");
        };
        assert_eq!(withdrawn.len(), 1);
        assert_eq!(withdrawn[0].rd.to_string(), "65000:1");
        assert_eq!(withdrawn[0].nlri.prefix.to_string(), "10.1.0.0/16");

        let pdu = super::route(&vpn("2001:db8:1::/48", None, None, None)).unwrap();
        assert_eq!(
            attributes(&pdu),
            [(
                15,
                octets(&[
                    &[0, 2, 128, 136, 0x80, 0x00, 0x00],
                    &RD,
                    &[0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01],
                ])
            )]
        );
        let Some(MpUnreachAttr::Vpnv6(withdrawn)) = decode(&pdu).mp_withdraw else {
            panic!("MP_UNREACH_NLRI for VPN-IPv6");
        };
        assert_eq!(withdrawn[0].rd.to_string(), "65000:1");
        assert_eq!(withdrawn[0].nlri.prefix.to_string(), "2001:db8:1::/48");
    }

    /// The distinguisher is written as it is, whatever its type: the
    /// type first, then its six octets (RFC 4364 §4.2).
    #[test]
    fn a_distinguisher_of_any_type_is_written_whole() {
        for (text, wire) in [
            ("65000:1", [0, 0, 0xfd, 0xe8, 0, 0, 0, 1]),
            ("192.0.2.1:7", [0, 1, 192, 0, 2, 1, 0, 7]),
            ("1.0:7", [0, 2, 0, 1, 0, 0, 0, 7]),
        ] {
            let mut route = vpn("10.1.0.0/16", None, None, None);
            let rd: RouteDistinguisher = text.parse().unwrap();
            route.nlri.set_rd(Some(rd));
            let pdu = super::route(&route).unwrap();
            assert_eq!(attribute(&pdu, 15)[7..15], wire, "{text}");
            let Some(MpUnreachAttr::Vpnv4(withdrawn)) = decode(&pdu).mp_withdraw else {
                panic!("MP_UNREACH_NLRI for VPN-IPv4");
            };
            assert_eq!(withdrawn[0].rd, rd);
        }
    }

    /// The path identifier of a VPN route comes first, before the
    /// length (RFC 7911 §3), announced or withdrawn.
    #[test]
    fn a_vpn_route_of_a_neighbor_that_sends_path_identifiers_has_one() {
        for id in [0, 7, u32::MAX] {
            let route = vpn(
                "10.1.0.0/16",
                Some(attr("65001", None)),
                Some(100),
                Some("192.0.2.1"),
            );
            let update = decode_add_path(&super::route(&with_path_id(route, id)).unwrap());
            let Some(MpReachAttr::Vpnv4(reach)) = update.mp_update else {
                panic!("MP_REACH_NLRI for VPN-IPv4");
            };
            assert_eq!((reach.updates.len(), reach.updates[0].nlri.id), (1, id));
            assert_eq!(reach.updates[0].rd.to_string(), "65000:1");
            assert_eq!(reach.updates[0].nlri.prefix.to_string(), "10.1.0.0/16");
            assert_eq!(reach.updates[0].label, Label::new(100, 0, true));

            let route = with_path_id(vpn("2001:db8:1::/48", None, None, None), id);
            let update = decode_add_path(&super::route(&route).unwrap());
            let Some(MpUnreachAttr::Vpnv6(withdrawn)) = update.mp_withdraw else {
                panic!("MP_UNREACH_NLRI for VPN-IPv6");
            };
            assert_eq!((withdrawn.len(), withdrawn[0].nlri.id), (1, id));
            assert_eq!(withdrawn[0].rd.to_string(), "65000:1");
            assert_eq!(withdrawn[0].nlri.prefix.to_string(), "2001:db8:1::/48");
        }
    }

    /// A prefix of any length follows its label and its distinguisher
    /// whole.
    #[test]
    fn a_vpn_prefix_is_as_many_octets_as_its_length_covers() {
        for prefix in ["0.0.0.0/0", "10.128.0.0/9", "192.0.2.1/32"] {
            let update = decode(&super::route(&vpn(prefix, None, None, None)).unwrap());
            let Some(MpUnreachAttr::Vpnv4(withdrawn)) = update.mp_withdraw else {
                panic!("MP_UNREACH_NLRI for VPN-IPv4");
            };
            assert_eq!(withdrawn[0].nlri.prefix.to_string(), prefix);
        }
        for prefix in ["::/0", "2001:db8::/33", "2001:db8::1/128"] {
            let update = decode(&super::route(&vpn(prefix, None, None, None)).unwrap());
            let Some(MpUnreachAttr::Vpnv6(withdrawn)) = update.mp_withdraw else {
                panic!("MP_UNREACH_NLRI for VPN-IPv6");
            };
            assert_eq!(withdrawn[0].nlri.prefix.to_string(), prefix);
        }
    }

    /// The MAC/IP route of 02:00:00:00:00:01 under 65000:1 and the
    /// label 100, with `attr` and — a symmetric IRB route — `label2`.
    fn evpn(attr: Option<BgpAttr>, label2: Option<u32>) -> BmpRoute {
        let mut route = bmp_route("10.1.0.0/16", attr, None);
        route.family = BmpFamily::Evpn;
        route.nlri = BmpNlri::Evpn(EvpnRoute::Mac(EvpnMac {
            id: 0,
            rd: "65000:1".parse().unwrap(),
            esi: [0; 10],
            ether_tag: 0,
            mac: [2, 0, 0, 0, 0, 1],
            ip: None,
            vni: 100,
            label2,
        }));
        route
    }

    /// The MAC/IP route of [`evpn`] on the wire, without a second
    /// label: type 2, 33 octets — the distinguisher, no Ethernet
    /// Segment, tag 0, a MAC address of 48 bits, no IP address, and
    /// three octets of label.
    fn evpn_nlri(field: [u8; 3]) -> Vec<u8> {
        octets(&[
            &[2, 33],
            &RD,
            &[0; 10],
            &[0; 4],
            &[48, 2, 0, 0, 0, 0, 1],
            &[0],
            &field,
        ])
    }

    /// RFC 7432 §7 and §11: an EVPN route goes in an MP_REACH_NLRI of
    /// AFI 25 and SAFI 70, with the next hop its attributes have — the
    /// address of the PE, four octets or sixteen, and no distinguisher
    /// in front of it — and no NEXT_HOP beside it. The NLRI is the
    /// route type's: its type, its length, its fields.
    #[test]
    fn an_evpn_route_carries_its_nlri_and_the_next_hop_of_its_attributes() {
        let nexthop = BgpNexthop::Evpn("192.0.2.1".parse().unwrap());
        let route = evpn(Some(attr("65001", Some(nexthop))), None);
        let pdu = super::route(&route).unwrap();
        let types: Vec<u8> = attributes(&pdu).into_iter().map(|(typ, _)| typ).collect();
        assert_eq!(types, [1, 2, 14], "no NEXT_HOP beside the MP_REACH_NLRI");
        assert_eq!(
            attribute(&pdu, 14),
            octets(&[&[0, 25, 70, 4, 192, 0, 2, 1, 0], &evpn_nlri([0, 6, 0x40])])
        );

        let nexthop: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let in_attr = BgpNexthop::Evpn(IpAddr::V6(nexthop));
        let route = evpn(Some(attr("65001", Some(in_attr))), Some(5000));
        let pdu = super::route(&route).unwrap();
        let value = attribute(&pdu, 14);
        assert_eq!(value[..4], [0, 25, 70, 16]);
        assert_eq!(value[4..20], nexthop.octets());
        // No SNPA; then the route, three octets longer by its second
        // label.
        assert_eq!(value[20..23], [0, 2, 36]);
        assert_eq!(value[value.len() - 6..], [0, 6, 0x40, 1, 0x38, 0x80]);
        let Some(MpReachAttr::Evpn { nhop, updates, .. }) = decode(&pdu).mp_update else {
            panic!("MP_REACH_NLRI for EVPN");
        };
        assert_eq!(nhop, IpAddr::V6(nexthop));
        let BmpNlri::Evpn(sent) = &route.nlri else {
            panic!("an EVPN route");
        };
        assert_eq!(updates, std::slice::from_ref(sent));
    }

    /// A row of the EVPN tables has its next hop in its attributes. One
    /// that has none there is reported with the unspecified address:
    /// the route is in the table, and the attribute has to say one.
    #[test]
    fn an_evpn_route_without_a_next_hop_says_the_unspecified_address() {
        let route = evpn(Some(attr("65001", None)), None);
        let pdu = super::route(&route).unwrap();
        assert_eq!(
            attribute(&pdu, 14),
            octets(&[&[0, 25, 70, 4, 0, 0, 0, 0, 0], &evpn_nlri([0, 6, 0x40])])
        );
    }

    /// RFC 4760 §3: the next hop of an EVPN route is the one in its
    /// MP_REACH_NLRI. No NEXT_HOP is written beside it, whatever the
    /// attributes of the row hold — no row of the EVPN tables has an
    /// IPv4 NEXT_HOP there, and one that had would not be given two.
    #[test]
    fn an_evpn_route_has_no_next_hop_beside_its_mp_reach() {
        let in_attr = BgpNexthop::Ipv4("192.0.2.1".parse().unwrap());
        let route = evpn(Some(attr("65001", Some(in_attr))), None);
        let pdu = super::route(&route).unwrap();
        let types: Vec<u8> = attributes(&pdu).into_iter().map(|(typ, _)| typ).collect();
        assert_eq!(types, [1, 2, 14]);
    }

    /// RFC 7911 §3: where the neighbor sends path identifiers, the one
    /// it gave the path goes in front of the route — zero too, which
    /// the codec leaves out of a route it writes for the router itself
    /// — in an announcement and in a withdrawal.
    #[test]
    fn an_evpn_route_of_a_neighbor_that_sends_path_identifiers_has_one_in_front() {
        let nexthop = BgpNexthop::Evpn("192.0.2.1".parse().unwrap());
        for id in [0u8, 7] {
            let route = evpn(Some(attr("65001", Some(nexthop.clone()))), None);
            let pdu = super::route(&with_path_id(route, u32::from(id))).unwrap();
            assert_eq!(
                attribute(&pdu, 14),
                octets(&[
                    &[0, 25, 70, 4, 192, 0, 2, 1, 0],
                    &[0, 0, 0, id],
                    &evpn_nlri([0, 6, 0x40])
                ])
            );
            let Some(MpReachAttr::Evpn { updates, .. }) = decode_add_path(&pdu).mp_update else {
                panic!("MP_REACH_NLRI for EVPN");
            };
            assert_eq!(crate::bgp::route::evpn_path_id(&updates[0]), u32::from(id));

            let pdu = super::route(&with_path_id(evpn(None, None), u32::from(id))).unwrap();
            assert_eq!(
                attribute(&pdu, 15),
                octets(&[&[0, 25, 70], &[0, 0, 0, id], &evpn_nlri([0, 0, 100])])
            );
        }
    }

    /// A withdrawn EVPN route is named in an MP_UNREACH_NLRI, which is
    /// all the UPDATE has: the route as its NLRI was given, and no path
    /// identifier where the neighbor sends none.
    #[test]
    fn a_withdrawn_evpn_route_is_named_in_an_mp_unreach() {
        let pdu = super::route(&evpn(None, None)).unwrap();
        let types: Vec<u8> = attributes(&pdu).into_iter().map(|(typ, _)| typ).collect();
        assert_eq!(types, [15]);
        assert_eq!(
            attribute(&pdu, 15),
            octets(&[&[0, 25, 70], &evpn_nlri([0, 0, 100])])
        );
        let Some(MpUnreachAttr::Evpn(withdrawn)) = decode(&pdu).mp_withdraw else {
            panic!("MP_UNREACH_NLRI for EVPN");
        };
        assert_eq!(withdrawn.len(), 1);

        // The End-of-RIB of the family is the same attribute, empty.
        let pdu = end_of_rib(BmpFamily::Evpn).unwrap();
        assert_eq!(attribute(&pdu, 15), [0, 25, 70]);
        assert!(matches!(
            decode(&pdu).mp_withdraw,
            Some(MpUnreachAttr::EvpnEor)
        ));
    }
    /// The MUP route `prefix` under 65000:1 with `attr`, in the RIB of
    /// the family its key's address is of; a session's with the tunnel
    /// 1000 to the gNB at 192.0.2.9 and the QFI 9.
    fn mup(prefix: MupPrefix, attr: Option<BgpAttr>) -> BmpRoute {
        let tunnel = MupSt1Fields {
            teid: 1000,
            qfi: 9,
            endpoint: "192.0.2.9".parse().unwrap(),
            source: None,
        };
        let mut route = bmp_route("10.1.0.0/16", attr, None);
        route.family = super::super::mup::family(&prefix);
        let rd = "65000:1".parse().unwrap();
        route.nlri = BmpNlri::Mup(match route.attr {
            Some(_) => prefix.to_route_with(rd, Some(&tunnel)),
            None => prefix.to_route(rd),
        });
        route
    }

    /// The Interwork Segment Discovery route of 10.0.1.0/24.
    fn segment() -> MupPrefix {
        MupPrefix::Isd {
            prefix: "10.0.1.0/24".parse().unwrap(),
        }
    }

    /// [`segment`] under 65000:1 on the wire: the 3GPP-5G architecture,
    /// route type 1, twelve octets — the distinguisher, and a prefix of
    /// 24 bits.
    fn segment_nlri() -> Vec<u8> {
        octets(&[&[1, 0, 1, 12], &RD, &[24, 10, 0, 1]])
    }

    /// The Direct Segment Discovery route of the segment at 2001:db8::7,
    /// and how it is on the wire: route type 2, the distinguisher and
    /// the address.
    fn direct6() -> (MupPrefix, Vec<u8>) {
        let address: Ipv6Addr = "2001:db8::7".parse().unwrap();
        let prefix = MupPrefix::Dsd {
            address: IpAddr::V6(address),
        };
        (prefix, octets(&[&[1, 0, 2, 24], &RD, &address.octets()]))
    }

    /// draft-ietf-bess-mup-safi §3.1 and §3.3: a MUP route goes in an
    /// MP_REACH_NLRI of SAFI 85 and of the address family its key is of,
    /// with the next hop its attributes have — four octets or sixteen,
    /// whichever the route is of — and no NEXT_HOP beside it. The NLRI
    /// is the route type's: the architecture, the type, its length, its
    /// fields.
    #[test]
    fn a_mup_route_carries_its_nlri_and_the_next_hop_of_its_attributes() {
        let nexthop = BgpNexthop::Ipv4("192.0.2.1".parse().unwrap());
        let route = mup(segment(), Some(attr("65001", Some(nexthop))));
        assert_eq!(route.family, BmpFamily::MupV4);
        let pdu = super::route(&route).unwrap();
        let types: Vec<u8> = attributes(&pdu).into_iter().map(|(typ, _)| typ).collect();
        assert_eq!(types, [1, 2, 14], "no NEXT_HOP beside the MP_REACH_NLRI");
        assert_eq!(
            attribute(&pdu, 14),
            octets(&[&[0, 1, 85, 4, 192, 0, 2, 1, 0], &segment_nlri()])
        );
        let Some(MpReachAttr::Mup {
            afi, nhop, updates, ..
        }) = decode(&pdu).mp_update
        else {
            panic!("MP_REACH_NLRI for MUP");
        };
        assert_eq!((afi, nhop), (Afi::Ip, "192.0.2.1".parse().unwrap()));
        let BmpNlri::Mup(sent) = &route.nlri else {
            panic!("a MUP route");
        };
        assert_eq!(updates, std::slice::from_ref(sent));

        // IPv6 MUP, by way of an IPv6 next hop.
        let nexthop: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let (prefix, nlri) = direct6();
        let in_attr = BgpNexthop::Ipv6(nexthop);
        let route = mup(prefix, Some(attr("65001", Some(in_attr.clone()))));
        assert_eq!(route.family, BmpFamily::MupV6);
        let pdu = super::route(&route).unwrap();
        assert_eq!(
            attribute(&pdu, 14),
            octets(&[&[0, 2, 85, 16], &nexthop.octets(), &[0], &nlri])
        );
        let Some(MpReachAttr::Mup { afi, nhop, .. }) = decode(&pdu).mp_update else {
            panic!("MP_REACH_NLRI for MUP");
        };
        assert_eq!((afi, nhop), (Afi::Ip6, IpAddr::V6(nexthop)));

        // An IPv4 MUP route that goes over SRv6: the address family is
        // the route's, the next hop the one the row has.
        let route = mup(segment(), Some(attr("65001", Some(in_attr))));
        let pdu = super::route(&route).unwrap();
        assert_eq!(
            attribute(&pdu, 14),
            octets(&[&[0, 1, 85, 16], &nexthop.octets(), &[0], &segment_nlri()])
        );
    }

    /// draft-ietf-bess-mup-safi §3.1.3: a Type 1 Session Transformed
    /// route says the tunnel of the session behind its key — TEID, QFI,
    /// the endpoint and, with a length of its own, the source address or
    /// none. The row holds them beside the key, and the route that is
    /// reported has them.
    #[test]
    fn a_session_transformed_route_says_its_tunnel() {
        let ue = MupPrefix::T1st {
            prefix: "10.9.0.1/32".parse().unwrap(),
        };
        let nexthop = BgpNexthop::Ipv4("192.0.2.1".parse().unwrap());
        let pdu = super::route(&mup(ue.clone(), Some(attr("65001", Some(nexthop))))).unwrap();
        let said = octets(&[
            &[1, 0, 3, 24],
            &RD,
            &[32, 10, 9, 0, 1],
            &[0, 0, 0x03, 0xe8],
            &[9],
            &[32, 192, 0, 2, 9],
            &[0],
        ]);
        assert_eq!(
            attribute(&pdu, 14),
            octets(&[&[0, 1, 85, 4, 192, 0, 2, 1, 0], &said])
        );

        // Withdrawn, it is named by its key: where the tunnel was said
        // there is zero.
        let pdu = super::route(&mup(ue, None)).unwrap();
        let named = octets(&[
            &[1, 0, 3, 24],
            &RD,
            &[32, 10, 9, 0, 1],
            &[0; 4],
            &[0],
            &[32, 0, 0, 0, 0],
            &[0],
        ]);
        assert_eq!(attribute(&pdu, 15), octets(&[&[0, 1, 85], &named]));
    }

    /// A row of the MUP tables has its next hop in its attributes. One
    /// that has none there is reported with the unspecified address of
    /// the route's family: the route is in the table, and the attribute
    /// has to say one.
    #[test]
    fn a_mup_route_without_a_next_hop_says_the_unspecified_address_of_its_family() {
        let pdu = super::route(&mup(segment(), Some(attr("65001", None)))).unwrap();
        assert_eq!(
            attribute(&pdu, 14),
            octets(&[&[0, 1, 85, 4, 0, 0, 0, 0, 0], &segment_nlri()])
        );
        let (prefix, nlri) = direct6();
        let pdu = super::route(&mup(prefix, Some(attr("65001", None)))).unwrap();
        assert_eq!(
            attribute(&pdu, 14),
            octets(&[&[0, 2, 85, 16], &[0; 16], &[0], &nlri])
        );
        // A next hop of another kind is none a MUP route has.
        let other = BgpNexthop::Evpn("192.0.2.1".parse().unwrap());
        let pdu = super::route(&mup(segment(), Some(attr("65001", Some(other))))).unwrap();
        assert_eq!(attribute(&pdu, 14)[..9], [0, 1, 85, 4, 0, 0, 0, 0, 0]);
    }

    /// RFC 7911 §3: where the neighbor sends path identifiers, the one
    /// it gave the path goes in front of the route — zero too, which
    /// the codec leaves out of a route it writes for the router itself
    /// — in an announcement and in a withdrawal.
    #[test]
    fn a_mup_route_of_a_neighbor_that_sends_path_identifiers_has_one_in_front() {
        let nexthop = BgpNexthop::Ipv4("192.0.2.1".parse().unwrap());
        for id in [0u8, 7] {
            let route = mup(segment(), Some(attr("65001", Some(nexthop.clone()))));
            let pdu = super::route(&with_path_id(route, u32::from(id))).unwrap();
            assert_eq!(
                attribute(&pdu, 14),
                octets(&[
                    &[0, 1, 85, 4, 192, 0, 2, 1, 0],
                    &[0, 0, 0, id],
                    &segment_nlri()
                ])
            );
            let Some(MpReachAttr::Mup { updates, .. }) = decode_add_path(&pdu).mp_update else {
                panic!("MP_REACH_NLRI for MUP");
            };
            assert_eq!(updates[0].add_path_id(), u32::from(id));

            let pdu = super::route(&with_path_id(mup(segment(), None), u32::from(id))).unwrap();
            assert_eq!(
                attribute(&pdu, 15),
                octets(&[&[0, 1, 85], &[0, 0, 0, id], &segment_nlri()])
            );
        }
    }

    /// A withdrawn MUP route is named in an MP_UNREACH_NLRI of its
    /// address family, which is all the UPDATE has, with no path
    /// identifier where the neighbor sends none. The End-of-RIB of each
    /// of the two families is the same attribute, empty.
    #[test]
    fn a_withdrawn_mup_route_is_named_in_an_mp_unreach_of_its_family() {
        let pdu = super::route(&mup(segment(), None)).unwrap();
        let types: Vec<u8> = attributes(&pdu).into_iter().map(|(typ, _)| typ).collect();
        assert_eq!(types, [15]);
        assert_eq!(attribute(&pdu, 15), octets(&[&[0, 1, 85], &segment_nlri()]));
        let Some(MpUnreachAttr::Mup { afi, withdraws }) = decode(&pdu).mp_withdraw else {
            panic!("MP_UNREACH_NLRI for MUP");
        };
        assert_eq!((afi, withdraws.len()), (Afi::Ip, 1));

        let (prefix, nlri) = direct6();
        let pdu = super::route(&mup(prefix, None)).unwrap();
        assert_eq!(attribute(&pdu, 15), octets(&[&[0, 2, 85], &nlri]));

        for (family, afi, in_wire) in [
            (BmpFamily::MupV4, Afi::Ip, 1),
            (BmpFamily::MupV6, Afi::Ip6, 2),
        ] {
            let pdu = end_of_rib(family).unwrap();
            assert_eq!(attribute(&pdu, 15), [0, in_wire, 85]);
            let Some(MpUnreachAttr::Mup {
                afi: said,
                withdraws,
            }) = decode(&pdu).mp_withdraw
            else {
                panic!("the End-of-RIB of MUP");
            };
            assert_eq!(said, afi);
            assert!(withdraws.is_empty());
        }
    }

    /// The flow specification of the packets to 10.9.0.0/24, port 80,
    /// with `attr`, and how it is on the wire (RFC 8955 §4.1, §4.2): a
    /// length, the destination prefix — type 1, its length in bits, its
    /// octets — and the destination port: type 5, one operator that is
    /// the last, equal, a value of one octet.
    fn flow(attr: Option<BgpAttr>) -> (BmpRoute, Vec<u8>) {
        let components = vec![
            FlowspecComponent::DestinationPrefix(FlowspecPrefix::V4(
                "10.9.0.0/24".parse().unwrap(),
            )),
            FlowspecComponent::DestinationPort(vec![FlowspecOp::numeric(
                false, false, false, true, 80,
            )]),
        ];
        let mut route = bmp_route("10.1.0.0/16", attr, None);
        route.family = BmpFamily::FlowspecV4;
        route.nlri = BmpNlri::Flowspec(FlowspecNlri::new(Afi::Ip, components));
        (route, vec![8, 1, 24, 10, 9, 0, 5, 0x81, 80])
    }

    /// The IPv6 one of the packets to 2001:db8:9::/64, port 443 (RFC
    /// 8956 §3.1): the prefix has an offset behind its length, and the
    /// port is two octets.
    fn flow6(attr: Option<BgpAttr>) -> (BmpRoute, Vec<u8>) {
        let components = vec![
            FlowspecComponent::DestinationPrefix(FlowspecPrefix::V6 {
                length: 64,
                offset: 0,
                pattern: vec![0x20, 0x01, 0x0d, 0xb8, 0, 9, 0, 0],
            }),
            FlowspecComponent::DestinationPort(vec![FlowspecOp::numeric(
                false, false, false, true, 443,
            )]),
        ];
        let mut route = bmp_route("10.1.0.0/16", attr, None);
        route.family = BmpFamily::FlowspecV6;
        route.nlri = BmpNlri::Flowspec(FlowspecNlri::new(Afi::Ip6, components));
        let nlri = octets(&[
            &[15, 1, 64, 0],
            &[0x20, 0x01, 0x0d, 0xb8, 0, 9, 0, 0],
            &[5, 0x91, 0x01, 0xbb],
        ]);
        (route, nlri)
    }

    /// RFC 8955 §4: a flow specification goes in an MP_REACH_NLRI of
    /// SAFI 133 and of its address family whose next hop has no length,
    /// and there is no NEXT_HOP beside it — not when the row has one in
    /// its attributes either.
    #[test]
    fn a_flow_specification_goes_in_an_mp_reach_without_a_next_hop() {
        let (route, nlri) = flow(Some(attr("65001", None)));
        let pdu = super::route(&route).unwrap();
        let types: Vec<u8> = attributes(&pdu).into_iter().map(|(typ, _)| typ).collect();
        assert_eq!(types, [1, 2, 14]);
        assert_eq!(attribute(&pdu, 14), octets(&[&[0, 1, 133, 0, 0], &nlri]));
        let Some(MpReachAttr::Flowspec { afi, updates }) = decode(&pdu).mp_update else {
            panic!("MP_REACH_NLRI for Flow Specification");
        };
        let BmpNlri::Flowspec(sent) = &route.nlri else {
            panic!("a flow specification");
        };
        assert_eq!((afi, &updates[..]), (Afi::Ip, std::slice::from_ref(sent)));

        let (route, nlri) = flow6(Some(attr("65001", None)));
        let pdu = super::route(&route).unwrap();
        assert_eq!(attribute(&pdu, 14), octets(&[&[0, 2, 133, 0, 0], &nlri]));
        let Some(MpReachAttr::Flowspec { afi, updates }) = decode(&pdu).mp_update else {
            panic!("MP_REACH_NLRI for Flow Specification");
        };
        assert_eq!((afi, updates.len()), (Afi::Ip6, 1));

        // A next hop in the attributes is none a flow specification
        // has: of neither kind is one written.
        for nexthop in [
            BgpNexthop::Ipv4("192.0.2.1".parse().unwrap()),
            BgpNexthop::Ipv6("2001:db8::1".parse().unwrap()),
        ] {
            let (route, nlri) = flow(Some(attr("65001", Some(nexthop))));
            let pdu = super::route(&route).unwrap();
            let types: Vec<u8> = attributes(&pdu).into_iter().map(|(typ, _)| typ).collect();
            assert_eq!(types, [1, 2, 14]);
            assert_eq!(attribute(&pdu, 14), octets(&[&[0, 1, 133, 0, 0], &nlri]));
        }
    }

    /// RFC 7911 §3: where the neighbor sends path identifiers, the one
    /// it gave the path goes in front of the flow specification — zero
    /// too — in an announcement and in a withdrawal, and once: the
    /// codec writes the identifier a flow specification has itself, and
    /// is given none to write.
    #[test]
    fn a_flow_specification_of_a_neighbor_that_sends_path_identifiers_has_one_in_front() {
        for id in [0u8, 7] {
            let (route, nlri) = flow(Some(attr("65001", None)));
            let pdu = super::route(&with_path_id(route, u32::from(id))).unwrap();
            assert_eq!(
                attribute(&pdu, 14),
                octets(&[&[0, 1, 133, 0, 0], &[0, 0, 0, id], &nlri])
            );
            let Some(MpReachAttr::Flowspec { updates, .. }) = decode_add_path(&pdu).mp_update
            else {
                panic!("MP_REACH_NLRI for Flow Specification");
            };
            assert_eq!(updates[0].id, u32::from(id));

            let (route, nlri) = flow(None);
            let pdu = super::route(&with_path_id(route, u32::from(id))).unwrap();
            assert_eq!(
                attribute(&pdu, 15),
                octets(&[&[0, 1, 133], &[0, 0, 0, id], &nlri])
            );
        }

        // A flow specification that comes with the identifier of its
        // table row still on it: the one that is written is the
        // route's, and where the neighbor sends none, none is.
        let keyed = |attr: Option<BgpAttr>| {
            let (mut route, nlri) = flow(attr);
            let BmpNlri::Flowspec(flow) = &mut route.nlri else {
                panic!("a flow specification");
            };
            flow.id = 9;
            (route, nlri)
        };
        let (route, nlri) = keyed(Some(attr("65001", None)));
        let pdu = super::route(&with_path_id(route, 7)).unwrap();
        assert_eq!(
            attribute(&pdu, 14),
            octets(&[&[0, 1, 133, 0, 0], &[0, 0, 0, 7], &nlri])
        );
        let (route, nlri) = keyed(Some(attr("65001", None)));
        let pdu = super::route(&route).unwrap();
        assert_eq!(attribute(&pdu, 14), octets(&[&[0, 1, 133, 0, 0], &nlri]));
        let (route, nlri) = keyed(None);
        let pdu = super::route(&route).unwrap();
        assert_eq!(attribute(&pdu, 15), octets(&[&[0, 1, 133], &nlri]));
    }

    /// A withdrawn flow specification is named in an MP_UNREACH_NLRI of
    /// its address family, which is all the UPDATE has. The End-of-RIB
    /// of each of the two families is the same attribute, empty.
    #[test]
    fn a_withdrawn_flow_specification_is_named_in_an_mp_unreach_of_its_family() {
        let (route, nlri) = flow(None);
        let pdu = super::route(&route).unwrap();
        let types: Vec<u8> = attributes(&pdu).into_iter().map(|(typ, _)| typ).collect();
        assert_eq!(types, [15]);
        assert_eq!(attribute(&pdu, 15), octets(&[&[0, 1, 133], &nlri]));
        let Some(MpUnreachAttr::Flowspec { afi, withdraws }) = decode(&pdu).mp_withdraw else {
            panic!("MP_UNREACH_NLRI for Flow Specification");
        };
        assert_eq!((afi, withdraws.len()), (Afi::Ip, 1));

        let (route, nlri) = flow6(None);
        let pdu = super::route(&route).unwrap();
        assert_eq!(attribute(&pdu, 15), octets(&[&[0, 2, 133], &nlri]));

        for (family, afi, in_wire) in [
            (BmpFamily::FlowspecV4, Afi::Ip, 1),
            (BmpFamily::FlowspecV6, Afi::Ip6, 2),
        ] {
            let pdu = end_of_rib(family).unwrap();
            assert_eq!(attributes(&pdu), [(15, vec![0, in_wire, 133])]);
            let Some(MpUnreachAttr::Flowspec {
                afi: said,
                withdraws,
            }) = decode(&pdu).mp_withdraw
            else {
                panic!("the End-of-RIB of Flow Specification");
            };
            assert_eq!(said, afi);
            assert!(withdraws.is_empty());
        }
    }

    /// The node 0000.0000.0001 of the IS-IS level-2 topology with
    /// `attr`, and how it is on the wire (RFC 9552 §5.2): NLRI type 1
    /// and its length; the protocol, the identifier of the topology,
    /// and the Local Node Descriptors — TLV 256 — with the IGP
    /// Router-ID, TLV 515, in them.
    fn node(attr: Option<BgpAttr>) -> (BmpRoute, Vec<u8>) {
        let object = BgpLsNlri::Node(LsNodeNlri {
            protocol_id: LsProtocolId::IsisL2,
            identifier: 0,
            local_node: LsNodeDescriptor {
                subs: vec![LsNodeDescSub::IgpRouterId(vec![0, 0, 0, 0, 0, 1])],
            },
        });
        let mut route = bmp_route("10.1.0.0/16", attr, None);
        route.family = BmpFamily::LinkState;
        route.nlri = BmpNlri::LinkState(object);
        let nlri = octets(&[
            &[0, 1, 0, 23],
            &[2],
            &[0; 8],
            &[1, 0, 0, 10],
            &[2, 3, 0, 6],
            &[0, 0, 0, 0, 0, 1],
        ]);
        (route, nlri)
    }

    /// RFC 9552 §5.5: a Link-State object goes in an MP_REACH_NLRI of
    /// AFI 16388, SAFI 71, with the next hop its attributes have — four
    /// octets or sixteen — and no NEXT_HOP beside it. What is known of
    /// the object is the BGP-LS Attribute of its path (§5.3, type 29),
    /// which is among the attributes.
    #[test]
    fn a_link_state_object_carries_the_next_hop_and_the_bgp_ls_attribute_of_its_path() {
        let nexthop = BgpNexthop::Ipv4("192.0.2.1".parse().unwrap());
        let mut said = attr("65001", Some(nexthop));
        let mut ls = BgpLsAttr::new();
        ls.push(1026, b"r1".to_vec());
        said.bgp_ls = Some(ls);
        let (route, nlri) = node(Some(said));
        let pdu = super::route(&route).unwrap();
        let types: Vec<u8> = attributes(&pdu).into_iter().map(|(typ, _)| typ).collect();
        assert_eq!(
            types,
            [1, 2, 29, 14],
            "no NEXT_HOP beside the MP_REACH_NLRI"
        );
        assert_eq!(
            attribute(&pdu, 14),
            octets(&[&[0x40, 0x04, 71, 4, 192, 0, 2, 1, 0], &nlri])
        );
        assert_eq!(attribute(&pdu, 29), [0x04, 0x02, 0, 2, b'r', b'1']);
        let update = decode(&pdu);
        let Some(MpReachAttr::LinkState { nhop, updates }) = update.mp_update else {
            panic!("MP_REACH_NLRI for Link-State");
        };
        assert_eq!(nhop, "192.0.2.1".parse::<IpAddr>().unwrap());
        let BmpNlri::LinkState(sent) = &route.nlri else {
            panic!("a Link-State object");
        };
        assert_eq!(updates, std::slice::from_ref(sent));
        let read = update.bgp_attr.unwrap().bgp_ls.unwrap();
        assert_eq!(read.get(1026), Some(&b"r1"[..]));

        // By way of an IPv6 next hop, and with nothing said of it.
        let nexthop: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let (route, nlri) = node(Some(attr("65001", Some(BgpNexthop::Ipv6(nexthop)))));
        let pdu = super::route(&route).unwrap();
        let types: Vec<u8> = attributes(&pdu).into_iter().map(|(typ, _)| typ).collect();
        assert_eq!(types, [1, 2, 14]);
        assert_eq!(
            attribute(&pdu, 14),
            octets(&[&[0x40, 0x04, 71, 16], &nexthop.octets(), &[0], &nlri])
        );
    }

    /// An object the router has of its own has no next hop in its row,
    /// and is reported with 0.0.0.0: the attribute has to say one. So
    /// is one whose row has a next hop of another kind.
    #[test]
    fn a_link_state_object_without_a_next_hop_says_the_unspecified_address() {
        let (route, nlri) = node(Some(attr("", None)));
        let pdu = super::route(&route).unwrap();
        assert_eq!(
            attribute(&pdu, 14),
            octets(&[&[0x40, 0x04, 71, 4, 0, 0, 0, 0, 0], &nlri])
        );
        let other = BgpNexthop::Evpn("192.0.2.1".parse().unwrap());
        let (route, _) = node(Some(attr("65001", Some(other))));
        let pdu = super::route(&route).unwrap();
        assert_eq!(attribute(&pdu, 14)[..9], [0x40, 0x04, 71, 4, 0, 0, 0, 0, 0]);
    }

    /// RFC 7911 §3: where the neighbor sends path identifiers, the one
    /// of the path goes in front of the object, in an announcement and
    /// in a withdrawal — as for every family: the OPENs of the Peer Up
    /// say so, and a station reads the NLRI by them.
    #[test]
    fn a_link_state_object_of_a_neighbor_that_sends_path_identifiers_has_one_in_front() {
        let nexthop = BgpNexthop::Ipv4("192.0.2.1".parse().unwrap());
        for id in [0u8, 7] {
            let (route, nlri) = node(Some(attr("65001", Some(nexthop.clone()))));
            let pdu = super::route(&with_path_id(route, u32::from(id))).unwrap();
            assert_eq!(
                attribute(&pdu, 14),
                octets(&[&[0x40, 0x04, 71, 4, 192, 0, 2, 1, 0], &[0, 0, 0, id], &nlri])
            );
            let (route, nlri) = node(None);
            let pdu = super::route(&with_path_id(route, u32::from(id))).unwrap();
            assert_eq!(
                attribute(&pdu, 15),
                octets(&[&[0x40, 0x04, 71], &[0, 0, 0, id], &nlri])
            );
        }
    }

    /// A withdrawn object is named in an MP_UNREACH_NLRI of the family,
    /// which is all the UPDATE has. The End-of-RIB is the same
    /// attribute, empty.
    #[test]
    fn a_withdrawn_link_state_object_is_named_in_an_mp_unreach() {
        let (route, nlri) = node(None);
        let pdu = super::route(&route).unwrap();
        let types: Vec<u8> = attributes(&pdu).into_iter().map(|(typ, _)| typ).collect();
        assert_eq!(types, [15]);
        assert_eq!(attribute(&pdu, 15), octets(&[&[0x40, 0x04, 71], &nlri]));
        let Some(MpUnreachAttr::LinkState { withdraws }) = decode(&pdu).mp_withdraw else {
            panic!("MP_UNREACH_NLRI for Link-State");
        };
        let BmpNlri::LinkState(sent) = &route.nlri else {
            panic!("a Link-State object");
        };
        assert_eq!(withdraws, std::slice::from_ref(sent));

        let pdu = end_of_rib(BmpFamily::LinkState).unwrap();
        assert_eq!(attributes(&pdu), [(15, vec![0x40, 0x04, 71])]);
        let Some(MpUnreachAttr::LinkState { withdraws }) = decode(&pdu).mp_withdraw else {
            panic!("the End-of-RIB of Link-State");
        };
        assert!(withdraws.is_empty());
    }
}
