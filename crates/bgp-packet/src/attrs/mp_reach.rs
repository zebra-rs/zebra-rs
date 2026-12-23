use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use bytes::BytesMut;
use nom::bytes::complete::take;
use nom::error::{ErrorKind, make_error};
use nom::number::complete::{be_u8, be_u32, be_u128};
use nom_derive::*;

use bytes::BufMut;

use crate::{
    Afi, AttrFlags, AttrType, BgpLsNlri, EvpnRoute, FlowspecNlri, Ipv4Nlri, Ipv6Nlri, Labelv4Nlri,
    Labelv6Nlri, MupRoute, ParseBe, ParseNlri, ParseOption, Rtcv4, Rtcv6, Safi, SrPolicyNlri,
    Vpnv4Nexthop, Vpnv4Nlri, Vpnv6Nexthop, Vpnv6Nlri, esi_display, parse_nlri_block,
};

use super::{AttrEmitter, RouteDistinguisher, Rtcv4Reach, Rtcv6Reach, Vpnv4Reach, Vpnv6Reach};

/// Octets of an MP_REACH_NLRI attribute header in its extended-length form
/// (flags, type, 2-octet length). The paginating emitters budget for this
/// form; when the value ends up at 255 octets or less the short header is
/// used and one octet of the budget goes unused.
pub(crate) const MP_REACH_HEADER_LEN: usize = 4;

/// Append a complete MP_REACH_NLRI path attribute (header + `value`) to
/// `buf`, choosing the short or extended-length header by the value size.
pub(crate) fn put_mp_reach_attr(buf: &mut BytesMut, value: &[u8]) {
    let len = value.len();
    let extended = len > 255;
    let flags = if extended {
        AttrFlags::new().with_optional(true).with_extended(true)
    } else {
        AttrFlags::new().with_optional(true)
    };
    buf.put_u8(flags.into());
    buf.put_u8(AttrType::MpReachNlri.into());
    if extended {
        buf.put_u16(len as u16);
    } else {
        buf.put_u8(len as u8);
    }
    buf.put(value);
}

#[derive(Clone, Debug, NomBE)]
pub struct MpReachHeader {
    pub afi: Afi,
    pub safi: Safi,
    pub nhop_len: u8,
}

#[derive(Clone)]
pub enum MpReachAttr {
    Ipv4 {
        snpa: u8,
        nhop: IpAddr,
        updates: Vec<Ipv4Nlri>,
    },
    Ipv6 {
        snpa: u8,
        nhop: IpAddr,
        updates: Vec<Ipv6Nlri>,
    },
    Vpnv4(Vpnv4Reach),
    Vpnv6(Vpnv6Reach),
    Evpn {
        snpa: u8,
        nhop: IpAddr,
        updates: Vec<EvpnRoute>,
    },
    Rtcv4(Rtcv4Reach),
    Rtcv6(Rtcv6Reach),
    /// BGP MUP (draft-ietf-bess-mup-safi), SAFI 85. The outer AFI distinguishes the
    /// IPv4 from the IPv6 MUP address family; per-route-type bodies
    /// stay opaque at this phase.
    Mup {
        afi: Afi,
        snpa: u8,
        nhop: IpAddr,
        updates: Vec<MupRoute>,
    },
    /// BGP Flow Specification (RFC 8955 IPv4 / RFC 8956 IPv6), SAFI 133.
    /// The outer AFI selects the v4 vs v6 NLRI encoding. Flow specs
    /// carry no usable next-hop, so none is retained.
    Flowspec {
        afi: Afi,
        updates: Vec<FlowspecNlri>,
    },
    /// IPv4 Labeled-Unicast (RFC 3107 / RFC 8277), AFI 1, SAFI 4.
    Labelv4 {
        snpa: u8,
        nhop: IpAddr,
        updates: Vec<Labelv4Nlri>,
    },
    /// IPv6 Labeled-Unicast (RFC 3107 / RFC 8277), AFI 2, SAFI 4. Also
    /// carries 6PE (RFC 4798): an IPv4 `nhop` is emitted as an
    /// IPv4-mapped IPv6 next-hop.
    Labelv6 {
        snpa: u8,
        nhop: IpAddr,
        updates: Vec<Labelv6Nlri>,
    },
    /// BGP SR Policy (RFC 9830), SAFI 73. The outer AFI selects the
    /// endpoint family (IPv4 vs IPv6); the candidate-path content rides
    /// in the Tunnel Encapsulation attribute (Tunnel-Type 15), not here.
    SrPolicy {
        afi: Afi,
        snpa: u8,
        nhop: IpAddr,
        updates: Vec<SrPolicyNlri>,
    },
    /// BGP Link-State (RFC 9552), AFI 16388 / SAFI 71. Carries Node/Link/
    /// Prefix NLRIs; the companion attributes ride in the BGP-LS Attribute
    /// (path attribute type 29), not here.
    LinkState {
        nhop: IpAddr,
        updates: Vec<BgpLsNlri>,
    },
}

impl MpReachAttr {
    /// The address family the attribute carries. Every variant is named,
    /// so a new one has to say which family it is.
    pub fn afi_safi(&self) -> (Afi, Safi) {
        match self {
            Self::Ipv4 { .. } => (Afi::Ip, Safi::Unicast),
            Self::Ipv6 { .. } => (Afi::Ip6, Safi::Unicast),
            Self::Vpnv4(_) => (Afi::Ip, Safi::MplsVpn),
            Self::Vpnv6(_) => (Afi::Ip6, Safi::MplsVpn),
            Self::Evpn { .. } => (Afi::L2vpn, Safi::Evpn),
            Self::Rtcv4(_) => (Afi::Ip, Safi::Rtc),
            Self::Rtcv6(_) => (Afi::Ip6, Safi::Rtc),
            Self::Mup { afi, .. } => (*afi, Safi::Mup),
            Self::Flowspec { afi, .. } => (*afi, Safi::Flowspec),
            Self::Labelv4 { .. } => (Afi::Ip, Safi::MplsLabel),
            Self::Labelv6 { .. } => (Afi::Ip6, Safi::MplsLabel),
            Self::SrPolicy { afi, .. } => (*afi, Safi::SrTePolicy),
            Self::LinkState { .. } => (Afi::LinkState, Safi::LinkState),
        }
    }

    /// How many NLRI the attribute announces.
    pub fn nlri_count(&self) -> usize {
        match self {
            Self::Ipv4 { updates, .. } => updates.len(),
            Self::Ipv6 { updates, .. } => updates.len(),
            Self::Vpnv4(reach) => reach.updates.len(),
            Self::Vpnv6(reach) => reach.updates.len(),
            Self::Evpn { updates, .. } => updates.len(),
            Self::Rtcv4(reach) => reach.updates.len(),
            Self::Rtcv6(reach) => reach.updates.len(),
            Self::Mup { updates, .. } => updates.len(),
            Self::Flowspec { updates, .. } => updates.len(),
            Self::Labelv4 { updates, .. } => updates.len(),
            Self::Labelv6 { updates, .. } => updates.len(),
            Self::SrPolicy { updates, .. } => updates.len(),
            Self::LinkState { updates, .. } => updates.len(),
        }
    }

    pub fn attr_emit(&self, buf: &mut BytesMut) {
        match self {
            MpReachAttr::Vpnv4(nlri) => {
                nlri.attr_emit(buf);
            }
            MpReachAttr::Vpnv6(nlri) => {
                nlri.attr_emit(buf);
            }
            MpReachAttr::Rtcv4(nlri) => {
                nlri.attr_emit(buf);
            }
            MpReachAttr::Rtcv6(nlri) => {
                nlri.attr_emit(buf);
            }
            MpReachAttr::Ipv6 {
                snpa: _,
                nhop,
                updates,
            } => {
                ipv6_attr_emit(nhop, updates, buf);
            }
            MpReachAttr::Evpn {
                snpa,
                nhop,
                updates,
            } => {
                evpn_attr_emit(*snpa, nhop, updates, buf);
            }
            MpReachAttr::Mup {
                afi,
                snpa,
                nhop,
                updates,
            } => {
                mup_attr_emit(*afi, *snpa, nhop, updates, buf);
            }
            MpReachAttr::Flowspec { afi, updates } => {
                flowspec_attr_emit(*afi, updates, buf);
            }
            MpReachAttr::Labelv4 {
                snpa,
                nhop,
                updates,
            } => {
                labelv4_attr_emit(*snpa, nhop, updates, buf);
            }
            MpReachAttr::Labelv6 {
                snpa,
                nhop,
                updates,
            } => {
                labelv6_attr_emit(*snpa, nhop, updates, buf);
            }
            MpReachAttr::SrPolicy {
                afi,
                snpa,
                nhop,
                updates,
            } => {
                srpolicy_attr_emit(*afi, *snpa, nhop, updates, buf);
            }
            MpReachAttr::LinkState { nhop, updates } => {
                linkstate_attr_emit(nhop, updates, buf);
            }
            _ => {
                //
            }
        }
    }

    /// Paginating twin of [`attr_emit`](Self::attr_emit) for the families
    /// whose flush batches one attribute group per `UpdatePacket` (VPNv4,
    /// VPNv6, EVPN). Emits as many NLRIs as fit in a packet of
    /// `max_packet_size` octets given what `buf` already holds, leaves the
    /// rest queued for the next call, and returns the number written. Writes
    /// nothing and returns 0 when not even the first NLRI fits; families
    /// without a paginating emitter also return 0.
    pub fn attr_emit_mut(&mut self, buf: &mut BytesMut, max_packet_size: usize) -> usize {
        match self {
            MpReachAttr::Vpnv4(attr) => attr.attr_emit_mut(buf, max_packet_size),
            MpReachAttr::Vpnv6(attr) => attr.attr_emit_mut(buf, max_packet_size),
            MpReachAttr::Evpn {
                snpa,
                nhop,
                updates,
            } => evpn_attr_emit_mut(*snpa, nhop, updates, buf, max_packet_size, false),
            _ => 0,
        }
    }
}

impl MpReachAttr {
    pub fn parse_nlri_opt(input: &[u8], opt: Option<ParseOption>) -> nom::IResult<&[u8], Self> {
        if input.len() < size_of::<MpReachHeader>() {
            return Err(nom::Err::Error(make_error(input, ErrorKind::Eof)));
        }
        let (input, header) = MpReachHeader::parse_be(input)?;
        let add_path = if let Some(opt) = opt {
            opt.is_add_path_recv(header.afi, header.safi)
        } else {
            false
        };
        if header.afi == Afi::Ip && header.safi == Safi::MplsVpn {
            // VPNv4 next-hop (RFC 4364 §3.2): an 8-octet RD (always
            // zero on the wire) followed by the next-hop address.
            // Normally IPv4 (length 12), but RFC 8950 / RFC 9252 allow
            // an IPv6 next-hop (length 24, or 48 for global ||
            // link-local) when VPN-IPv4 NLRI rides an SRv6 underlay;
            // surface the global half.
            //
            // RFC 5549 encoded that IPv6 next-hop without the RDs, as 16
            // or 32 octets; RFC 8950 changed it to 24 / 48 (erratum
            // 5253). Pre-RFC 8950 implementations still send the old
            // form — Junos does by default, without `rfc8950-compliant`
            // — so accept it too: the length alone tells the forms apart,
            // and refusing it resets the session on every resend
            // (RFC 7606 §7.11).
            let (input, nhop) = match header.nhop_len {
                16 => {
                    let (input, addr) = be_u128(input)?;
                    (
                        input,
                        Vpnv4Nexthop {
                            rd: RouteDistinguisher::default(),
                            nhop: IpAddr::V6(Ipv6Addr::from(addr)),
                        },
                    )
                }
                32 => {
                    let (input, global) = be_u128(input)?;
                    let (input, _link_local) = be_u128(input)?;
                    (
                        input,
                        Vpnv4Nexthop {
                            rd: RouteDistinguisher::default(),
                            nhop: IpAddr::V6(Ipv6Addr::from(global)),
                        },
                    )
                }
                12 => {
                    let (input, rd) = RouteDistinguisher::parse_be(input)?;
                    let (input, addr) = be_u32(input)?;
                    (
                        input,
                        Vpnv4Nexthop {
                            rd,
                            nhop: IpAddr::V4(Ipv4Addr::from(addr)),
                        },
                    )
                }
                24 => {
                    let (input, rd) = RouteDistinguisher::parse_be(input)?;
                    let (input, addr) = be_u128(input)?;
                    (
                        input,
                        Vpnv4Nexthop {
                            rd,
                            nhop: IpAddr::V6(Ipv6Addr::from(addr)),
                        },
                    )
                }
                48 => {
                    let (input, rd) = RouteDistinguisher::parse_be(input)?;
                    let (input, global) = be_u128(input)?;
                    let (input, _ll_rd) = RouteDistinguisher::parse_be(input)?;
                    let (input, _link_local) = be_u128(input)?;
                    (
                        input,
                        Vpnv4Nexthop {
                            rd,
                            nhop: IpAddr::V6(Ipv6Addr::from(global)),
                        },
                    )
                }
                _ => return Err(nom::Err::Error(make_error(input, ErrorKind::LengthValue))),
            };
            let (input, snpa) = be_u8(input)?;
            let (_, updates) = parse_nlri_block(input, |i| Vpnv4Nlri::parse_nlri(i, add_path))?;
            let nlri = Vpnv4Reach {
                snpa,
                nhop,
                updates,
            };
            let mp_nlri = MpReachAttr::Vpnv4(nlri);
            return Ok((input, mp_nlri));
        }
        if header.afi == Afi::Ip6 && header.safi == Safi::MplsVpn {
            // VPNv6 next-hop (RFC 4659 §3.2): an 8-octet RD (always
            // zero on the wire) followed by the IPv6 address. The
            // 48-octet form carries global || link-local, each with its
            // own zero RD (RFC 8950 style); surface the global half.
            let (input, nhop) = match header.nhop_len {
                24 => {
                    let (input, rd) = RouteDistinguisher::parse_be(input)?;
                    let (input, addr) = be_u128(input)?;
                    (
                        input,
                        Vpnv6Nexthop {
                            rd,
                            nhop: Ipv6Addr::from(addr),
                        },
                    )
                }
                48 => {
                    let (input, rd) = RouteDistinguisher::parse_be(input)?;
                    let (input, global) = be_u128(input)?;
                    let (input, _ll_rd) = RouteDistinguisher::parse_be(input)?;
                    let (input, _link_local) = be_u128(input)?;
                    (
                        input,
                        Vpnv6Nexthop {
                            rd,
                            nhop: Ipv6Addr::from(global),
                        },
                    )
                }
                _ => return Err(nom::Err::Error(make_error(input, ErrorKind::LengthValue))),
            };
            let (input, snpa) = be_u8(input)?;
            let (_, updates) = parse_nlri_block(input, |i| Vpnv6Nlri::parse_nlri(i, add_path))?;
            let nlri = Vpnv6Reach {
                snpa,
                nhop,
                updates,
            };
            let mp_nlri = MpReachAttr::Vpnv6(nlri);
            return Ok((input, mp_nlri));
        }
        if header.afi == Afi::Ip && header.safi == Safi::Unicast {
            // RFC 8950 §3: once Extended Next Hop is negotiated, an
            // MP_REACH carrying IPv4 unicast NLRI may use either an
            // IPv4 next-hop (4 octets) or an IPv6 next-hop (16 octets,
            // or 32 octets carrying global || link-local). Receivers
            // SHOULD accept either length; for the 32-octet form, we
            // take the first 16 octets as the canonical next-hop —
            // the global half by convention, falling back to the
            // link-local when the sender only has one.
            let (input, nhop): (&[u8], IpAddr) = match header.nhop_len {
                4 => {
                    let (input, addr) = be_u32(input)?;
                    (input, IpAddr::V4(Ipv4Addr::from(addr)))
                }
                16 => {
                    let (input, addr) = be_u128(input)?;
                    (input, IpAddr::V6(Ipv6Addr::from(addr)))
                }
                32 => {
                    // Global || link-local; consume both, surface the
                    // global for now. PR D will revisit if best-path
                    // resolution wants the link-local explicitly.
                    let (input, global) = be_u128(input)?;
                    let (input, _link_local) = be_u128(input)?;
                    (input, IpAddr::V6(Ipv6Addr::from(global)))
                }
                _ => return Err(nom::Err::Error(make_error(input, ErrorKind::LengthValue))),
            };
            let (input, snpa) = be_u8(input)?;
            let (_, updates) = parse_nlri_block(input, |i| Ipv4Nlri::parse_nlri(i, add_path))?;
            let mp_nlri = MpReachAttr::Ipv4 {
                snpa,
                nhop,
                updates,
            };
            return Ok((input, mp_nlri));
        }
        if header.afi == Afi::Ip6 && header.safi == Safi::Unicast {
            // RFC 2545 §3: the next-hop is either a 16-octet global
            // address, or a 32-octet (global || link-local) pair. FRR and
            // most stacks send the 32-octet form on a shared link, so
            // accept both; the global address is used for best-path / FIB
            // (the link-local is ignored until v6 next-hop resolution
            // needs it).
            let (input, nhop) = match header.nhop_len {
                16 => {
                    let (input, global) = be_u128(input)?;
                    (input, Ipv6Addr::from(global))
                }
                32 => {
                    let (input, global) = be_u128(input)?;
                    let (input, _link_local) = be_u128(input)?;
                    (input, Ipv6Addr::from(global))
                }
                _ => return Err(nom::Err::Error(make_error(input, ErrorKind::LengthValue))),
            };
            let nhop = IpAddr::V6(nhop);
            let (input, snpa) = be_u8(input)?;
            let (_, updates) = parse_nlri_block(input, |i| Ipv6Nlri::parse_nlri(i, add_path))?;
            let mp_nlri = MpReachAttr::Ipv6 {
                snpa,
                nhop,
                updates,
            };
            return Ok((input, mp_nlri));
        }
        if header.afi == Afi::Ip && header.safi == Safi::MplsLabel {
            // RFC 3107 / RFC 8277 IPv4 Labeled-Unicast. The next-hop is
            // normally IPv4 (4 octets); RFC 8950 permits an IPv6
            // next-hop (16, or 32 carrying global || link-local — we
            // surface the global half).
            let (input, nhop): (&[u8], IpAddr) = match header.nhop_len {
                4 => {
                    let (input, addr) = be_u32(input)?;
                    (input, IpAddr::V4(Ipv4Addr::from(addr)))
                }
                16 => {
                    let (input, addr) = be_u128(input)?;
                    (input, IpAddr::V6(Ipv6Addr::from(addr)))
                }
                32 => {
                    let (input, global) = be_u128(input)?;
                    let (input, _link_local) = be_u128(input)?;
                    (input, IpAddr::V6(Ipv6Addr::from(global)))
                }
                _ => return Err(nom::Err::Error(make_error(input, ErrorKind::LengthValue))),
            };
            let (input, snpa) = be_u8(input)?;
            let (_, updates) = parse_nlri_block(input, |i| Labelv4Nlri::parse_nlri(i, add_path))?;
            let mp_nlri = MpReachAttr::Labelv4 {
                snpa,
                nhop,
                updates,
            };
            return Ok((input, mp_nlri));
        }
        if header.afi == Afi::Ip6 && header.safi == Safi::MplsLabel {
            // RFC 3107 / RFC 8277 IPv6 Labeled-Unicast, including RFC
            // 4798 6PE where the next-hop is an IPv4-mapped IPv6 address.
            // 16 octets, or 32 carrying global || link-local.
            let (input, nhop): (&[u8], IpAddr) = match header.nhop_len {
                16 => {
                    let (input, addr) = be_u128(input)?;
                    (input, IpAddr::V6(Ipv6Addr::from(addr)))
                }
                32 => {
                    let (input, global) = be_u128(input)?;
                    let (input, _link_local) = be_u128(input)?;
                    (input, IpAddr::V6(Ipv6Addr::from(global)))
                }
                _ => return Err(nom::Err::Error(make_error(input, ErrorKind::LengthValue))),
            };
            let (input, snpa) = be_u8(input)?;
            let (_, updates) = parse_nlri_block(input, |i| Labelv6Nlri::parse_nlri(i, add_path))?;
            let mp_nlri = MpReachAttr::Labelv6 {
                snpa,
                nhop,
                updates,
            };
            return Ok((input, mp_nlri));
        }
        if header.afi == Afi::L2vpn && header.safi == Safi::Evpn {
            // Nexthop can be IPv4 or IPv6 address.
            if header.nhop_len != 4 && header.nhop_len != 16 {
                return Err(nom::Err::Error(make_error(input, ErrorKind::LengthValue)));
            }
            let (input, nhop) = if header.nhop_len == 4 {
                let (input, addr) = be_u32(input)?;
                let nhop: IpAddr = IpAddr::V4(Ipv4Addr::from(addr));
                (input, nhop)
            } else {
                let (input, addr) = be_u128(input)?;
                let nhop: IpAddr = IpAddr::V6(Ipv6Addr::from(addr));
                (input, nhop)
            };
            let (input, snpa) = be_u8(input)?;

            // EVPN
            let (input, updates) = parse_nlri_block(input, |i| EvpnRoute::parse_nlri(i, add_path))?;

            let mp_nlri = MpReachAttr::Evpn {
                snpa,
                nhop,
                updates,
            };
            return Ok((input, mp_nlri));
        }
        if (header.afi == Afi::Ip || header.afi == Afi::Ip6) && header.safi == Safi::Mup {
            // draft-ietf-bess-mup-safi §11: MUP nexthop matches the underlying IP
            // SAFI's. Accept 4 (IPv4), 16 (IPv6 single), or 32 (IPv6
            // global || link-local — RFC 8950 style), and surface the
            // global half. Anything else is malformed.
            let (input, nhop): (&[u8], IpAddr) = match header.nhop_len {
                4 => {
                    let (input, addr) = be_u32(input)?;
                    (input, IpAddr::V4(Ipv4Addr::from(addr)))
                }
                16 => {
                    let (input, addr) = be_u128(input)?;
                    (input, IpAddr::V6(Ipv6Addr::from(addr)))
                }
                32 => {
                    let (input, global) = be_u128(input)?;
                    let (input, _link_local) = be_u128(input)?;
                    (input, IpAddr::V6(Ipv6Addr::from(global)))
                }
                _ => return Err(nom::Err::Error(make_error(input, ErrorKind::LengthValue))),
            };
            let (input, snpa) = be_u8(input)?;
            let (input, updates) =
                parse_nlri_block(input, |i| MupRoute::parse(i, add_path, header.afi))?;
            let mp_nlri = MpReachAttr::Mup {
                afi: header.afi,
                snpa,
                nhop,
                updates,
            };
            return Ok((input, mp_nlri));
        }
        if header.afi == Afi::Ip && header.safi == Safi::Rtc {
            // Nexthop can be IPv4 or IPv6 address.
            if header.nhop_len != 4 && header.nhop_len != 16 {
                return Err(nom::Err::Error(make_error(input, ErrorKind::LengthValue)));
            }
            let (input, nhop) = if header.nhop_len == 4 {
                let (input, addr) = be_u32(input)?;
                let nhop: IpAddr = IpAddr::V4(Ipv4Addr::from(addr));
                (input, nhop)
            } else {
                let (input, addr) = be_u128(input)?;
                let nhop: IpAddr = IpAddr::V6(Ipv6Addr::from(addr));
                (input, nhop)
            };
            let (input, snpa) = be_u8(input)?;
            let (input, updates) = parse_nlri_block(input, |i| Rtcv4::parse_nlri(i, add_path))?;
            let nlri = Rtcv4Reach {
                snpa,
                nhop,
                updates,
            };
            let rtc_nlri = MpReachAttr::Rtcv4(nlri);
            return Ok((input, rtc_nlri));
        }
        if (header.afi == Afi::Ip || header.afi == Afi::Ip6) && header.safi == Safi::Flowspec {
            // RFC 8955 §4.2.2 / RFC 8956 §4: a Flow Specification
            // MP_REACH carries no useful next-hop (the sender sets
            // Next-Hop Length to 0). RFC 4760 §3 still mandates the
            // Next-Hop-Length octet and the reserved (SNPA count) octet,
            // so honour whatever length was advertised, then the
            // reserved octet, then parse the NLRIs.
            let (input, _nhop) = take(header.nhop_len as usize).parse(input)?;
            let (input, _snpa) = be_u8(input)?;
            let (input, updates) =
                parse_nlri_block(input, |i| FlowspecNlri::parse(i, add_path, header.afi))?;
            let mp_nlri = MpReachAttr::Flowspec {
                afi: header.afi,
                updates,
            };
            return Ok((input, mp_nlri));
        }
        if header.afi == Afi::Ip6 && header.safi == Safi::Rtc {
            // Nexthop can be IPv4 or IPv6 address.
            if header.nhop_len != 4 && header.nhop_len != 16 {
                return Err(nom::Err::Error(make_error(input, ErrorKind::LengthValue)));
            }
            let (input, nhop) = if header.nhop_len == 4 {
                let (input, addr) = be_u32(input)?;
                let nhop: IpAddr = IpAddr::V4(Ipv4Addr::from(addr));
                (input, nhop)
            } else {
                let (input, addr) = be_u128(input)?;
                let nhop: IpAddr = IpAddr::V6(Ipv6Addr::from(addr));
                (input, nhop)
            };
            let (input, snpa) = be_u8(input)?;
            let (input, updates) = parse_nlri_block(input, |i| Rtcv6::parse_nlri(i, add_path))?;
            let nlri = Rtcv6Reach {
                snpa,
                nhop,
                updates,
            };
            let rtc_nlri = MpReachAttr::Rtcv6(nlri);
            return Ok((input, rtc_nlri));
        }
        if (header.afi == Afi::Ip || header.afi == Afi::Ip6) && header.safi == Safi::SrTePolicy {
            // RFC 9830 §2.1: the MP_REACH next-hop is a 4-octet IPv4 or
            // 16-octet IPv6 address, independent of the SR Policy AFI.
            // Accept the RFC 8950 32-octet (global || link-local) form
            // too and surface the global half, mirroring the other SAFIs.
            let (input, nhop): (&[u8], IpAddr) = match header.nhop_len {
                4 => {
                    let (input, addr) = be_u32(input)?;
                    (input, IpAddr::V4(Ipv4Addr::from(addr)))
                }
                16 => {
                    let (input, addr) = be_u128(input)?;
                    (input, IpAddr::V6(Ipv6Addr::from(addr)))
                }
                32 => {
                    let (input, global) = be_u128(input)?;
                    let (input, _link_local) = be_u128(input)?;
                    (input, IpAddr::V6(Ipv6Addr::from(global)))
                }
                _ => return Err(nom::Err::Error(make_error(input, ErrorKind::LengthValue))),
            };
            let (input, snpa) = be_u8(input)?;
            let (input, updates) =
                parse_nlri_block(input, |i| SrPolicyNlri::parse(i, add_path, header.afi))?;
            let mp_nlri = MpReachAttr::SrPolicy {
                afi: header.afi,
                snpa,
                nhop,
                updates,
            };
            return Ok((input, mp_nlri));
        }
        if header.afi == Afi::LinkState && header.safi == Safi::LinkState {
            // Next-hop is a 4-octet (IPv4) or 16-octet (IPv6) address.
            if header.nhop_len != 4 && header.nhop_len != 16 {
                return Err(nom::Err::Error(make_error(input, ErrorKind::LengthValue)));
            }
            let (input, nhop) = if header.nhop_len == 4 {
                let (input, addr) = be_u32(input)?;
                (input, IpAddr::V4(Ipv4Addr::from(addr)))
            } else {
                let (input, addr) = be_u128(input)?;
                (input, IpAddr::V6(Ipv6Addr::from(addr)))
            };
            let (input, _snpa) = be_u8(input)?;
            let (input, updates) = parse_nlri_block(input, |i| BgpLsNlri::parse(i, add_path))?;
            return Ok((input, MpReachAttr::LinkState { nhop, updates }));
        }
        Err(nom::Err::Error(make_error(input, ErrorKind::NoneOf)))
    }
}

// Not used.
impl ParseBe<MpReachAttr> for MpReachAttr {
    fn parse_be(input: &[u8]) -> nom::IResult<&[u8], Self> {
        Self::parse_nlri_opt(input, None)
    }
}

impl fmt::Display for MpReachAttr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use MpReachAttr::*;
        match self {
            Ipv4 {
                snpa: _,
                nhop,
                updates,
            } => {
                for update in updates.iter() {
                    writeln!(f, "{}:{} => {}", update.id, update.prefix, nhop)?;
                }
            }
            Ipv6 {
                snpa: _,
                nhop,
                updates,
            } => {
                for update in updates.iter() {
                    writeln!(f, "{}:{} => {}", update.id, update.prefix, nhop)?;
                }
            }
            Vpnv4(nlri) => {
                for update in nlri.updates.iter() {
                    writeln!(
                        f,
                        " {}:[{}]:{}",
                        update.nlri.id, update.rd, update.nlri.prefix,
                    )?;
                }
            }
            Vpnv6(nlri) => {
                for update in nlri.updates.iter() {
                    writeln!(
                        f,
                        " {}:[{}]:{}",
                        update.nlri.id, update.rd, update.nlri.prefix,
                    )?;
                }
            }
            Evpn {
                snpa: _,
                nhop: _,
                updates,
            } => {
                for update in updates.iter() {
                    match update {
                        EvpnRoute::EthernetAd(v) => {
                            writeln!(
                                f,
                                " [{}] ethernet-ad esi:{} tag:{} label:{}",
                                v.rd,
                                esi_display(&v.esi),
                                v.ether_tag,
                                v.label
                            )?;
                        }
                        EvpnRoute::EthernetSeg(v) => {
                            writeln!(
                                f,
                                " [{}] ethernet-segment esi:{} orig:{}",
                                v.rd,
                                esi_display(&v.esi),
                                v.orig
                            )?;
                        }
                        EvpnRoute::Mac(v) => {
                            writeln!(
                                f,
                                " [{}] VNI:{}, MAC:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}",
                                v.rd,
                                v.vni,
                                v.mac[0],
                                v.mac[1],
                                v.mac[2],
                                v.mac[3],
                                v.mac[4],
                                v.mac[5],
                            )?;
                        }
                        EvpnRoute::Multicast(v) => {
                            writeln!(f, " [{}] {}:{}", v.rd, v.ether_tag, v.addr)?;
                        }
                        EvpnRoute::Prefix(v) => {
                            writeln!(f, " [{}] {} label:{}", v.rd, v.prefix, v.label)?;
                        }
                        EvpnRoute::Smet(v) => {
                            let src = v.src.map_or_else(|| "*".to_string(), |s| s.to_string());
                            writeln!(f, " [{}] SMET ({},{}) orig:{}", v.rd, src, v.grp, v.orig)?;
                        }
                        EvpnRoute::IgmpJoinSync(v) => {
                            let src = v.src.map_or_else(|| "*".to_string(), |s| s.to_string());
                            writeln!(
                                f,
                                " [{}] igmp-join-sync ({},{}) esi:{} orig:{}",
                                v.rd,
                                src,
                                v.grp,
                                esi_display(&v.esi),
                                v.orig
                            )?;
                        }
                        EvpnRoute::IgmpLeaveSync(v) => {
                            let src = v.src.map_or_else(|| "*".to_string(), |s| s.to_string());
                            writeln!(
                                f,
                                " [{}] igmp-leave-sync ({},{}) esi:{} orig:{}",
                                v.rd,
                                src,
                                v.grp,
                                esi_display(&v.esi),
                                v.orig
                            )?;
                        }
                        EvpnRoute::PerRegionImet(v) => {
                            writeln!(f, " [{}] per-region-imet tag:{}", v.rd, v.ether_tag)?;
                        }
                        EvpnRoute::SPmsi(v) => {
                            writeln!(
                                f,
                                " [{}] s-pmsi tag:{} orig:{}",
                                v.rd, v.ether_tag, v.originator
                            )?;
                        }
                        EvpnRoute::LeafAd(v) => {
                            writeln!(f, " leaf-ad orig:{}", v.originator)?;
                        }
                    }
                }
            }
            Mup {
                afi,
                snpa: _,
                nhop,
                updates,
            } => {
                for update in updates.iter() {
                    writeln!(
                        f,
                        " {afi}/MUP rt={:?} arch={:?} body={}B => {nhop}",
                        update.route_type(),
                        update.architecture(),
                        update.body_len()
                    )?;
                }
            }
            Flowspec { afi, updates } => {
                for update in updates.iter() {
                    writeln!(f, " {afi}/flowspec {update}")?;
                }
            }
            Labelv4 {
                snpa: _,
                nhop,
                updates,
            } => {
                for update in updates.iter() {
                    writeln!(f, " {update} => {nhop}")?;
                }
            }
            Labelv6 {
                snpa: _,
                nhop,
                updates,
            } => {
                for update in updates.iter() {
                    writeln!(f, " {update} => {nhop}")?;
                }
            }
            SrPolicy {
                afi,
                snpa: _,
                nhop,
                updates,
            } => {
                for update in updates.iter() {
                    writeln!(
                        f,
                        " {afi}/SR-Policy color={} endpoint={} disc={} => {nhop}",
                        update.color, update.endpoint, update.distinguisher,
                    )?;
                }
            }
            LinkState { nhop, updates } => {
                for nlri in updates.iter() {
                    writeln!(
                        f,
                        " LS type={} proto={:?} => {nhop}",
                        nlri.nlri_type(),
                        nlri.protocol_id()
                    )?;
                }
            }
            _ => {
                //
            }
        }
        Ok(())
    }
}

impl fmt::Debug for MpReachAttr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self}")
    }
}

/// Serialize an `MpReachAttr::Evpn { snpa, nhop, updates }` as a
/// complete `MP_REACH_NLRI` path attribute (header + value).
///
/// Wire format (RFC 4760 §3 + RFC 7432 §7):
/// ```text
///   AFI  (2 octets) = 25 (L2VPN)
///   SAFI (1 octet)  = 70 (EVPN)
///   Nexthop Length (1 octet) = 4 or 16
///   Nexthop Address
///   Reserved / SNPA (1 octet) = 0
///   NLRIs (one or more EvpnRoute encodings)
/// ```
///
/// The value is buffered first so the attribute length can be set
/// before writing the header — extended (2-byte) length is used when
/// the value exceeds 255 octets, matching the convention used by
/// `Vpnv4Reach::attr_emit_mut`.
/// Serialize an `MpReachAttr::Ipv6 { nhop, updates }` as a complete
/// MP_REACH_NLRI path attribute (header + value). IPv6 unicast has no
/// legacy NLRI field, so this is the only encode path.
///
/// Wire format (RFC 4760 §3 + RFC 2545 §3):
/// ```text
///   AFI  (2) = 2 (IPv6)
///   SAFI (1) = 1 (Unicast)
///   Next-Hop Length (1) = 16
///   Next-Hop (16, global IPv6)
///   SNPA (1) = 0
///   NLRI  (one or more Ipv6Nlri encodings)
/// ```
pub(crate) fn ipv6_attr_emit(nhop: &IpAddr, updates: &[Ipv6Nlri], buf: &mut BytesMut) {
    let mut value = BytesMut::new();
    value.put_u16(u16::from(Afi::Ip6));
    value.put_u8(u8::from(Safi::Unicast));
    // RFC 2545: a 16-octet global IPv6 next-hop. A v4 next-hop here is
    // a caller bug; emit a zeroed 16-octet next-hop rather than a
    // malformed length so the receiver drops the route cleanly.
    value.put_u8(16);
    match nhop {
        IpAddr::V6(v6) => value.put(&v6.octets()[..]),
        IpAddr::V4(_) => value.put(&[0u8; 16][..]),
    }
    // SNPA.
    value.put_u8(0);
    for nlri in updates {
        nlri.nlri_emit(&mut value);
    }

    let len = value.len();
    let extended = len > 255;
    let flags = if extended {
        AttrFlags::new().with_optional(true).with_extended(true)
    } else {
        AttrFlags::new().with_optional(true)
    };
    buf.put_u8(flags.into());
    buf.put_u8(AttrType::MpReachNlri.into());
    if extended {
        buf.put_u16(len as u16);
    } else {
        buf.put_u8(len as u8);
    }
    buf.put(&value[..]);
}

/// Write the EVPN MP_REACH_NLRI value preamble (AFI/SAFI, next-hop, SNPA)
/// into `value`.
fn evpn_value_preamble(nhop: &IpAddr, value: &mut BytesMut) {
    value.put_u16(u16::from(Afi::L2vpn));
    value.put_u8(u8::from(Safi::Evpn));
    match nhop {
        IpAddr::V4(v4) => {
            value.put_u8(4);
            value.put(&v4.octets()[..]);
        }
        IpAddr::V6(v6) => {
            value.put_u8(16);
            value.put(&v6.octets()[..]);
        }
    }
    // Reserved / SNPA byte, always zero per RFC 4760 §3.
    value.put_u8(0);
}

pub(crate) fn evpn_attr_emit(_snpa: u8, nhop: &IpAddr, updates: &[EvpnRoute], buf: &mut BytesMut) {
    let mut value = BytesMut::new();
    evpn_value_preamble(nhop, &mut value);
    for r in updates {
        r.nlri_emit(&mut value);
    }
    put_mp_reach_attr(buf, &value);
}

/// Paginating twin of [`evpn_attr_emit`]: emit the EVPN MP_REACH_NLRI
/// attribute with as many leading routes from `updates` as fit in a packet
/// of `max_packet_size` octets given what `buf` already holds, remove the
/// emitted routes from `updates` (order preserved) and return their count.
/// Writes nothing and returns 0 when even the first route does not fit.
pub(crate) fn evpn_attr_emit_mut(
    _snpa: u8,
    nhop: &IpAddr,
    updates: &mut Vec<EvpnRoute>,
    buf: &mut BytesMut,
    max_packet_size: usize,
    mpls: bool,
) -> usize {
    let budget = max_packet_size.saturating_sub(buf.len() + MP_REACH_HEADER_LEN);
    let mut value = BytesMut::new();
    evpn_value_preamble(nhop, &mut value);

    // EVPN NLRIs vary in size by route type and address family, so
    // measure each one by encoding it rather than estimating.
    let mut emitted = 0;
    let mut nlri = BytesMut::new();
    for r in updates.iter() {
        nlri.clear();
        r.emit_service_nlri(&mut nlri, mpls);
        if value.len() + nlri.len() > budget {
            break;
        }
        value.put(&nlri[..]);
        emitted += 1;
    }
    if emitted == 0 {
        return 0;
    }
    updates.drain(..emitted);
    put_mp_reach_attr(buf, &value);
    emitted
}

/// Serialize an `MpReachAttr::Mup { afi, snpa, nhop, updates }` as a
/// complete `MP_REACH_NLRI` path attribute (header + value).
///
/// Wire format (RFC 4760 §3 + draft-ietf-bess-mup-safi §11):
/// ```text
///   AFI  (2 octets) = 1 (IPv4) or 2 (IPv6)
///   SAFI (1 octet)  = 85 (MUP)
///   Nexthop Length (1 octet) = 4 or 16
///   Nexthop Address
///   Reserved / SNPA (1 octet) = 0
///   NLRIs (zero or more MupRoute encodings)
/// ```
///
/// Nexthop is encoded per the address family of `nhop` (`IpAddr::V4`
/// → 4 octets, `IpAddr::V6` → 16 octets); senders that need the
/// 32-octet "global || link-local" form will be added when a caller
/// asks for it (the emit side is single-address for now).
pub(crate) fn mup_attr_emit(
    afi: Afi,
    _snpa: u8,
    nhop: &IpAddr,
    updates: &[MupRoute],
    buf: &mut BytesMut,
) {
    let mut value = BytesMut::new();
    value.put_u16(u16::from(afi));
    value.put_u8(u8::from(Safi::Mup));
    match nhop {
        IpAddr::V4(v4) => {
            value.put_u8(4);
            value.put(&v4.octets()[..]);
        }
        IpAddr::V6(v6) => {
            value.put_u8(16);
            value.put(&v6.octets()[..]);
        }
    }
    value.put_u8(0);
    for r in updates {
        r.nlri_emit(&mut value);
    }

    let len = value.len();
    let extended = len > 255;
    let flags = if extended {
        AttrFlags::new().with_optional(true).with_extended(true)
    } else {
        AttrFlags::new().with_optional(true)
    };
    buf.put_u8(flags.into());
    buf.put_u8(AttrType::MpReachNlri.into());
    if extended {
        buf.put_u16(len as u16);
    } else {
        buf.put_u8(len as u8);
    }
    buf.put(&value[..]);
}

/// Serialize an `MpReachAttr::Flowspec { afi, updates }` as a complete
/// `MP_REACH_NLRI` path attribute (header + value).
///
/// Wire format (RFC 4760 §3 + RFC 8955 §4.2.2):
/// ```text
///   AFI  (2 octets) = 1 (IPv4) or 2 (IPv6)
///   SAFI (1 octet)  = 133 (Flow Specification)
///   Next-Hop Length (1 octet) = 0   (no next-hop for flow specs)
///   Reserved / SNPA (1 octet) = 0
///   NLRIs (one or more FlowspecNlri encodings)
/// ```
pub(crate) fn flowspec_attr_emit(afi: Afi, updates: &[FlowspecNlri], buf: &mut BytesMut) {
    let mut value = BytesMut::new();
    value.put_u16(u16::from(afi));
    value.put_u8(u8::from(Safi::Flowspec));
    // Next-Hop Length = 0 (no next-hop), then the reserved/SNPA octet.
    value.put_u8(0);
    value.put_u8(0);
    for nlri in updates {
        nlri.nlri_emit(&mut value);
    }

    let len = value.len();
    let extended = len > 255;
    let flags = if extended {
        AttrFlags::new().with_optional(true).with_extended(true)
    } else {
        AttrFlags::new().with_optional(true)
    };
    buf.put_u8(flags.into());
    buf.put_u8(AttrType::MpReachNlri.into());
    if extended {
        buf.put_u16(len as u16);
    } else {
        buf.put_u8(len as u8);
    }
    buf.put(&value[..]);
}

/// Serialize an `MpReachAttr::Labelv4 { snpa, nhop, updates }` as a
/// complete `MP_REACH_NLRI` path attribute (header + value).
///
/// Wire format (RFC 4760 §3 + RFC 3107 / RFC 8277):
/// ```text
///   AFI  (2 octets) = 1 (IPv4)
///   SAFI (1 octet)  = 4 (MPLS Label)
///   Nexthop Length (1 octet) = 4 (IPv4) or 16 (IPv6, RFC 8950)
///   Nexthop Address
///   Reserved / SNPA (1 octet) = 0
///   NLRIs (one or more Labelv4Nlri encodings: label + prefix)
/// ```
pub(crate) fn labelv4_attr_emit(
    _snpa: u8,
    nhop: &IpAddr,
    updates: &[Labelv4Nlri],
    buf: &mut BytesMut,
) {
    let mut value = BytesMut::new();
    value.put_u16(u16::from(Afi::Ip));
    value.put_u8(u8::from(Safi::MplsLabel));
    match nhop {
        IpAddr::V4(v4) => {
            value.put_u8(4);
            value.put(&v4.octets()[..]);
        }
        IpAddr::V6(v6) => {
            value.put_u8(16);
            value.put(&v6.octets()[..]);
        }
    }
    // Reserved / SNPA byte, always zero per RFC 4760 §3.
    value.put_u8(0);
    for nlri in updates {
        nlri.nlri_emit(&mut value);
    }

    let len = value.len();
    let extended = len > 255;
    let flags = if extended {
        AttrFlags::new().with_optional(true).with_extended(true)
    } else {
        AttrFlags::new().with_optional(true)
    };
    buf.put_u8(flags.into());
    buf.put_u8(AttrType::MpReachNlri.into());
    if extended {
        buf.put_u16(len as u16);
    } else {
        buf.put_u8(len as u8);
    }
    buf.put(&value[..]);
}

/// Serialize an `MpReachAttr::Labelv6 { snpa, nhop, updates }` as a
/// complete `MP_REACH_NLRI` path attribute (header + value), AFI 2 /
/// SAFI 4. Per RFC 4798 (6PE), an IPv4 `nhop` is emitted as its
/// IPv4-mapped IPv6 form (`::ffff:a.b.c.d`), so the next-hop is always
/// 16 octets on the wire.
pub(crate) fn labelv6_attr_emit(
    _snpa: u8,
    nhop: &IpAddr,
    updates: &[Labelv6Nlri],
    buf: &mut BytesMut,
) {
    let mut value = BytesMut::new();
    value.put_u16(u16::from(Afi::Ip6));
    value.put_u8(u8::from(Safi::MplsLabel));
    value.put_u8(16);
    match nhop {
        IpAddr::V6(v6) => value.put(&v6.octets()[..]),
        IpAddr::V4(v4) => value.put(&v4.to_ipv6_mapped().octets()[..]),
    }
    // Reserved / SNPA byte, always zero per RFC 4760 §3.
    value.put_u8(0);
    for nlri in updates {
        nlri.nlri_emit(&mut value);
    }

    let len = value.len();
    let extended = len > 255;
    let flags = if extended {
        AttrFlags::new().with_optional(true).with_extended(true)
    } else {
        AttrFlags::new().with_optional(true)
    };
    buf.put_u8(flags.into());
    buf.put_u8(AttrType::MpReachNlri.into());
    if extended {
        buf.put_u16(len as u16);
    } else {
        buf.put_u8(len as u8);
    }
    buf.put(&value[..]);
}

/// Serialize an `MpReachAttr::SrPolicy { afi, snpa, nhop, updates }` as
/// a complete `MP_REACH_NLRI` path attribute (header + value).
///
/// Wire format (RFC 4760 §3 + RFC 9830 §2.1):
/// ```text
///   AFI  (2 octets) = 1 (IPv4 endpoint) or 2 (IPv6 endpoint)
///   SAFI (1 octet)  = 73 (SR Policy)
///   Nexthop Length (1 octet) = 4 or 16
///   Nexthop Address
///   Reserved / SNPA (1 octet) = 0
///   NLRIs (zero or more SrPolicyNlri encodings)
/// ```
///
/// The next-hop family follows `nhop` (`IpAddr::V4` → 4 octets,
/// `IpAddr::V6` → 16 octets) and is independent of the SR Policy AFI.
pub(crate) fn srpolicy_attr_emit(
    afi: Afi,
    _snpa: u8,
    nhop: &IpAddr,
    updates: &[SrPolicyNlri],
    buf: &mut BytesMut,
) {
    let mut value = BytesMut::new();
    value.put_u16(u16::from(afi));
    value.put_u8(u8::from(Safi::SrTePolicy));
    match nhop {
        IpAddr::V4(v4) => {
            value.put_u8(4);
            value.put(&v4.octets()[..]);
        }
        IpAddr::V6(v6) => {
            value.put_u8(16);
            value.put(&v6.octets()[..]);
        }
    }
    value.put_u8(0); // SNPA
    for r in updates {
        r.nlri_emit(&mut value, false);
    }

    let len = value.len();
    let extended = len > 255;
    let flags = if extended {
        AttrFlags::new().with_optional(true).with_extended(true)
    } else {
        AttrFlags::new().with_optional(true)
    };
    buf.put_u8(flags.into());
    buf.put_u8(AttrType::MpReachNlri.into());
    if extended {
        buf.put_u16(len as u16);
    } else {
        buf.put_u8(len as u8);
    }
    buf.put(&value[..]);
}

/// Serialize an `MpReachAttr::LinkState { nhop, updates }` as a complete
/// `MP_REACH_NLRI` path attribute (RFC 9552 §5.2): AFI 16388, SAFI 71, the
/// next-hop (4 or 16 octets, §5.5), a zero SNPA count, then the Link-State NLRIs.
pub(crate) fn linkstate_attr_emit(nhop: &IpAddr, updates: &[BgpLsNlri], buf: &mut BytesMut) {
    let mut value = BytesMut::new();
    value.put_u16(u16::from(Afi::LinkState));
    value.put_u8(u8::from(Safi::LinkState));
    match nhop {
        IpAddr::V4(a) => {
            value.put_u8(4);
            value.put_slice(&a.octets());
        }
        IpAddr::V6(a) => {
            value.put_u8(16);
            value.put_slice(&a.octets());
        }
    }
    value.put_u8(0); // Reserved (SNPA count).
    for nlri in updates {
        crate::bgpls_nlri_emit(&mut value, nlri);
    }

    let len = value.len();
    let extended = len > 255;
    let flags = if extended {
        AttrFlags::new().with_optional(true).with_extended(true)
    } else {
        AttrFlags::new().with_optional(true)
    };
    buf.put_u8(flags.into());
    buf.put_u8(AttrType::MpReachNlri.into());
    if extended {
        buf.put_u16(len as u16);
    } else {
        buf.put_u8(len as u8);
    }
    buf.put(&value[..]);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A malformed NLRI must fail the whole block rather than silently
    /// truncating it. Regression: every arm read its NLRI with a bare
    /// `many0_complete` and discarded the leftover, so `[valid, malformed]`
    /// parsed as `Ok([valid])` — the peer believed it advertised routes we
    /// never installed, and nothing anywhere raised an error. RFC 7606 §3(j)
    /// requires the session-reset approach when the affected routes cannot be
    /// determined, which is exactly the case once an NLRI fails to parse.
    #[test]
    fn malformed_nlri_fails_the_block_instead_of_truncating_it() {
        // afi=1 safi=1, nhop_len=4, nhop 192.0.2.1, snpa=0, then the NLRI:
        //   [24, 10,0,0]    -> 10.0.0.0/24, valid
        //   [33, 1,2,3,4,5] -> prefix length 33 exceeds 32, malformed
        let payload = [
            0x00u8, 0x01, 0x01, 0x04, 0xC0, 0x00, 0x02, 0x01, 0x00, //
            24, 10, 0, 0, //
            33, 1, 2, 3, 4, 5,
        ];
        assert!(
            MpReachAttr::parse_nlri_opt(&payload, None).is_err(),
            "a malformed NLRI must not be swallowed with the rest of the block"
        );

        // The same block without the malformed entry still parses, so the check
        // rejects only genuinely short-stopping blocks.
        let ok = [
            0x00u8, 0x01, 0x01, 0x04, 0xC0, 0x00, 0x02, 0x01, 0x00, 24, 10, 0, 0,
        ];
        let (_, attr) = MpReachAttr::parse_nlri_opt(&ok, None).expect("well-formed must parse");
        match attr {
            MpReachAttr::Ipv4 { updates, .. } => assert_eq!(updates.len(), 1),
            other => panic!("expected Ipv4, got {other:?}"),
        }
    }

    /// Hand-rolled MP_REACH value (no attr header — `parse_nlri_opt`
    /// reads just the inner value): AFI + SAFI + nhop_len + nhop +
    /// SNPA + NLRI.
    fn build(afi: u16, safi: u8, nhop: &[u8], nlri: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&afi.to_be_bytes());
        v.push(safi);
        v.push(nhop.len() as u8);
        v.extend_from_slice(nhop);
        v.push(0); // SNPA
        v.extend_from_slice(nlri);
        v
    }

    /// One IPv4 prefix `10.0.0.0/24` in compact NLRI form: 1-octet
    /// prefix length followed by the high-order 3 octets.
    fn nlri_10_24() -> Vec<u8> {
        vec![24, 10, 0, 0]
    }

    #[test]
    fn rfc8950_ipv4_with_v6_link_local_nexthop() {
        // Single 16-octet IPv6 next-hop (link-local), AFI=1, SAFI=1.
        let nhop: Ipv6Addr = "fe80::1".parse().unwrap();
        let value = build(1, 1, &nhop.octets(), &nlri_10_24());
        let (_rest, mp) = MpReachAttr::parse_nlri_opt(&value, None).expect("must parse");
        match mp {
            MpReachAttr::Ipv4 { nhop, updates, .. } => {
                assert_eq!(nhop, IpAddr::V6("fe80::1".parse().unwrap()));
                assert_eq!(updates.len(), 1);
                assert_eq!(updates[0].prefix.to_string(), "10.0.0.0/24");
            }
            other => panic!("expected Ipv4, got {:?}", other),
        }
    }

    #[test]
    fn rfc8950_ipv4_with_dual_v6_nexthop_takes_global() {
        // 32-octet form: global || link-local. We expose the global.
        let global: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let ll: Ipv6Addr = "fe80::1".parse().unwrap();
        let mut nhop = global.octets().to_vec();
        nhop.extend_from_slice(&ll.octets());
        let value = build(1, 1, &nhop, &nlri_10_24());
        let (_rest, mp) = MpReachAttr::parse_nlri_opt(&value, None).expect("must parse");
        match mp {
            MpReachAttr::Ipv4 { nhop, .. } => {
                assert_eq!(nhop, IpAddr::V6("2001:db8::1".parse().unwrap()));
            }
            other => panic!("expected Ipv4, got {:?}", other),
        }
    }

    #[test]
    fn rfc8950_ipv4_with_v4_nexthop_still_decodes() {
        // 4-octet IPv4 next-hop is the pre-8950 native case — keep
        // accepting it.
        let nhop: Ipv4Addr = "192.0.2.1".parse().unwrap();
        let value = build(1, 1, &nhop.octets(), &nlri_10_24());
        let (_rest, mp) = MpReachAttr::parse_nlri_opt(&value, None).expect("must parse");
        match mp {
            MpReachAttr::Ipv4 { nhop, .. } => {
                assert_eq!(nhop, IpAddr::V4("192.0.2.1".parse().unwrap()));
            }
            other => panic!("expected Ipv4, got {:?}", other),
        }
    }

    /// MUP NLRI body: Architecture=1, Route Type, Length, payload bytes.
    fn mup_nlri(route_type: u16, payload: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.push(0x01); // architecture = 5G
        v.extend_from_slice(&route_type.to_be_bytes());
        v.push(payload.len() as u8);
        v.extend_from_slice(payload);
        v
    }

    /// Minimal ISD body: 8 zero RD bytes + plen=0 (default route).
    /// AFI-agnostic at plen=0, so safe to reuse for both v4 and v6.
    fn min_isd_body() -> Vec<u8> {
        let mut v = vec![0u8; 8];
        v.push(0); // plen=0 → no prefix bytes follow
        v
    }

    /// Minimal DSD body for the IPv4 outer AFI: 8 RD + 4 zero address bytes.
    fn min_dsd_body_v4() -> Vec<u8> {
        vec![0u8; 8 + 4]
    }

    /// Minimal T1ST body for the IPv6 outer AFI (its only caller): RD(8),
    /// plen=0 (no prefix), TEID(4), QFI(1), ep_len=128, endpoint(16),
    /// src_len=0. The endpoint length must equal the AFI host width and
    /// the source-address-length octet is mandatory (draft-ietf-bess-mup-safi §3.2.1).
    fn min_t1st_body() -> Vec<u8> {
        let mut v = vec![0u8; 8]; // RD
        v.push(0); // plen
        v.extend_from_slice(&[0; 4]); // TEID
        v.push(0); // QFI
        v.push(128); // ep_len (IPv6 host width)
        v.extend_from_slice(&[0; 16]); // endpoint
        v.push(0); // src_len = 0 (no source)
        v
    }

    #[test]
    fn mup_ipv4_round_trip_via_parse_nlri_opt() {
        let nhop: Ipv4Addr = "192.0.2.1".parse().unwrap();
        let mut nlri = mup_nlri(1, &min_isd_body());
        nlri.extend_from_slice(&mup_nlri(2, &min_dsd_body_v4()));
        let value = build(1, 85, &nhop.octets(), &nlri);
        let (_rest, mp) = MpReachAttr::parse_nlri_opt(&value, None).expect("must parse");
        match mp {
            MpReachAttr::Mup {
                afi, nhop, updates, ..
            } => {
                assert_eq!(afi, Afi::Ip);
                assert_eq!(nhop, IpAddr::V4("192.0.2.1".parse().unwrap()));
                assert_eq!(updates.len(), 2);
                assert!(matches!(updates[0], MupRoute::Isd { .. }));
                assert!(matches!(updates[1], MupRoute::Dsd { .. }));
            }
            other => panic!("expected Mup, got {other:?}"),
        }
    }

    #[test]
    fn mup_ipv6_round_trip_via_parse_nlri_opt() {
        let nhop: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let nlri = mup_nlri(3, &min_t1st_body());
        let value = build(2, 85, &nhop.octets(), &nlri);
        let (_rest, mp) = MpReachAttr::parse_nlri_opt(&value, None).expect("must parse");
        match mp {
            MpReachAttr::Mup {
                afi, nhop, updates, ..
            } => {
                assert_eq!(afi, Afi::Ip6);
                assert_eq!(nhop, IpAddr::V6("2001:db8::1".parse().unwrap()));
                assert_eq!(updates.len(), 1);
                assert!(matches!(updates[0], MupRoute::T1st { .. }));
            }
            other => panic!("expected Mup, got {other:?}"),
        }
    }

    #[test]
    fn mup_ipv6_dual_nexthop_takes_global() {
        let global: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let ll: Ipv6Addr = "fe80::1".parse().unwrap();
        let mut nhop = global.octets().to_vec();
        nhop.extend_from_slice(&ll.octets());
        let nlri = mup_nlri(1, &min_isd_body());
        let value = build(2, 85, &nhop, &nlri);
        let (_rest, mp) = MpReachAttr::parse_nlri_opt(&value, None).expect("must parse");
        match mp {
            MpReachAttr::Mup { nhop, .. } => {
                assert_eq!(nhop, IpAddr::V6("2001:db8::1".parse().unwrap()));
            }
            other => panic!("expected Mup, got {other:?}"),
        }
    }

    #[test]
    fn mup_rejects_other_nexthop_lengths() {
        for bad in [0u8, 1, 8, 15, 17, 31, 33, 64] {
            let mut value = Vec::new();
            value.extend_from_slice(&1u16.to_be_bytes()); // AFI=IPv4
            value.push(85); // SAFI=MUP
            value.push(bad);
            value.extend(std::iter::repeat_n(0u8, bad as usize));
            value.push(0); // SNPA
            value.extend_from_slice(&mup_nlri(1, &min_isd_body()));
            assert!(
                MpReachAttr::parse_nlri_opt(&value, None).is_err(),
                "expected parse error for nhop_len={bad}",
            );
        }
    }

    #[test]
    fn mup_emit_round_trips_through_parser() {
        // Emit the full attribute, strip the 1-byte flags + 1-byte
        // type + 1-byte length header, then feed the inner value back
        // through `parse_nlri_opt`.
        use std::str::FromStr;
        let nhop = IpAddr::V4("203.0.113.7".parse().unwrap());
        let updates = vec![
            MupRoute::Isd {
                id: 0,
                arch: crate::MupArchitectureType::Gpp5g,
                rd: crate::RouteDistinguisher::from_str("65000:1").unwrap(),
                prefix: "10.0.0.0/24".parse().unwrap(),
            },
            MupRoute::T2st {
                id: 0,
                arch: crate::MupArchitectureType::Gpp5g,
                rd: crate::RouteDistinguisher::from_str("65000:2").unwrap(),
                endpoint: "192.0.2.50".parse().unwrap(),
                endpoint_len: 64,
                teid: 50,
            },
        ];
        let mut buf = BytesMut::new();
        mup_attr_emit(Afi::Ip, 0, &nhop, &updates, &mut buf);

        // Strip header: flags(1) + type(1) + length(1).
        let value = &buf[3..];
        let (_rest, mp) =
            MpReachAttr::parse_nlri_opt(value, None).expect("emitter must round-trip");
        match mp {
            MpReachAttr::Mup {
                afi,
                nhop: parsed_nhop,
                updates: parsed,
                ..
            } => {
                assert_eq!(afi, Afi::Ip);
                assert_eq!(parsed_nhop, nhop);
                assert_eq!(parsed, updates);
            }
            other => panic!("expected Mup, got {other:?}"),
        }
    }

    #[test]
    fn flowspec_v4_emit_round_trips_through_parser() {
        use crate::{FlowspecComponent, FlowspecNlri, FlowspecOp, FlowspecPrefix};
        let updates = vec![FlowspecNlri::new(
            Afi::Ip,
            vec![
                FlowspecComponent::DestinationPrefix(FlowspecPrefix::V4(
                    "10.0.0.0/24".parse().unwrap(),
                )),
                FlowspecComponent::DestinationPort(vec![FlowspecOp::numeric(
                    false, false, false, true, 80,
                )]),
            ],
        )];
        let mut buf = BytesMut::new();
        flowspec_attr_emit(Afi::Ip, &updates, &mut buf);
        // Strip the attr header: flags(1) + type(1) + length(1).
        let value = &buf[3..];
        let (_rest, mp) =
            MpReachAttr::parse_nlri_opt(value, None).expect("emitter must round-trip");
        match mp {
            MpReachAttr::Flowspec {
                afi,
                updates: parsed,
            } => {
                assert_eq!(afi, Afi::Ip);
                assert_eq!(parsed, updates);
            }
            other => panic!("expected Flowspec, got {other:?}"),
        }
    }

    #[test]
    fn flowspec_v6_emit_round_trips_through_parser() {
        use crate::{FlowspecComponent, FlowspecNlri, FlowspecOp, FlowspecPrefix};
        let updates = vec![FlowspecNlri::new(
            Afi::Ip6,
            vec![
                FlowspecComponent::DestinationPrefix(FlowspecPrefix::V6 {
                    length: 64,
                    offset: 0,
                    pattern: "2001:db8::".parse::<Ipv6Addr>().unwrap().octets()[..8].to_vec(),
                }),
                FlowspecComponent::FlowLabel(vec![FlowspecOp::numeric(
                    false, false, false, true, 42,
                )]),
            ],
        )];
        let mut buf = BytesMut::new();
        flowspec_attr_emit(Afi::Ip6, &updates, &mut buf);
        let value = &buf[3..];
        let (_rest, mp) =
            MpReachAttr::parse_nlri_opt(value, None).expect("emitter must round-trip");
        match mp {
            MpReachAttr::Flowspec {
                afi,
                updates: parsed,
            } => {
                assert_eq!(afi, Afi::Ip6);
                assert_eq!(parsed, updates);
            }
            other => panic!("expected Flowspec, got {other:?}"),
        }
    }

    /// RFC 2545 §3: an IPv6-unicast MP_REACH may carry a 32-octet
    /// (global || link-local) next-hop. FRR sends this form by default;
    /// the decoder must accept it (not just the 16-octet global-only
    /// form) and surface the global address as the next-hop.
    #[test]
    fn ipv6_unicast_accepts_32_octet_next_hop() {
        let global: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let link_local: Ipv6Addr = "fe80::1".parse().unwrap();
        let prefix: ipnet::Ipv6Net = "2001:db8:ff00:2::/64".parse().unwrap();

        let mut value = BytesMut::new();
        value.put_u16(u16::from(Afi::Ip6));
        value.put_u8(u8::from(Safi::Unicast));
        value.put_u8(32); // next-hop length: global || link-local
        value.put(&global.octets()[..]);
        value.put(&link_local.octets()[..]);
        value.put_u8(0); // SNPA
        crate::Ipv6Nlri { id: 0, prefix }.nlri_emit(&mut value);

        let (_rest, mp) = MpReachAttr::parse_nlri_opt(&value, None)
            .expect("32-octet IPv6 unicast next-hop must parse");
        match mp {
            MpReachAttr::Ipv6 { nhop, updates, .. } => {
                assert_eq!(nhop, IpAddr::V6(global), "global address used as next-hop");
                assert_eq!(updates.len(), 1);
                assert_eq!(updates[0].prefix, prefix);
            }
            other => panic!("expected Ipv6, got {other:?}"),
        }
    }

    #[test]
    fn rfc8950_ipv4_rejects_other_nexthop_lengths() {
        // Anything outside {4, 16, 32} must error so a malformed
        // sender resets cleanly instead of being silently truncated.
        for bad in [0u8, 1, 8, 15, 17, 31, 33, 64] {
            let mut value = Vec::new();
            value.extend_from_slice(&1u16.to_be_bytes()); // AFI=1
            value.push(1); // SAFI=1
            value.push(bad); // nhop_len
            value.extend(std::iter::repeat_n(0u8, bad as usize));
            value.push(0); // SNPA
            value.extend_from_slice(&nlri_10_24());
            assert!(
                MpReachAttr::parse_nlri_opt(&value, None).is_err(),
                "expected parse error for nhop_len={bad}",
            );
        }
    }

    #[test]
    fn linkstate_emit_round_trips_through_parser() {
        use crate::{LsNodeDescSub, LsNodeDescriptor, LsNodeNlri, LsProtocolId};
        // A Node NLRI with one IGP Router-ID descriptor. The codec preserves
        // descriptors verbatim, so the exact value is arbitrary.
        let updates = vec![BgpLsNlri::Node(LsNodeNlri {
            protocol_id: LsProtocolId::IsisL2,
            identifier: 0,
            local_node: LsNodeDescriptor {
                subs: vec![LsNodeDescSub::IgpRouterId(vec![0, 0, 0, 0, 0, 1])],
            },
        })];
        let nhop = IpAddr::V4("192.0.2.1".parse().unwrap());
        let mut buf = BytesMut::new();
        linkstate_attr_emit(&nhop, &updates, &mut buf);
        // Strip the attr header: flags(1) + type(1) + length(1).
        let value = &buf[3..];
        let (_rest, mp) =
            MpReachAttr::parse_nlri_opt(value, None).expect("emitter must round-trip");
        match mp {
            MpReachAttr::LinkState {
                nhop: parsed_nhop,
                updates: parsed,
            } => {
                assert_eq!(parsed_nhop, nhop);
                assert_eq!(parsed, updates);
            }
            other => panic!("expected LinkState, got {other:?}"),
        }
    }

    #[test]
    fn srpolicy_ipv4_emit_round_trips_through_parser() {
        let nhop = IpAddr::V4("192.0.2.1".parse().unwrap());
        let updates = vec![
            SrPolicyNlri {
                id: 0,
                distinguisher: 1,
                color: 100,
                endpoint: IpAddr::V4("10.0.0.9".parse().unwrap()),
            },
            SrPolicyNlri {
                id: 0,
                distinguisher: 2,
                color: 100,
                endpoint: IpAddr::V4("10.0.0.10".parse().unwrap()),
            },
        ];
        let mut buf = BytesMut::new();
        srpolicy_attr_emit(Afi::Ip, 0, &nhop, &updates, &mut buf);
        // Strip flags(1) + type(1) + length(1) header.
        let value = &buf[3..];
        let (_rest, mp) =
            MpReachAttr::parse_nlri_opt(value, None).expect("emitter must round-trip");
        match mp {
            MpReachAttr::SrPolicy {
                afi,
                nhop: parsed_nhop,
                updates: parsed,
                ..
            } => {
                assert_eq!(afi, Afi::Ip);
                assert_eq!(parsed_nhop, nhop);
                assert_eq!(parsed, updates);
            }
            other => panic!("expected SrPolicy, got {other:?}"),
        }
    }

    #[test]
    fn srpolicy_ipv6_endpoint_with_v4_nexthop_round_trips() {
        // SR Policy AFI (endpoint family) is independent of the
        // next-hop family: IPv6 endpoints, IPv4 next-hop.
        let nhop = IpAddr::V4("203.0.113.1".parse().unwrap());
        let updates = vec![SrPolicyNlri {
            id: 0,
            distinguisher: 7,
            color: 200,
            endpoint: IpAddr::V6("2001:db8::9".parse().unwrap()),
        }];
        let mut buf = BytesMut::new();
        srpolicy_attr_emit(Afi::Ip6, 0, &nhop, &updates, &mut buf);
        let value = &buf[3..];
        let (_rest, mp) =
            MpReachAttr::parse_nlri_opt(value, None).expect("emitter must round-trip");
        match mp {
            MpReachAttr::SrPolicy {
                afi,
                nhop: parsed_nhop,
                updates: parsed,
                ..
            } => {
                assert_eq!(afi, Afi::Ip6);
                assert_eq!(parsed_nhop, nhop);
                assert_eq!(parsed, updates);
            }
            other => panic!("expected SrPolicy, got {other:?}"),
        }
    }
}
