use std::borrow::Cow;
use std::fmt;
use std::net::Ipv6Addr;

use bytes::{BufMut, BytesMut};
use fixedbuf::FixedBuf;
use nom::number::complete::be_u16;
use nom_derive::*;

use crate::{
    Afi, AttrFlags, AttrType, BGP_EXTENDED_PACKET_LEN, BGP_HEADER_LEN, BGP_PACKET_LEN, BgpAttr,
    BgpHeader, BgpParseError, BgpType, ExtCommunityValue, Ipv4Nlri, MpReachAttr, MpUnreachAttr,
    ParseOption, PrefixSidTlv, Safi, TunnelType, nlri_psize, parse_bgp_nlri_ipv4,
    parse_bgp_update_attribute,
};

/// IPv6 next-hop that an RFC 8950 IPv4-over-IPv6 advertisement carries
/// in `MP_REACH_NLRI`. Pure-unnumbered links have no global half and
/// emit the 16-octet `LinkLocal` form; speakers with both a global
/// v6 and a link-local on the egress interface emit the 32-octet
/// `Dual` form, which receivers prefer for next-hop resolution.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ipv4MpReachNextHop {
    /// 16-octet form — link-local only.
    LinkLocal(Ipv6Addr),
    /// 32-octet form — global address followed by link-local, per
    /// RFC 8950 §3.
    Dual {
        global: Ipv6Addr,
        link_local: Ipv6Addr,
    },
}

// EVPN shares three octets between labels, VNIs and transposed SID bits.
// Only the complete UPDATE supplies the encapsulation context. Standalone
// NLRI/PMSI codecs and MP_UNREACH (no path attributes) retain raw fields.
impl BgpAttr {
    /// Whether the three-octet service field of an EVPN route with these
    /// attributes is an MPLS label, in the high-order 20 bits, rather than
    /// a 24-bit VNI or an SRv6 SID's Function.
    ///
    /// It says how to read the field, not that plain MPLS reaches the PE:
    /// a route with only an MPLS-in-GRE or MPLS-in-UDP encapsulation has a
    /// label too.
    pub fn evpn_field_is_mpls_label(&self) -> bool {
        if self.has_srv6_service_sid() {
            return false;
        }
        // RFC 8365 §5.1.3: MPLS is the default when no Encapsulation EC is
        // present. §6: a PE may list several encapsulations, MPLS and
        // MPLS over GRE for example, but never VXLAN beside MPLS.
        self.encapsulations().all(|tunnel| {
            matches!(
                TunnelType::try_from(tunnel),
                Ok(TunnelType::Mpls | TunnelType::MplsGre | TunnelType::MplsUdp)
            )
        })
    }

    /// Whether an EVPN route with these attributes leaves its encapsulation
    /// to the receiver's default: no Encapsulation EC and no SRv6 SID.
    fn evpn_encapsulation_is_unnamed(&self) -> bool {
        !self.has_srv6_service_sid() && self.encapsulations().next().is_none()
    }

    fn has_srv6_service_sid(&self) -> bool {
        self.prefix_sid.iter().flat_map(|sid| &sid.tlvs).any(|t| {
            matches!(
                t,
                PrefixSidTlv::Srv6L2Service(_) | PrefixSidTlv::Srv6L3Service(_)
            )
        })
    }

    /// The tunnel types of the Encapsulation ECs (RFC 9012 §4.1).
    fn encapsulations(&self) -> impl Iterator<Item = u16> + '_ {
        self.ecom
            .iter()
            .flat_map(|ecs| &ecs.0)
            .filter(|ec| ec.high_type == 3 && ec.low_type == 12)
            .map(|ec| u16::from_be_bytes([ec.val[4], ec.val[5]]))
    }

    fn evpn_wire_attrs(&self, mpls: bool) -> Cow<'_, Self> {
        let mut wire = Cow::Borrowed(self);
        if mpls
            && self.pmsi_tunnel.is_some()
            && let Some(p) = mpls_pmsi(wire.to_mut())
        {
            p.vni <<= 4;
        }
        wire
    }

    /// Emit one announced EVPN NLRI and return the matching attributes
    /// for callers (e.g. BMP) that build their own MP_REACH framing.
    pub fn emit_evpn_announcement(
        &self,
        route: &crate::EvpnRoute,
        buf: &mut BytesMut,
    ) -> Cow<'_, Self> {
        let mpls = self.evpn_field_is_mpls_label();
        route.emit_service_nlri(buf, mpls);
        self.evpn_wire_attrs(mpls)
    }
}

impl crate::EvpnRoute {
    pub(crate) fn emit_service_nlri(&self, buf: &mut BytesMut, mpls: bool) {
        if mpls {
            let mut wire = self.clone();
            wire.map_mpls_labels(|label| label << 4);
            wire.nlri_emit(buf);
        } else {
            self.nlri_emit(buf);
        }
    }

    // RFC 7432 (Ethernet A-D and MAC/IP), RFC 9136 §3.1 (IP Prefix).
    fn map_mpls_labels(&mut self, map: impl Fn(u32) -> u32) {
        match self {
            Self::EthernetAd(ad) => ad.label = map(ad.label),
            Self::Mac(mac) => {
                mac.vni = map(mac.vni);
                mac.label2 = mac.label2.map(map);
            }
            Self::Prefix(prefix) => prefix.label = map(prefix.label),
            _ => {}
        }
    }
}

// RFC 6514 §5: the PMSI label also occupies the high 20 bits.
fn mpls_pmsi(attr: &mut BgpAttr) -> Option<&mut crate::PmsiTunnel> {
    attr.pmsi_tunnel
        .as_mut()
        .filter(|p| p.tunnel_type != crate::PmsiTunnel::TUNNEL_SRV6_P2MP)
}

#[derive(NomBE)]
pub struct UpdatePacket {
    pub header: BgpHeader,
    #[nom(Ignore)]
    pub bgp_attr: Option<BgpAttr>,
    #[nom(Ignore)]
    pub ipv4_update: Vec<Ipv4Nlri>,
    #[nom(Ignore)]
    pub ipv4_withdraw: Vec<Ipv4Nlri>,
    #[nom(Ignore)]
    pub mp_update: Option<MpReachAttr>,
    #[nom(Ignore)]
    pub mp_withdraw: Option<MpUnreachAttr>,
    /// RFC 7606 treat-as-withdraw: a recoverable malformed attribute
    /// (e.g. a malformed BGP Prefix-SID, RFC 9252 §7) was discarded
    /// during parse, so this UPDATE's reachable NLRI must be withdrawn
    /// rather than installed. Not a wire field.
    #[nom(Ignore)]
    pub treat_as_withdraw: bool,
    #[nom(Ignore)]
    max_packet_size: usize,
    /// Whether the session this UPDATE is bound for negotiated 4-octet
    /// AS support (RFC 6793). Egress only: `true` (the default) emits
    /// AS_PATH / AGGREGATOR with 4-octet ASNs; `false` narrows them to
    /// the 2-octet forms with AS_TRANS substitution plus AS4_PATH /
    /// AS4_AGGREGATOR when needed. Not a wire field.
    #[nom(Ignore)]
    pub as4: bool,
}

impl UpdatePacket {
    /// Add the VXLAN Encapsulation community to EVPN routes that have a
    /// service field and name no encapsulation. It has to be there before
    /// the field is read: as a label the VNI loses its low 4 bits.
    fn default_evpn_to_vxlan(&mut self) {
        let Some(MpReachAttr::Evpn { updates, .. }) = &self.mp_update else {
            return;
        };
        let Some(attr) = &mut self.bgp_attr else {
            return;
        };
        let service = updates.iter().any(|route| {
            use crate::EvpnRoute::*;
            matches!(route, EthernetAd(_) | Mac(_) | Prefix(_))
        }) || mpls_pmsi(attr).is_some();
        if service && attr.evpn_encapsulation_is_unnamed() {
            attr.ecom
                .get_or_insert_with(Default::default)
                .0
                .insert(ExtCommunityValue::encapsulation(TunnelType::Vxlan));
        }
    }

    fn map_evpn_labels(&mut self, map: fn(u32) -> u32) {
        let Some(MpReachAttr::Evpn { updates, .. }) = &mut self.mp_update else {
            return;
        };
        let Some(attr) = self
            .bgp_attr
            .as_mut()
            .filter(|a| a.evpn_field_is_mpls_label())
        else {
            return;
        };
        for route in updates {
            route.map_mpls_labels(map);
        }
        if let Some(p) = mpls_pmsi(attr) {
            p.vni = map(p.vni);
        }
    }

    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_max_packet_size(max_packet_size: usize) -> Self {
        Self {
            max_packet_size,
            ..Self::default()
        }
    }
}

impl Default for UpdatePacket {
    fn default() -> Self {
        Self {
            header: BgpHeader::new(BgpType::Update, BGP_HEADER_LEN),
            bgp_attr: None,
            ipv4_update: Vec::new(),
            ipv4_withdraw: Vec::new(),
            mp_update: None,
            mp_withdraw: None,
            treat_as_withdraw: false,
            max_packet_size: BGP_PACKET_LEN,
            as4: true,
        }
    }
}

impl UpdatePacket {
    pub fn pop_ipv4(&mut self) -> Option<BytesMut> {
        if self.ipv4_update.is_empty() {
            return None;
        }
        let mut buf = BytesMut::with_capacity(self.max_packet_size);
        let header: BytesMut = self.header.clone().into();
        buf.put(&header[..]);

        // IPv4 unicast withdraw right now we only support IPv4 updates only.
        buf.put_u16(0u16); // Empty IPv4 withdraw.

        // Attributes length.
        let attr_len_pos = buf.len();
        buf.put_u16(0u16); // Placeholder
        let attr_pos: std::ops::Range<usize> = attr_len_pos..attr_len_pos + 2;

        // Attributes emit.
        if let Some(bgp_attr) = &self.bgp_attr {
            bgp_attr.attr_emit_opt(&mut buf, self.as4);
        }

        // No MP reach/unreach emit at this moment.

        // Fill in attr length.
        let attr_len: u16 = (buf.len() - attr_len_pos - 2) as u16;
        buf[attr_pos].copy_from_slice(&attr_len.to_be_bytes());

        // Consume self.ipv4_update with checking buffer size.
        while let Some(ip) = self.ipv4_update.pop() {
            // Calculate NLRI len. When it exceed remaing size, push back the ip
            // then return current buf.
            let mut nlri_len: usize = 0;
            if ip.id != 0 {
                nlri_len = 4;
            }
            nlri_len += 1;
            nlri_len += nlri_psize(ip.prefix.prefix_len());

            if buf.len() + nlri_len > self.max_packet_size {
                self.ipv4_update.push(ip);

                const LENGTH_POS: std::ops::Range<usize> = 16..18;
                let length: u16 = buf.len() as u16;
                buf[LENGTH_POS].copy_from_slice(&length.to_be_bytes());

                return Some(buf);
            }

            if ip.id != 0 {
                buf.put_u32(ip.id);
            }
            buf.put_u8(ip.prefix.prefix_len());
            let plen = nlri_psize(ip.prefix.prefix_len());
            buf.put(&ip.prefix.addr().octets()[0..plen]);
        }

        const LENGTH_POS: std::ops::Range<usize> = 16..18;
        let length: u16 = buf.len() as u16;
        buf[LENGTH_POS].copy_from_slice(&length.to_be_bytes());

        Some(buf)
    }

    /// Emit a BGP UPDATE carrying `MP_REACH_NLRI` for AFI=1 / SAFI=1
    /// (IPv4 unicast) with an IPv6 next-hop, per RFC 8950. Mirrors the
    /// pagination shape of [`Self::pop_ipv4`]: pop NLRIs into a single
    /// packet until adding another would exceed `max_packet_size`,
    /// push the spilled NLRI back, return the encoded packet.
    ///
    /// `next_hop` controls whether the 16-octet (`LinkLocal`-only) or
    /// 32-octet (global || link-local) form is emitted; both are
    /// RFC 8950 §3 compliant and the receiver accepts either.
    ///
    /// The MP_REACH attribute is emitted with the extended-length
    /// (2-octet length) form unconditionally — once a single /24 is
    /// added alongside the 21-octet (or 37-octet for dual) MP_REACH
    /// preamble the value already crowds the 255-byte budget;
    /// pagination almost always produces values that need 2-octet
    /// lengths.
    ///
    /// `bgp_attr`, if set, is emitted without its IPv4 NEXT_HOP, which
    /// has no place beside the MP_REACH next-hop (RFC 4760 §3).
    pub fn pop_ipv4_mp_reach(&mut self, next_hop: Ipv4MpReachNextHop) -> Option<BytesMut> {
        if self.ipv4_update.is_empty() {
            return None;
        }
        let mut buf = BytesMut::with_capacity(self.max_packet_size);
        let header: BytesMut = self.header.clone().into();
        buf.put(&header[..]);

        // Empty legacy IPv4 withdraw field — required by RFC 4271 §4.3
        // even though every reachable NLRI lives inside MP_REACH here.
        buf.put_u16(0u16);

        // Total Path Attributes Length placeholder.
        let attr_len_pos = buf.len();
        buf.put_u16(0u16);
        let attr_pos: std::ops::Range<usize> = attr_len_pos..attr_len_pos + 2;

        // No IPv4 NEXT_HOP beside the MP_REACH: every NLRI travels in
        // MP_REACH, whose next-hop is the only one (RFC 4760 §3, RFC 8950
        // §4). It is not harmless to add one: FRR takes an IPv4 route as
        // having an IPv6 next-hop only when NEXT_HOP is absent
        // (`BGP_ATTR_NEXTHOP_AFI_IP6`), and otherwise resolves the IPv4
        // one — our router-id, which an unnumbered neighbor cannot reach,
        // so it never installs the route.
        if let Some(bgp_attr) = &self.bgp_attr {
            if matches!(bgp_attr.nexthop, Some(crate::BgpNexthop::Ipv4(_))) {
                let mut attr = bgp_attr.clone();
                attr.nexthop = None;
                attr.attr_emit_opt(&mut buf, self.as4);
            } else {
                bgp_attr.attr_emit_opt(&mut buf, self.as4);
            }
        }

        // MP_REACH attribute header — Optional + Extended Length.
        let flags = AttrFlags::new().with_optional(true).with_extended(true);
        buf.put_u8(flags.into());
        buf.put_u8(AttrType::MpReachNlri.into());
        let mp_len_pos = buf.len();
        buf.put_u16(0u16);

        // MP_REACH value preamble: AFI + SAFI + nhop_len + nhop + SNPA.
        let mp_value_start = buf.len();
        buf.put_u16(u16::from(Afi::Ip));
        buf.put_u8(u8::from(Safi::Unicast));
        match next_hop {
            Ipv4MpReachNextHop::LinkLocal(ll) => {
                buf.put_u8(16);
                buf.put(&ll.octets()[..]);
            }
            Ipv4MpReachNextHop::Dual { global, link_local } => {
                // RFC 8950 §3: 32-octet form carries global || LL in
                // that order. Receivers prefer the global for next-hop
                // resolution and use the LL when both peers agree the
                // route is on-link.
                buf.put_u8(32);
                buf.put(&global.octets()[..]);
                buf.put(&link_local.octets()[..]);
            }
        }
        buf.put_u8(0);

        // Per-NLRI emit, breaking out when the next prefix wouldn't
        // fit. Symmetric with `pop_ipv4` — caller paginates by
        // looping until `None`.
        let mut emitted_any = false;
        while let Some(ip) = self.ipv4_update.pop() {
            let mut nlri_len: usize = if ip.id != 0 { 4 } else { 0 };
            nlri_len += 1 + nlri_psize(ip.prefix.prefix_len());

            if buf.len() + nlri_len > self.max_packet_size {
                self.ipv4_update.push(ip);
                break;
            }

            if ip.id != 0 {
                buf.put_u32(ip.id);
            }
            buf.put_u8(ip.prefix.prefix_len());
            let plen = nlri_psize(ip.prefix.prefix_len());
            buf.put(&ip.prefix.addr().octets()[0..plen]);
            emitted_any = true;
        }

        if !emitted_any {
            // First NLRI didn't fit — caller has a pathologically
            // small `max_packet_size` (smaller than a single NLRI plus
            // the MP_REACH preamble). Drop the packet rather than
            // emit an empty MP_REACH.
            return None;
        }

        // Patch MP_REACH attribute length.
        let mp_value_len = (buf.len() - mp_value_start) as u16;
        buf[mp_len_pos..mp_len_pos + 2].copy_from_slice(&mp_value_len.to_be_bytes());

        // Patch Path Attributes total length.
        let attr_len: u16 = (buf.len() - attr_len_pos - 2) as u16;
        buf[attr_pos].copy_from_slice(&attr_len.to_be_bytes());

        // Patch BGP header length.
        const LENGTH_POS: std::ops::Range<usize> = 16..18;
        let length: u16 = buf.len() as u16;
        buf[LENGTH_POS].copy_from_slice(&length.to_be_bytes());

        Some(buf)
    }

    /// Emit one BGP UPDATE carrying an `MP_REACH_NLRI` for EVPN
    /// (AFI=25 / SAFI=70). Mirrors `pop_vpnv4`'s framing — empty IPv4
    /// withdraw, attributes, MP_REACH — and its pagination: as many
    /// routes as fit within `max_packet_size` go into this packet and
    /// the rest stay in `MpReachAttr::Evpn::updates` for the next call,
    /// so callers loop until `None`.
    ///
    /// Returns `None` when no EVPN payload is left, or when not even the
    /// first route fits beside the path attributes (an empty MP_REACH is
    /// never emitted).
    pub fn pop_evpn(&mut self) -> Option<BytesMut> {
        let Some(MpReachAttr::Evpn {
            snpa,
            nhop,
            updates,
        }) = &mut self.mp_update
        else {
            return None;
        };
        if updates.is_empty() {
            return None;
        }
        let mpls = self
            .bgp_attr
            .as_ref()
            .is_some_and(BgpAttr::evpn_field_is_mpls_label);

        let mut buf = FixedBuf::new(self.max_packet_size);
        let header: BytesMut = self.header.clone().into();
        let _ = buf.put(&header[..]);

        // No IPv4 withdraw on EVPN UPDATEs — same as the VPNv4 path.
        let _ = buf.put_u16(0u16);

        let attr_len_pos = buf.len();
        let _ = buf.put_u16(0u16); // placeholder

        if let Some(attr) = &self.bgp_attr {
            attr.evpn_wire_attrs(mpls)
                .attr_emit_opt(buf.get_mut(), self.as4);
        }

        // Never shift queued routes in place: they may not fit this page.
        let emitted = crate::evpn_attr_emit_mut(
            *snpa,
            nhop,
            updates,
            buf.get_mut(),
            self.max_packet_size,
            mpls,
        );
        if emitted == 0 {
            return None;
        }

        let attr_len: u16 = (buf.len() - attr_len_pos - 2) as u16;
        let _ = buf.put_u16_at(attr_len_pos, attr_len);

        let length: u16 = buf.len() as u16;
        let _ = buf.put_u16_at(16, length);

        Some(buf.get())
    }

    /// Serialize an SR Policy (SAFI 73, RFC 9830) MP_REACH UPDATE for
    /// the originator. Mirrors [`pop_evpn`](Self::pop_evpn): emits the
    /// path attributes (incl. the Tunnel-Type-15 Tunnel Encapsulation
    /// attribute and NO_ADVERTISE / Route Target) followed by the
    /// MP_REACH NLRI, and drains `updates` so a second call returns
    /// `None`.
    pub fn pop_srpolicy(&mut self) -> Option<BytesMut> {
        let (afi, snpa, nhop, updates) = match &self.mp_update {
            Some(MpReachAttr::SrPolicy {
                afi,
                snpa,
                nhop,
                updates,
            }) if !updates.is_empty() => (*afi, *snpa, *nhop, updates.clone()),
            _ => return None,
        };

        let mut buf = FixedBuf::new(self.max_packet_size);
        let header: BytesMut = self.header.clone().into();
        let _ = buf.put(&header[..]);
        let _ = buf.put_u16(0u16); // no IPv4 withdraw

        let attr_len_pos = buf.len();
        let _ = buf.put_u16(0u16); // placeholder

        if let Some(bgp_attr) = &self.bgp_attr {
            bgp_attr.attr_emit_opt(buf.get_mut(), self.as4);
        }
        super::attrs::mp_reach::srpolicy_attr_emit(afi, snpa, &nhop, &updates, buf.get_mut());

        let attr_len: u16 = (buf.len() - attr_len_pos - 2) as u16;
        let _ = buf.put_u16_at(attr_len_pos, attr_len);
        let length: u16 = buf.len() as u16;
        let _ = buf.put_u16_at(16, length);

        if let Some(MpReachAttr::SrPolicy { updates, .. }) = self.mp_update.as_mut() {
            updates.clear();
        }
        Some(buf.get())
    }

    /// Serialize an SR Policy MP_UNREACH (withdraw) UPDATE. Drains
    /// `withdraws` so a second call returns `None`.
    pub fn pop_srpolicy_withdraw(&mut self) -> Option<BytesMut> {
        match &self.mp_withdraw {
            Some(MpUnreachAttr::SrPolicy { withdraws, .. }) if !withdraws.is_empty() => {}
            _ => return None,
        }

        let mut buf = FixedBuf::new(self.max_packet_size);
        let header: BytesMut = self.header.clone().into();
        let _ = buf.put(&header[..]);
        let _ = buf.put_u16(0u16); // no IPv4 withdraw

        let attr_len_pos = buf.len();
        let _ = buf.put_u16(0u16); // placeholder

        if let Some(mp) = &self.mp_withdraw {
            mp.attr_emit(buf.get_mut());
        }

        let attr_len: u16 = (buf.len() - attr_len_pos - 2) as u16;
        let _ = buf.put_u16_at(attr_len_pos, attr_len);
        let length: u16 = buf.len() as u16;
        let _ = buf.put_u16_at(16, length);

        if let Some(MpUnreachAttr::SrPolicy { withdraws, .. }) = self.mp_withdraw.as_mut() {
            withdraws.clear();
        }
        Some(buf.get())
    }

    /// Serialize a BGP-LS (RFC 9552, AFI 16388 / SAFI 71) MP_REACH
    /// UPDATE carrying the BGP-LS Attribute (type 29) alongside it.
    /// Drains `updates` so a second call returns `None`.
    pub fn pop_bgpls(&mut self) -> Option<BytesMut> {
        let (nhop, updates) = match &self.mp_update {
            Some(MpReachAttr::LinkState { nhop, updates }) if !updates.is_empty() => {
                (*nhop, updates.clone())
            }
            _ => return None,
        };

        let mut buf = FixedBuf::new(self.max_packet_size);
        let header: BytesMut = self.header.clone().into();
        let _ = buf.put(&header[..]);
        let _ = buf.put_u16(0u16); // no IPv4 withdraw

        let attr_len_pos = buf.len();
        let _ = buf.put_u16(0u16); // placeholder

        if let Some(bgp_attr) = &self.bgp_attr {
            bgp_attr.attr_emit_opt(buf.get_mut(), self.as4);
        }
        super::attrs::mp_reach::linkstate_attr_emit(&nhop, &updates, buf.get_mut());

        // `get_mut()` hands out the growable `BytesMut` underneath, so
        // the emitters above are not capacity-checked. A single object
        // whose BGP-LS Attribute is larger than the negotiated maximum
        // cannot be split into a smaller message — batching only helps
        // multiple NLRIs — so it is dropped rather than framed as an
        // UPDATE the peer is not allowed to receive (RFC 9552 §5.3).
        // The queue is drained either way: retrying would just rebuild
        // the same oversized message forever.
        let oversize = buf.len() > self.max_packet_size;

        let attr_len: u16 = (buf.len() - attr_len_pos - 2) as u16;
        let _ = buf.put_u16_at(attr_len_pos, attr_len);
        let length: u16 = buf.len() as u16;
        let _ = buf.put_u16_at(16, length);

        if let Some(MpReachAttr::LinkState { updates, .. }) = self.mp_update.as_mut() {
            updates.clear();
        }
        if oversize {
            return None;
        }
        Some(buf.get())
    }

    /// Serialize a BGP-LS MP_UNREACH (withdraw) UPDATE. Drains
    /// `withdraws` so a second call returns `None`.
    pub fn pop_bgpls_withdraw(&mut self) -> Option<BytesMut> {
        match &self.mp_withdraw {
            Some(MpUnreachAttr::LinkState { withdraws }) if !withdraws.is_empty() => {}
            _ => return None,
        }

        let mut buf = FixedBuf::new(self.max_packet_size);
        let header: BytesMut = self.header.clone().into();
        let _ = buf.put(&header[..]);
        let _ = buf.put_u16(0u16); // no IPv4 withdraw

        let attr_len_pos = buf.len();
        let _ = buf.put_u16(0u16); // placeholder

        if let Some(mp) = &self.mp_withdraw {
            mp.attr_emit(buf.get_mut());
        }

        // `get_mut()` hands out the growable `BytesMut` underneath, so
        // the emitters above are not capacity-checked. A single object
        // whose BGP-LS Attribute is larger than the negotiated maximum
        // cannot be split into a smaller message — batching only helps
        // multiple NLRIs — so it is dropped rather than framed as an
        // UPDATE the peer is not allowed to receive (RFC 9552 §5.3).
        // The queue is drained either way: retrying would just rebuild
        // the same oversized message forever.
        let oversize = buf.len() > self.max_packet_size;

        let attr_len: u16 = (buf.len() - attr_len_pos - 2) as u16;
        let _ = buf.put_u16_at(attr_len_pos, attr_len);
        let length: u16 = buf.len() as u16;
        let _ = buf.put_u16_at(16, length);

        if let Some(MpUnreachAttr::LinkState { withdraws }) = self.mp_withdraw.as_mut() {
            withdraws.clear();
        }
        if oversize {
            return None;
        }
        Some(buf.get())
    }

    pub fn pop_vpnv6(&mut self) -> Option<BytesMut> {
        match &self.mp_update {
            Some(MpReachAttr::Vpnv6(vpnv6)) if !vpnv6.updates.is_empty() => {}
            _ => return None,
        }
        let mp_update = self.mp_update.as_mut().unwrap();

        let mut buf = FixedBuf::new(self.max_packet_size);
        let header: BytesMut = self.header.clone().into();
        let _ = buf.put(&header[..]);

        // No legacy IPv4 withdraw on a VPNv6 UPDATE.
        let _ = buf.put_u16(0u16);

        // Attributes length placeholder.
        let attr_len_pos = buf.len();
        let _ = buf.put_u16(0u16);

        if let Some(bgp_attr) = &self.bgp_attr {
            bgp_attr.attr_emit_opt(buf.get_mut(), self.as4);
        }

        // MP reach: as many NLRIs as fit next to what the packet already
        // holds; the rest stay queued for the next call. Not even one
        // fitting means the fixed preamble alone exceeds the budget —
        // refuse to emit an empty MP_REACH, as `pop_ipv4_mp_reach` does.
        let emitted = mp_update.attr_emit_mut(buf.get_mut(), self.max_packet_size);
        if emitted == 0 {
            return None;
        }

        let attr_len: u16 = (buf.len() - attr_len_pos - 2) as u16;
        let _ = buf.put_u16_at(attr_len_pos, attr_len);

        let length: u16 = buf.len() as u16;
        let _ = buf.put_u16_at(16, length);

        Some(buf.get())
    }

    pub fn pop_vpnv4(&mut self) -> Option<BytesMut> {
        match &self.mp_update {
            Some(MpReachAttr::Vpnv4(vpnv4)) if !vpnv4.updates.is_empty() => {}
            _ => return None,
        }
        let mp_update = self.mp_update.as_mut().unwrap();

        let mut buf = FixedBuf::new(self.max_packet_size);
        let header: BytesMut = self.header.clone().into();
        let _ = buf.put(&header[..]);

        // IPv4 unicast withdraw right now we only support VPNv4 updates only.
        let _ = buf.put_u16(0u16); // Empty IPv4 withdraw.

        // Attributes length.
        let attr_len_pos = buf.len();
        let _ = buf.put_u16(0u16); // Placeholder

        // Attributes emit.
        if let Some(bgp_attr) = &self.bgp_attr {
            bgp_attr.attr_emit_opt(buf.get_mut(), self.as4);
        }

        // MP reach: as many NLRIs as fit next to what the packet already
        // holds; the rest stay queued for the next call. Not even one
        // fitting means the fixed preamble alone exceeds the budget —
        // refuse to emit an empty MP_REACH, as `pop_ipv4_mp_reach` does.
        let emitted = mp_update.attr_emit_mut(buf.get_mut(), self.max_packet_size);
        if emitted == 0 {
            return None;
        }

        // Fill in attr length.
        let attr_len: u16 = (buf.len() - attr_len_pos - 2) as u16;
        let _ = buf.put_u16_at(attr_len_pos, attr_len);

        // Fill in total length.
        let length: u16 = buf.len() as u16;
        let _ = buf.put_u16_at(16, length);

        Some(buf.get())
    }
}

/// Why an [`UpdatePacket`] could not be serialised.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum UpdateEmitError {
    /// A length field could not hold the octet count it had to describe. Always
    /// a local construction bug: the caller must chunk to the session's message
    /// budget, as `pop_ipv4` and the update-group emitters do.
    #[error(
        "BGP UPDATE {field} is {len} octets, over the {} the 2-octet length field can describe",
        BGP_EXTENDED_PACKET_LEN
    )]
    TooLong {
        /// Which length field overflowed.
        field: &'static str,
        /// The octet count that could not be encoded.
        len: usize,
    },
}

/// Narrow an octet count to the u16 a BGP length field carries, refusing rather
/// than wrapping.
fn fit_len(field: &'static str, len: usize) -> Result<u16, UpdateEmitError> {
    u16::try_from(len).map_err(|_| UpdateEmitError::TooLong { field, len })
}

impl UpdatePacket {
    /// Serialise this UPDATE, refusing one whose length fields cannot describe
    /// it.
    ///
    /// The BGP header's Length is a single u16 and RFC 8654 caps a message at
    /// [`BGP_EXTENDED_PACKET_LEN`] octets, so an over-long UPDATE has no correct
    /// encoding at all. Casting with `as u16` silently wrapped instead — a
    /// 70023-octet UPDATE declared itself as 4487 — putting a frame on the wire
    /// whose header disagreed with its body and desynchronising the peer's
    /// framing for everything after it. The withdrawn-routes and
    /// total-path-attribute lengths wrapped the same way.
    ///
    /// Only the encodable limit is enforced here, not the session's
    /// `max_packet_size`: an UPDATE between that budget and 65535 octets is
    /// already emitted today, and rejecting it would be a behaviour change
    /// beyond removing the silent corruption. Callers that batch an unbounded
    /// number of NLRI are still responsible for chunking to `max_packet_size`.
    pub fn try_emit(mut self) -> Result<BytesMut, UpdateEmitError> {
        self.map_evpn_labels(|label| label << 4);
        let mut buf = BytesMut::new();
        let header: BytesMut = self.header.into();
        buf.put(&header[..]);

        // IPv4 unicast withdraw.
        let withdraw_len_pos = buf.len();
        buf.put_u16(0u16); // Placeholder.
        let withdraw_pos: std::ops::Range<usize> = withdraw_len_pos..withdraw_len_pos + 2;
        for ip in self.ipv4_withdraw.iter() {
            if ip.id != 0 {
                buf.put_u32(ip.id);
            }
            buf.put_u8(ip.prefix.prefix_len());
            let plen = nlri_psize(ip.prefix.prefix_len());
            buf.put(&ip.prefix.addr().octets()[0..plen]);
        }
        let withdraw_len = fit_len("withdrawn routes length", buf.len() - withdraw_len_pos - 2)?;
        buf[withdraw_pos].copy_from_slice(&withdraw_len.to_be_bytes());

        // Attributes length.
        let attr_len_pos = buf.len();
        buf.put_u16(0u16); // Placeholder
        let attr_pos: std::ops::Range<usize> = attr_len_pos..attr_len_pos + 2;

        // Attributes emit.
        if let Some(bgp_attr) = self.bgp_attr {
            bgp_attr.attr_emit_opt(&mut buf, self.as4);
        }

        // MP reach.
        if let Some(mp_update) = self.mp_update {
            mp_update.attr_emit(&mut buf);
        }

        // MP unreach.
        if let Some(mp_withdraw) = self.mp_withdraw {
            mp_withdraw.attr_emit(&mut buf);
        }

        let attr_len = fit_len("total path attribute length", buf.len() - attr_len_pos - 2)?;
        buf[attr_pos].copy_from_slice(&attr_len.to_be_bytes());

        // IPv4 unicast update.
        for ip in self.ipv4_update.iter() {
            if ip.id != 0 {
                buf.put_u32(ip.id);
            }
            buf.put_u8(ip.prefix.prefix_len());
            let plen = nlri_psize(ip.prefix.prefix_len());
            buf.put(&ip.prefix.addr().octets()[0..plen]);
        }

        const LENGTH_POS: std::ops::Range<usize> = 16..18;
        let length = fit_len("message length", buf.len())?;
        buf[LENGTH_POS].copy_from_slice(&length.to_be_bytes());

        Ok(buf)
    }
}

impl TryFrom<UpdatePacket> for BytesMut {
    type Error = UpdateEmitError;

    fn try_from(update: UpdatePacket) -> Result<Self, Self::Error> {
        update.try_emit()
    }
}

impl fmt::Debug for UpdatePacket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "{}", self)
    }
}

impl fmt::Display for UpdatePacket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "Update Message:")?;
        if let Some(bgp_attr) = &self.bgp_attr {
            write!(f, "{}", bgp_attr)?;
        }
        if !self.ipv4_update.is_empty() {
            writeln!(f, " IPv4 Updates:")?;
            for update in self.ipv4_update.iter() {
                writeln!(f, "  {}", update.prefix)?;
            }
        }
        if !self.ipv4_withdraw.is_empty() {
            writeln!(f, " IPv4 Withdraw:")?;
            for withdraw in self.ipv4_withdraw.iter() {
                writeln!(f, "  {}", withdraw.prefix)?;
            }
        }
        if let Some(mp_update) = &self.mp_update {
            write!(f, "{}", mp_update)?;
        }
        if let Some(mp_withdraw) = &self.mp_withdraw {
            write!(f, "{}", mp_withdraw)?;
        }
        if self.bgp_attr.is_none()
            && self.mp_update.is_none()
            && self.mp_withdraw.is_none()
            && self.ipv4_update.is_empty()
            && self.ipv4_withdraw.is_empty()
        {
            writeln!(f, " EoR: IPv4/Unicast")?;
        }
        Ok(())
    }
}

impl UpdatePacket {
    /// Does the UPDATE have a D-PATH on routes other than VPN and EVPN
    /// ones? RFC 10039 §4: those are treated as withdrawn.
    fn d_path_misplaced(&self) -> bool {
        let has_d_path = self.bgp_attr.as_ref().is_some_and(|a| a.d_path.is_some());
        let other_mp = self.mp_update.as_ref().is_some_and(|mp| {
            !matches!(
                mp,
                MpReachAttr::Vpnv4(_) | MpReachAttr::Vpnv6(_) | MpReachAttr::Evpn { .. }
            )
        });
        has_d_path && (other_mp || !self.ipv4_update.is_empty())
    }

    pub fn parse_packet(
        input: &[u8],
        as4: bool,
        opt: Option<ParseOption>,
    ) -> Result<(&[u8], UpdatePacket), BgpParseError> {
        let add_path = if let Some(opt) = opt.as_ref() {
            opt.is_add_path_recv(Afi::Ip, Safi::Unicast)
        } else {
            false
        };
        let evpn_default_vxlan = opt.as_ref().is_some_and(|opt| opt.evpn_default_vxlan);
        let (input, mut packet) = UpdatePacket::parse_be(input)?;
        let (input, withdraw_len) = be_u16(input)?;
        let (input, mut withdrawal) = parse_bgp_nlri_ipv4(input, withdraw_len, add_path)?;
        packet.ipv4_withdraw.append(&mut withdrawal);
        let (input, attr_len) = be_u16(input)?;
        let (input, bgp_attr, mp_update, mp_withdraw, treat_as_withdraw) = if attr_len > 0 {
            parse_bgp_update_attribute(input, attr_len, as4, opt)?
        } else {
            (input, None, None, None, false)
        };
        packet.bgp_attr = bgp_attr;
        packet.mp_update = mp_update;
        // MP_REACH may precede Extended Communities and Prefix-SID.
        if evpn_default_vxlan {
            packet.default_evpn_to_vxlan();
        }
        packet.map_evpn_labels(|field| field >> 4);
        packet.mp_withdraw = mp_withdraw;
        packet.treat_as_withdraw = treat_as_withdraw;
        let nlri_len = packet
            .header
            .length
            .saturating_sub(BGP_HEADER_LEN)
            .saturating_sub(2)
            .saturating_sub(withdraw_len)
            .saturating_sub(2)
            .saturating_sub(attr_len);
        let (input, mut updates) = parse_bgp_nlri_ipv4(input, nlri_len, add_path)?;
        packet.ipv4_update.append(&mut updates);
        if packet.d_path_misplaced() {
            packet.treat_as_withdraw = true;
        }
        Ok((input, packet))
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use ipnet::Ipv4Net;

    use super::*;
    use crate::{BgpPeerType, Direct};

    /// An UPDATE too long for the 2-octet header Length must be refused, not
    /// wrapped. Regression: `buf.len() as u16` silently truncated, so a
    /// 70023-octet UPDATE went out declaring itself 4487 octets — the peer
    /// framed 4487 bytes as one message and then mis-framed everything after.
    #[test]
    fn oversized_update_is_refused_not_wrapped() {
        // Each inline NLRI is 1 (prefix length) + 4 (prefix) = 5 octets;
        // 14000 * 5 = 70000, past what the Length field can describe.
        let mut update = UpdatePacket::default();
        for i in 0..14000u32 {
            let addr = std::net::Ipv4Addr::from(0x0A00_0000u32 + i * 256);
            update.ipv4_update.push(Ipv4Nlri {
                id: 0,
                prefix: Ipv4Net::new(addr, 32).unwrap(),
            });
        }
        match update.try_emit() {
            Err(UpdateEmitError::TooLong { field, len }) => {
                assert_eq!(field, "message length");
                assert!(len > u16::MAX as usize, "reported the real octet count");
            }
            Ok(buf) => panic!(
                "oversized UPDATE must not encode (got {} octets)",
                buf.len()
            ),
        }
    }

    /// An UPDATE that fits still encodes, and its header Length matches the
    /// octets actually produced.
    #[test]
    fn encodable_update_reports_its_true_length() {
        let mut update = UpdatePacket::default();
        for i in 0..10u32 {
            let addr = std::net::Ipv4Addr::from(0x0A00_0000u32 + i * 256);
            update.ipv4_update.push(Ipv4Nlri {
                id: 0,
                prefix: Ipv4Net::new(addr, 32).unwrap(),
            });
        }
        let buf = update.try_emit().expect("must encode");
        let declared = u16::from_be_bytes([buf[16], buf[17]]) as usize;
        assert_eq!(declared, buf.len(), "header Length matches the body");
    }

    fn nlri(prefix: &str) -> Ipv4Nlri {
        Ipv4Nlri {
            id: 0,
            prefix: prefix.parse::<Ipv4Net>().unwrap(),
        }
    }

    /// Encode via `pop_ipv4_mp_reach` and parse the bytes back through
    /// `UpdatePacket::parse_packet`, then assert the recovered
    /// MP_REACH carries the next-hop and prefixes we put in.
    fn encode_and_parse(
        next_hop: Ipv4MpReachNextHop,
        nlris: &[Ipv4Nlri],
        max: usize,
    ) -> (UpdatePacket, Vec<BytesMut>) {
        let mut update = UpdatePacket::with_max_packet_size(max);
        update.bgp_attr = Some(BgpAttr::new());
        update.ipv4_update = nlris.to_vec();

        let mut packets = Vec::new();
        while let Some(bytes) = update.pop_ipv4_mp_reach(next_hop) {
            packets.push(bytes);
        }
        assert!(!packets.is_empty(), "expected at least one packet");

        let (_, parsed) =
            UpdatePacket::parse_packet(&packets[0], true, None).expect("must round-trip");
        (parsed, packets)
    }

    /// The IPv4 NEXT_HOP the egress builder set (our router-id) must not
    /// ride beside the MP_REACH: FRR would resolve it instead of the
    /// link-local and never install the route.
    #[test]
    fn mp_reach_update_carries_no_ipv4_next_hop() {
        let ll: Ipv6Addr = "fe80::ae1f:6bff:fe7b:ed30".parse().unwrap();
        let mut attr = BgpAttr::new();
        attr.nexthop = Some(crate::BgpNexthop::Ipv4("10.132.32.1".parse().unwrap()));
        let mut update = UpdatePacket::with_max_packet_size(BGP_PACKET_LEN);
        update.bgp_attr = Some(attr);
        update.ipv4_update = vec![nlri("10.132.32.1/32")];
        let bytes = update
            .pop_ipv4_mp_reach(Ipv4MpReachNextHop::LinkLocal(ll))
            .expect("one packet");

        let (_, parsed) = UpdatePacket::parse_packet(&bytes, true, None).expect("must round-trip");
        let parsed_attr = parsed.bgp_attr.expect("attributes");
        assert!(
            !matches!(parsed_attr.nexthop, Some(crate::BgpNexthop::Ipv4(_))),
            "IPv4 NEXT_HOP emitted beside MP_REACH: {:?}",
            parsed_attr.nexthop
        );
        match parsed.mp_update {
            Some(MpReachAttr::Ipv4 { nhop, updates, .. }) => {
                assert_eq!(nhop, IpAddr::V6(ll));
                assert_eq!(updates.len(), 1);
                assert_eq!(updates[0].prefix.to_string(), "10.132.32.1/32");
            }
            other => panic!("expected an IPv4 MP_REACH, got {other:?}"),
        }
    }

    #[test]
    fn returns_none_with_no_nlris() {
        let mut update = UpdatePacket::new();
        let ll: Ipv6Addr = "fe80::1".parse().unwrap();
        assert!(
            update
                .pop_ipv4_mp_reach(Ipv4MpReachNextHop::LinkLocal(ll))
                .is_none()
        );
    }

    #[test]
    fn single_prefix_round_trips_through_decoder() {
        let ll: Ipv6Addr = "fe80::1".parse().unwrap();
        let (parsed, _) = encode_and_parse(
            Ipv4MpReachNextHop::LinkLocal(ll),
            &[nlri("10.0.0.0/24")],
            BGP_PACKET_LEN,
        );
        match parsed.mp_update {
            Some(MpReachAttr::Ipv4 { nhop, updates, .. }) => {
                assert_eq!(nhop, IpAddr::V6(ll));
                assert_eq!(updates.len(), 1);
                assert_eq!(updates[0].prefix.to_string(), "10.0.0.0/24");
            }
            other => panic!("expected MpReachAttr::Ipv4, got {other:?}"),
        }
    }

    /// 32-octet form carries `global || link-local`. The decoder
    /// surfaces the global half, matching the RFC 8950 §3 receiver
    /// recommendation and the convention FRR / IOS-XR follow.
    #[test]
    fn dual_nexthop_round_trips_global_half_to_decoder() {
        let global: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let ll: Ipv6Addr = "fe80::abcd".parse().unwrap();
        let (parsed, _) = encode_and_parse(
            Ipv4MpReachNextHop::Dual {
                global,
                link_local: ll,
            },
            &[nlri("10.0.0.0/24")],
            BGP_PACKET_LEN,
        );
        match parsed.mp_update {
            Some(MpReachAttr::Ipv4 { nhop, updates, .. }) => {
                assert_eq!(nhop, IpAddr::V6(global));
                assert_eq!(updates.len(), 1);
            }
            other => panic!("expected MpReachAttr::Ipv4, got {other:?}"),
        }
    }

    /// Issue repro: a full UPDATE that carries IPv4 unicast only inside
    /// MP_REACH (RFC 4760 §3) with a v4 next-hop — no traditional NLRI —
    /// alongside the usual ORIGIN / AS_PATH / NEXT_HOP attributes. It
    /// must decode to an `MpReachAttr::Ipv4` mp_update carrying the v4
    /// next-hop so ingestion can treat it like traditional NLRI.
    #[test]
    fn ipv4_unicast_mp_reach_with_v4_nexthop_full_packet_decodes() {
        let mut attrs = vec![0x40u8, 0x01, 0x01, 0x00]; // ORIGIN = IGP
        // AS_PATH: one AS_SEQUENCE of AS 65001 (4-octet, as4 session).
        attrs.extend_from_slice(&[0x40, 0x02, 0x06, 0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9]);
        // A NEXT_HOP attribute rides along too (the issue's sender set
        // both); MP_REACH's next-hop must win at ingestion.
        attrs.extend_from_slice(&[0x40, 0x03, 0x04, 192, 0, 2, 254]);
        // MP_REACH: AFI=1/SAFI=1, nhop_len=4, 192.0.2.1, SNPA=0,
        // NLRI 10.0.0.0/24.
        let value = [0x00u8, 0x01, 0x01, 0x04, 192, 0, 2, 1, 0x00, 24, 10, 0, 0];
        attrs.push(0x80); // optional
        attrs.push(14); // type = MP_REACH_NLRI
        attrs.push(value.len() as u8);
        attrs.extend_from_slice(&value);

        let mut buf = vec![0xffu8; 16];
        let total = BGP_HEADER_LEN as usize + 2 + 2 + attrs.len();
        buf.extend_from_slice(&(total as u16).to_be_bytes());
        buf.push(2); // type = UPDATE
        buf.extend_from_slice(&0u16.to_be_bytes()); // withdrawn routes length
        buf.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
        buf.extend_from_slice(&attrs);

        let (_, parsed) = UpdatePacket::parse_packet(&buf, true, None).expect("must decode");
        assert!(parsed.ipv4_update.is_empty(), "no traditional NLRI");
        assert!(!parsed.treat_as_withdraw);
        match parsed.mp_update {
            Some(MpReachAttr::Ipv4 { nhop, updates, .. }) => {
                assert_eq!(nhop, IpAddr::V4("192.0.2.1".parse().unwrap()));
                assert_eq!(updates.len(), 1);
                assert_eq!(updates[0].prefix.to_string(), "10.0.0.0/24");
            }
            other => panic!("expected MpReachAttr::Ipv4 with v4 next-hop, got {other:?}"),
        }
    }

    /// A full UPDATE with ORIGIN / AS_PATH / NEXT_HOP, one LOCAL_PREF
    /// attribute of `lp_len` octets (4 = well-formed, carrying 500) and
    /// the traditional NLRI 10.0.0.0/24.
    fn update_with_local_pref(lp_len: u8) -> Vec<u8> {
        let mut attrs = vec![0x40u8, 0x01, 0x01, 0x00]; // ORIGIN = IGP
        // AS_PATH: one AS_SEQUENCE of AS 65001 (4-octet, as4 session).
        attrs.extend_from_slice(&[0x40, 0x02, 0x06, 0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9]);
        attrs.extend_from_slice(&[0x40, 0x03, 0x04, 192, 0, 2, 1]); // NEXT_HOP
        attrs.extend_from_slice(&[0x40, 0x05, lp_len]); // LOCAL_PREF header
        attrs.extend_from_slice(&500u32.to_be_bytes()[..lp_len as usize]);
        let nlri = [24u8, 10, 0, 0];
        let mut buf = vec![0xffu8; 16];
        let total = BGP_HEADER_LEN as usize + 2 + 2 + attrs.len() + nlri.len();
        buf.extend_from_slice(&(total as u16).to_be_bytes());
        buf.push(2); // type = UPDATE
        buf.extend_from_slice(&0u16.to_be_bytes()); // withdrawn routes length
        buf.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
        buf.extend_from_slice(&attrs);
        buf.extend_from_slice(&nlri);
        buf
    }

    fn opt_for(peer_type: BgpPeerType) -> Option<ParseOption> {
        Some(ParseOption {
            as4: Direct {
                send: true,
                recv: true,
            },
            peer_type,
            ..Default::default()
        })
    }

    /// RFC 4271 §5.1.5: a LOCAL_PREF received from an external peer MUST
    /// be ignored — the parser drops it, the rest of the UPDATE stands.
    #[test]
    fn local_pref_from_ebgp_peer_is_discarded() {
        let buf = update_with_local_pref(4);
        let (_, parsed) = UpdatePacket::parse_packet(&buf, true, opt_for(BgpPeerType::Ebgp))
            .expect("must decode");
        let attr = parsed.bgp_attr.expect("attributes present");
        assert_eq!(attr.local_pref, None, "eBGP: attribute discard");
        assert_eq!(attr.aspath.map(|p| p.length), Some(1), "AS_PATH intact");
        assert!(attr.nexthop.is_some(), "NEXT_HOP intact");
        assert_eq!(parsed.ipv4_update.len(), 1, "the route itself is accepted");
        assert!(!parsed.treat_as_withdraw);
    }

    /// The internal side keeps it: on iBGP the attribute is the signal it
    /// exists to carry.
    #[test]
    fn local_pref_from_ibgp_peer_is_kept() {
        let buf = update_with_local_pref(4);
        let (_, parsed) = UpdatePacket::parse_packet(&buf, true, opt_for(BgpPeerType::Ibgp))
            .expect("must decode");
        let attr = parsed.bgp_attr.expect("attributes present");
        assert_eq!(attr.local_pref.map(|lp| lp.local_pref), Some(500));
    }

    /// With no `ParseOption` at all nothing says the session is external,
    /// so the parser keeps the attribute (the default session type is
    /// `Ibgp`). Every production parse passes the session's option; this
    /// pins the stance for option-less callers.
    #[test]
    fn local_pref_is_kept_when_no_option_is_given() {
        let buf = update_with_local_pref(4);
        let (_, parsed) = UpdatePacket::parse_packet(&buf, true, None).expect("must decode");
        let attr = parsed.bgp_attr.expect("attributes present");
        assert_eq!(attr.local_pref.map(|lp| lp.local_pref), Some(500));
        assert_eq!(parsed.ipv4_update.len(), 1);
    }

    /// RFC 7606 §7.5: from an external peer the discard applies whether
    /// or not the attribute is well-formed; a 3-octet LOCAL_PREF must not
    /// cost the route or the session.
    #[test]
    fn malformed_local_pref_from_ebgp_peer_is_discarded_not_withdrawn() {
        let buf = update_with_local_pref(3);
        let (_, parsed) = UpdatePacket::parse_packet(&buf, true, opt_for(BgpPeerType::Ebgp))
            .expect("must decode");
        let attr = parsed.bgp_attr.expect("attributes present");
        assert_eq!(attr.local_pref, None);
        assert_eq!(parsed.ipv4_update.len(), 1);
        assert!(!parsed.treat_as_withdraw);
    }

    /// A full UPDATE with ORIGIN / AS_PATH / NEXT_HOP, the raw attribute
    /// TLVs in `extra` (flags, type, length, value), and the traditional
    /// NLRI 10.0.0.0/24.
    fn update_with_extra_attrs(extra: &[u8]) -> Vec<u8> {
        let mut attrs = vec![0x40u8, 0x01, 0x01, 0x00]; // ORIGIN = IGP
        // AS_PATH: one AS_SEQUENCE of AS 65001 (4-octet, as4 session).
        attrs.extend_from_slice(&[0x40, 0x02, 0x06, 0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9]);
        attrs.extend_from_slice(&[0x40, 0x03, 0x04, 192, 0, 2, 1]); // NEXT_HOP
        attrs.extend_from_slice(extra);
        let nlri = [24u8, 10, 0, 0];
        let mut buf = vec![0xffu8; 16];
        let total = BGP_HEADER_LEN as usize + 2 + 2 + attrs.len() + nlri.len();
        buf.extend_from_slice(&(total as u16).to_be_bytes());
        buf.push(2); // type = UPDATE
        buf.extend_from_slice(&0u16.to_be_bytes()); // withdrawn routes length
        buf.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
        buf.extend_from_slice(&attrs);
        buf.extend_from_slice(&nlri);
        buf
    }

    /// ORIGINATOR_ID (optional non-transitive, type 9) with `value`.
    fn originator_id_tlv(value: &[u8]) -> Vec<u8> {
        let mut tlv = vec![0x80u8, 9, value.len() as u8];
        tlv.extend_from_slice(value);
        tlv
    }

    /// CLUSTER_LIST (optional non-transitive, type 10) with `value`.
    fn cluster_list_tlv(value: &[u8]) -> Vec<u8> {
        let mut tlv = vec![0x80u8, 10, value.len() as u8];
        tlv.extend_from_slice(value);
        tlv
    }

    /// Well-formed ORIGINATOR_ID 10.0.0.2 + CLUSTER_LIST [10.0.0.9 10.0.0.2].
    fn well_formed_rr_attrs() -> Vec<u8> {
        let mut extra = originator_id_tlv(&[10, 0, 0, 2]);
        extra.extend(cluster_list_tlv(&[10, 0, 0, 9, 10, 0, 0, 2]));
        extra
    }

    /// RFC 7606 §7.9 / §7.10: ORIGINATOR_ID and CLUSTER_LIST received from
    /// an external neighbor "SHALL be discarded using the approach of
    /// 'attribute discard'". They describe reflection inside the sender's
    /// AS; kept, they would decide the tie-break against our own peers and
    /// be relayed into our AS, where a match on a local router-id drops
    /// the route as a reflection loop.
    #[test]
    fn rr_attrs_from_ebgp_peer_are_discarded() {
        let buf = update_with_extra_attrs(&well_formed_rr_attrs());
        let (_, parsed) = UpdatePacket::parse_packet(&buf, true, opt_for(BgpPeerType::Ebgp))
            .expect("must decode");
        let attr = parsed.bgp_attr.expect("attributes present");
        assert_eq!(attr.originator_id, None, "eBGP: ORIGINATOR_ID discarded");
        assert_eq!(attr.cluster_list, None, "eBGP: CLUSTER_LIST discarded");
        assert!(attr.nexthop.is_some(), "NEXT_HOP intact");
        assert_eq!(parsed.ipv4_update.len(), 1, "the route itself is accepted");
        assert!(!parsed.treat_as_withdraw);
    }

    /// From an internal neighbor they are the reflection state RFC 4456
    /// defines, and are kept.
    #[test]
    fn rr_attrs_from_ibgp_peer_are_kept() {
        let buf = update_with_extra_attrs(&well_formed_rr_attrs());
        let (_, parsed) = UpdatePacket::parse_packet(&buf, true, opt_for(BgpPeerType::Ibgp))
            .expect("must decode");
        let attr = parsed.bgp_attr.expect("attributes present");
        assert_eq!(
            attr.originator_id.map(|o| o.id()),
            Some("10.0.0.2".parse().unwrap())
        );
        assert_eq!(
            attr.cluster_list.map(|c| c.list),
            Some(vec![
                "10.0.0.9".parse().unwrap(),
                "10.0.0.2".parse().unwrap()
            ])
        );
        assert_eq!(parsed.ipv4_update.len(), 1);
    }

    /// The external-side discard applies whether or not the attribute is
    /// well-formed: a 3-octet ORIGINATOR_ID or a 5-octet CLUSTER_LIST from
    /// an eBGP peer costs neither the route nor the session.
    #[test]
    fn malformed_rr_attrs_from_ebgp_peer_are_discarded_not_fatal() {
        for extra in [
            originator_id_tlv(&[10, 0, 0]),
            cluster_list_tlv(&[10, 0, 0, 9, 10]),
        ] {
            let buf = update_with_extra_attrs(&extra);
            let (_, parsed) = UpdatePacket::parse_packet(&buf, true, opt_for(BgpPeerType::Ebgp))
                .unwrap_or_else(|e| panic!("{extra:02x?}: must decode, got {e:?}"));
            let attr = parsed.bgp_attr.expect("attributes present");
            assert_eq!(attr.originator_id, None, "{extra:02x?}");
            assert_eq!(attr.cluster_list, None, "{extra:02x?}");
            assert_eq!(parsed.ipv4_update.len(), 1, "{extra:02x?}");
            assert!(!parsed.treat_as_withdraw, "{extra:02x?}");
        }
    }

    /// RFC 7606 §7.9 / §7.10, internal side: an ORIGINATOR_ID whose length
    /// is not 4, or a CLUSTER_LIST whose length is not a non-zero multiple
    /// of 4, is malformed and the UPDATE "SHALL be handled using the
    /// approach of 'treat-as-withdraw'" — not a session reset, and not
    /// silently accepted (a 5-octet ORIGINATOR_ID or an empty CLUSTER_LIST
    /// must not parse as if well-formed).
    #[test]
    fn malformed_rr_attrs_from_ibgp_peer_are_treat_as_withdraw() {
        for extra in [
            originator_id_tlv(&[10, 0, 0]),
            originator_id_tlv(&[10, 0, 0, 2, 0]),
            cluster_list_tlv(&[10, 0, 0, 9, 10]),
            cluster_list_tlv(&[]),
        ] {
            let buf = update_with_extra_attrs(&extra);
            let (_, parsed) = UpdatePacket::parse_packet(&buf, true, opt_for(BgpPeerType::Ibgp))
                .unwrap_or_else(|e| panic!("{extra:02x?}: must decode, got {e:?}"));
            assert!(parsed.treat_as_withdraw, "{extra:02x?}: treat-as-withdraw");
        }
    }

    /// Review probe for #11: recovering from a malformed RR attribute
    /// must still decode subsequent IPv6 reach and explicit withdrawals.
    #[test]
    fn probe_rr_attr_recovery_preserves_ipv6_nlri() {
        for rr in [originator_id_tlv(&[10, 0, 0]), cluster_list_tlv(&[])] {
            let mut extra = rr;
            // MP_REACH: IPv6 unicast, next-hop 2001:db8::1,
            // reachable prefix 2001:db8:1::/48.
            let mut reach = vec![0, 2, 1, 16];
            reach.extend_from_slice(
                &"2001:db8::1"
                    .parse::<std::net::Ipv6Addr>()
                    .unwrap()
                    .octets(),
            );
            reach.extend_from_slice(&[0, 48, 0x20, 1, 0x0d, 0xb8, 0, 1]);
            extra.extend_from_slice(&[0x80, 14, reach.len() as u8]);
            extra.extend_from_slice(&reach);
            // MP_UNREACH: explicitly withdrawn 2001:db8:2::/48.
            extra.extend_from_slice(&[0x80, 15, 10, 0, 2, 1, 48, 0x20, 1, 0x0d, 0xb8, 0, 2]);
            let buf = update_with_extra_attrs(&extra);
            for peer_type in [BgpPeerType::Ebgp, BgpPeerType::Ibgp] {
                let (_, parsed) = UpdatePacket::parse_packet(&buf, true, opt_for(peer_type))
                    .expect("recoverable RR attribute must not hide the remaining NLRIs");
                assert_eq!(parsed.treat_as_withdraw, peer_type == BgpPeerType::Ibgp);
                assert_eq!(parsed.ipv4_update.len(), 1);
                let Some(MpReachAttr::Ipv6 { updates, .. }) = parsed.mp_update else {
                    panic!("IPv6 reach must survive attribute recovery");
                };
                assert_eq!(updates.len(), 1);
                assert_eq!(updates[0].prefix, "2001:db8:1::/48".parse().unwrap());
                let Some(MpUnreachAttr::Ipv6Nlri(withdrawals)) = parsed.mp_withdraw else {
                    panic!("explicit IPv6 withdrawal must survive attribute recovery");
                };
                assert_eq!(withdrawals.len(), 1);
                assert_eq!(withdrawals[0].prefix, "2001:db8:2::/48".parse().unwrap());
            }
        }
    }

    /// The withdraw-side counterpart: a full UPDATE whose only content is
    /// an IPv4-unicast MP_UNREACH (RFC 4760 §4). Before AFI=1/SAFI=1 was
    /// handled there, this failed to parse, and because MP_UNREACH is not
    /// on the RFC 7606 recoverable lists the peer reader tore the session
    /// down — so a sender that announced via MP_REACH reset the session on
    /// its first withdrawal.
    #[test]
    fn ipv4_unicast_mp_unreach_full_packet_decodes() {
        // MP_UNREACH: AFI=1/SAFI=1, NLRI 10.0.0.0/24.
        let value = [0x00u8, 0x01, 0x01, 24, 10, 0, 0];
        let mut attrs = vec![0x80u8, 15, value.len() as u8];
        attrs.extend_from_slice(&value);

        let mut buf = vec![0xffu8; 16];
        let total = BGP_HEADER_LEN as usize + 2 + 2 + attrs.len();
        buf.extend_from_slice(&(total as u16).to_be_bytes());
        buf.push(2); // type = UPDATE
        buf.extend_from_slice(&0u16.to_be_bytes()); // withdrawn routes length
        buf.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
        buf.extend_from_slice(&attrs);

        let (_, parsed) = UpdatePacket::parse_packet(&buf, true, None).expect("must decode");
        assert!(
            parsed.ipv4_withdraw.is_empty(),
            "no legacy withdrawn routes"
        );
        match parsed.mp_withdraw {
            Some(MpUnreachAttr::Ipv4Nlri(withdraws)) => {
                assert_eq!(withdraws.len(), 1);
                assert_eq!(withdraws[0].prefix.to_string(), "10.0.0.0/24");
            }
            other => panic!("expected MpUnreachAttr::Ipv4Nlri, got {other:?}"),
        }
    }

    #[test]
    fn many_prefixes_round_trip_into_one_packet() {
        let ll: Ipv6Addr = "fe80::abcd".parse().unwrap();
        let prefixes: Vec<Ipv4Nlri> = (0..50).map(|i| nlri(&format!("10.{i}.0.0/24"))).collect();
        let (parsed, packets) =
            encode_and_parse(Ipv4MpReachNextHop::LinkLocal(ll), &prefixes, BGP_PACKET_LEN);
        assert_eq!(packets.len(), 1, "50 /24 should comfortably fit one MTU");
        match parsed.mp_update {
            Some(MpReachAttr::Ipv4 { nhop, updates, .. }) => {
                assert_eq!(nhop, IpAddr::V6(ll));
                assert_eq!(updates.len(), 50);
            }
            other => panic!("expected MpReachAttr::Ipv4, got {other:?}"),
        }
    }

    /// Pagination is forced by squeezing `max_packet_size` so far down
    /// that only one or two NLRIs fit per UPDATE. `parse_packet` on
    /// each emitted buffer must independently recover a valid
    /// MP_REACH; the union of decoded NLRIs must equal what we
    /// pushed in.
    #[test]
    fn pagination_splits_across_packets() {
        let ll: Ipv6Addr = "fe80::1".parse().unwrap();
        // Build 20 distinct /24s; cap at 80 bytes so only one or two
        // NLRIs (~4 bytes each) fit alongside ~50 bytes of header +
        // attrs + MP_REACH preamble.
        let prefixes: Vec<Ipv4Nlri> = (0..20).map(|i| nlri(&format!("10.{i}.0.0/24"))).collect();
        let mut update = UpdatePacket::with_max_packet_size(80);
        update.bgp_attr = Some(BgpAttr::new());
        update.ipv4_update = prefixes.clone();

        let mut packets = Vec::new();
        while let Some(bytes) = update.pop_ipv4_mp_reach(Ipv4MpReachNextHop::LinkLocal(ll)) {
            packets.push(bytes);
        }
        assert!(
            packets.len() > 1,
            "expected pagination, got {} packet(s)",
            packets.len()
        );

        let mut recovered: Vec<String> = Vec::new();
        for buf in &packets {
            let (_, parsed) = UpdatePacket::parse_packet(buf, true, None).expect("decode");
            match parsed.mp_update {
                Some(MpReachAttr::Ipv4 { updates, .. }) => {
                    for u in updates {
                        recovered.push(u.prefix.to_string());
                    }
                }
                other => panic!("unexpected mp_update: {other:?}"),
            }
        }
        recovered.sort();
        let mut expected: Vec<String> = prefixes.iter().map(|n| n.prefix.to_string()).collect();
        expected.sort();
        assert_eq!(recovered, expected);
    }

    /// A `max_packet_size` smaller than the fixed packet preamble (so
    /// the first NLRI can never fit) returns `None` rather than an
    /// empty MP_REACH packet.
    #[test]
    fn returns_none_when_first_nlri_does_not_fit() {
        let ll: Ipv6Addr = "fe80::1".parse().unwrap();
        let mut update = UpdatePacket::with_max_packet_size(40);
        update.bgp_attr = Some(BgpAttr::new());
        update.ipv4_update = vec![nlri("10.0.0.0/24")];
        assert!(
            update
                .pop_ipv4_mp_reach(Ipv4MpReachNextHop::LinkLocal(ll))
                .is_none()
        );
    }
}

/// Pagination of the MP_REACH families whose flush batches one attribute
/// group per `UpdatePacket` (VPNv4, VPNv6, EVPN): every emitted packet must
/// stay within `max_packet_size`, and every queued NLRI must come out
/// exactly once.
#[cfg(test)]
mod mp_reach_pagination_tests {
    use super::*;
    use crate::{
        As4Path, BgpNexthop, Community, EvpnMulticast, EvpnRoute, Ipv6Nlri, Label,
        RouteDistinguisher, Vpnv4Nexthop, Vpnv4Nlri, Vpnv4Reach, Vpnv6Nexthop, Vpnv6Nlri,
        Vpnv6Reach,
    };
    use ipnet::{Ipv4Net, Ipv6Net};
    use std::collections::BTreeSet;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::str::FromStr;

    fn rd() -> RouteDistinguisher {
        RouteDistinguisher::from_str("65001:1").unwrap()
    }

    /// A reflected route's ordinary attributes: AS_PATH plus a community.
    fn attrs(nexthop: BgpNexthop) -> BgpAttr {
        BgpAttr {
            aspath: Some(As4Path::from_str("65001 65002 65003").unwrap()),
            com: Some(Community::from_str("65001:100").unwrap()),
            nexthop: Some(nexthop),
            ..Default::default()
        }
    }

    fn vpnv4_nlri(i: u32) -> Vpnv4Nlri {
        Vpnv4Nlri {
            label: Label::new(100, 0, true),
            rd: rd(),
            nlri: Ipv4Nlri {
                id: 0,
                prefix: Ipv4Net::new(Ipv4Addr::from(0x0A00_0000u32 + (i << 8)), 24).unwrap(),
            },
        }
    }

    /// One VPNv4 attribute group of `n` /24s, as `Peer::flush_vpnv4` builds it.
    fn vpnv4_group(n: u32, max: usize) -> UpdatePacket {
        let nhop = Vpnv4Nexthop {
            rd: rd(),
            nhop: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        };
        let mut update = UpdatePacket::with_max_packet_size(max);
        update.bgp_attr = Some(attrs(BgpNexthop::Vpnv4(nhop.clone())));
        update.mp_update = Some(MpReachAttr::Vpnv4(Vpnv4Reach {
            snpa: 0,
            nhop,
            updates: (0..n).map(vpnv4_nlri).collect(),
        }));
        update
    }

    fn vpnv6_nlri(i: u32) -> Vpnv6Nlri {
        let addr =
            Ipv6Addr::from(0x2001_0DB8_0000_0000_0000_0000_0000_0000u128 | ((i as u128) << 64));
        Vpnv6Nlri {
            label: Label::new(100, 0, true),
            rd: rd(),
            nlri: Ipv6Nlri {
                id: 0,
                prefix: Ipv6Net::new(addr, 64).unwrap(),
            },
        }
    }

    /// One VPNv6 attribute group of `n` /64s, as `Peer::flush_vpnv6` builds it.
    fn vpnv6_group(n: u32, max: usize) -> UpdatePacket {
        let nhop = Vpnv6Nexthop {
            rd: rd(),
            nhop: "2001:db8::1".parse().unwrap(),
        };
        let mut update = UpdatePacket::with_max_packet_size(max);
        update.bgp_attr = Some(attrs(BgpNexthop::Vpnv6(nhop.clone())));
        update.mp_update = Some(MpReachAttr::Vpnv6(Vpnv6Reach {
            snpa: 0,
            nhop,
            updates: (0..n).map(vpnv6_nlri).collect(),
        }));
        update
    }

    /// Type-3 Inclusive Multicast route from originator `10.0.0.0 + i`.
    fn evpn_route(i: u32) -> EvpnRoute {
        EvpnRoute::Multicast(EvpnMulticast {
            id: 0,
            rd: rd(),
            ether_tag: 0,
            addr: IpAddr::V4(Ipv4Addr::from(0x0A00_0000u32 + i)),
        })
    }

    /// One EVPN attribute group of `n` routes, as `Peer::flush_evpn` builds it.
    fn evpn_group(n: u32, max: usize) -> UpdatePacket {
        let nhop = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let mut update = UpdatePacket::with_max_packet_size(max);
        update.bgp_attr = Some(attrs(BgpNexthop::Evpn(nhop)));
        update.mp_update = Some(MpReachAttr::Evpn {
            snpa: 0,
            nhop,
            updates: (0..n).map(evpn_route).collect(),
        });
        update
    }

    /// Pop packets until the emitter runs dry, checking that each one fits
    /// `max`, declares its true length, and parses back; returns the parsed
    /// packets in emission order.
    fn drain(
        update: &mut UpdatePacket,
        pop: fn(&mut UpdatePacket) -> Option<BytesMut>,
        max: usize,
    ) -> Vec<UpdatePacket> {
        let mut parsed = vec![];
        while let Some(bytes) = pop(update) {
            assert!(
                bytes.len() <= max,
                "packet of {} octets exceeds the {} octet budget",
                bytes.len(),
                max
            );
            let declared = u16::from_be_bytes([bytes[16], bytes[17]]) as usize;
            assert_eq!(declared, bytes.len(), "header Length matches the body");
            let (_, packet) = UpdatePacket::parse_packet(&bytes, true, None)
                .expect("an emitted packet must parse back");
            parsed.push(packet);
        }
        parsed
    }

    fn vpnv4_prefixes(packets: &[UpdatePacket]) -> Vec<Ipv4Net> {
        packets
            .iter()
            .flat_map(|p| -> Vec<Ipv4Net> {
                match &p.mp_update {
                    Some(MpReachAttr::Vpnv4(r)) => {
                        r.updates.iter().map(|u| u.nlri.prefix).collect()
                    }
                    other => panic!("expected a VPNv4 MP_REACH, got {:?}", other),
                }
            })
            .collect()
    }

    fn vpnv6_prefixes(packets: &[UpdatePacket]) -> Vec<Ipv6Net> {
        packets
            .iter()
            .flat_map(|p| -> Vec<Ipv6Net> {
                match &p.mp_update {
                    Some(MpReachAttr::Vpnv6(r)) => {
                        r.updates.iter().map(|u| u.nlri.prefix).collect()
                    }
                    other => panic!("expected a VPNv6 MP_REACH, got {:?}", other),
                }
            })
            .collect()
    }

    fn evpn_routes(packets: &[UpdatePacket]) -> Vec<EvpnRoute> {
        packets
            .iter()
            .flat_map(|p| -> Vec<EvpnRoute> {
                match &p.mp_update {
                    Some(MpReachAttr::Evpn { updates, .. }) => updates.clone(),
                    other => panic!("expected an EVPN MP_REACH, got {:?}", other),
                }
            })
            .collect()
    }

    #[test]
    fn vpnv4_group_shares_one_packet() {
        let mut update = vpnv4_group(3, BGP_PACKET_LEN);
        let packets = drain(&mut update, UpdatePacket::pop_vpnv4, BGP_PACKET_LEN);
        assert_eq!(
            packets.len(),
            1,
            "three same-attribute NLRIs ride one UPDATE"
        );
        assert_eq!(vpnv4_prefixes(&packets).len(), 3);
    }

    /// A full-table sized group used to spill past 4096 octets by the
    /// header, path attributes and MP_REACH header, because the budget was
    /// checked against the attribute value alone.
    #[test]
    fn vpnv4_group_paginates_within_4096() {
        let mut update = vpnv4_group(1000, BGP_PACKET_LEN);
        let packets = drain(&mut update, UpdatePacket::pop_vpnv4, BGP_PACKET_LEN);
        assert!(
            packets.len() > 1,
            "1000 VPNv4 NLRIs need more than one packet"
        );
        let got: BTreeSet<Ipv4Net> = vpnv4_prefixes(&packets).into_iter().collect();
        let want: BTreeSet<Ipv4Net> = (0..1000).map(|i| vpnv4_nlri(i).nlri.prefix).collect();
        assert_eq!(got.len(), 1000, "no NLRI is emitted twice");
        assert_eq!(got, want, "every NLRI is emitted");
    }

    /// With RFC 8654 extended messages the same overrun would have wrapped
    /// the 2-octet Length field; the budget must hold at 65535 as well.
    #[test]
    fn vpnv4_group_paginates_within_extended_max() {
        let mut update = vpnv4_group(5000, BGP_EXTENDED_PACKET_LEN);
        let packets = drain(
            &mut update,
            UpdatePacket::pop_vpnv4,
            BGP_EXTENDED_PACKET_LEN,
        );
        assert!(
            packets.len() > 1,
            "5000 VPNv4 NLRIs exceed one extended message"
        );
        assert_eq!(vpnv4_prefixes(&packets).len(), 5000);
    }

    /// A budget too small for even one NLRI beside the attributes yields
    /// `None` instead of an empty MP_REACH, so the flush loop terminates.
    #[test]
    fn vpnv4_returns_none_when_first_nlri_does_not_fit() {
        let mut update = vpnv4_group(1, 40);
        assert!(update.pop_vpnv4().is_none());
    }

    #[test]
    fn vpnv6_group_paginates_within_4096() {
        let mut update = vpnv6_group(1000, BGP_PACKET_LEN);
        let packets = drain(&mut update, UpdatePacket::pop_vpnv6, BGP_PACKET_LEN);
        assert!(
            packets.len() > 1,
            "1000 VPNv6 NLRIs need more than one packet"
        );
        let got: BTreeSet<Ipv6Net> = vpnv6_prefixes(&packets).into_iter().collect();
        let want: BTreeSet<Ipv6Net> = (0..1000).map(|i| vpnv6_nlri(i).nlri.prefix).collect();
        assert_eq!(got.len(), 1000, "no NLRI is emitted twice");
        assert_eq!(got, want, "every NLRI is emitted");
    }

    #[test]
    fn vpnv6_returns_none_when_first_nlri_does_not_fit() {
        let mut update = vpnv6_group(1, 40);
        assert!(update.pop_vpnv6().is_none());
    }

    /// EVPN used to emit a whole attribute group in one packet regardless
    /// of size; it now paginates like VPNv4 and keeps the route order.
    #[test]
    fn evpn_group_paginates_within_4096_in_order() {
        let mut update = evpn_group(1000, BGP_PACKET_LEN);
        let packets = drain(&mut update, UpdatePacket::pop_evpn, BGP_PACKET_LEN);
        assert!(
            packets.len() > 1,
            "1000 EVPN routes need more than one packet"
        );
        let want: Vec<EvpnRoute> = (0..1000).map(evpn_route).collect();
        assert_eq!(evpn_routes(&packets), want, "every route once, in order");
        assert!(
            update.pop_evpn().is_none(),
            "nothing left after the last packet"
        );
    }

    #[test]
    fn evpn_returns_none_when_first_route_does_not_fit() {
        let mut update = evpn_group(1, 40);
        assert!(update.pop_evpn().is_none());
    }
}
