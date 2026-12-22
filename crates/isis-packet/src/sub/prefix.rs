use std::net::{Ipv4Addr, Ipv6Addr};

use bitfield_struct::bitfield;
use bytes::{BufMut, BytesMut};
use ipnet::{Ipv4Net, Ipv6Net};
use nom::bytes::complete::take;
use nom::number::complete::{be_u8, be_u16, be_u32};
use nom::{IResult, Needed};
use nom_derive::*;
use packet_utils::{Algo, safe_split_at};
use serde::{Deserialize, Serialize};

use crate::util::{ParseBe, TlvEmitter, emit_sub_tlvs, parse_sub_block};
use crate::{IsisTlv, IsisTlvType, SidLabelValue, many0_complete};

use super::{
    Behavior, IsisPrefixCode, IsisSrv6MirrorSub2Code, IsisSrv6SidSub2Code, IsisSubTlvUnknown,
};

impl_parse_subs!(IsisSubTlv, IsisSub2Tlv, IsisMirrorSub2Tlv);

#[derive(Debug, NomBE, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "kebab-case")]
#[nom(Selector = "IsisPrefixCode")]
pub enum IsisSubTlv {
    #[nom(Selector = "IsisPrefixCode::PrefixSid")]
    PrefixSid(IsisSubPrefixSid),
    #[nom(Selector = "IsisPrefixCode::PrefixAttrFlags")]
    PrefixAttrFlags(IsisSubPrefixAttrFlags),
    #[nom(Selector = "IsisPrefixCode::Srv6EndSid")]
    Srv6EndSid(IsisSubSrv6EndSid),
    #[nom(Selector = "IsisPrefixCode::Srv6MirrorSid")]
    Srv6MirrorSid(IsisSubSrv6MirrorSid),
    #[nom(Selector = "IsisPrefixCode::Ipv4SourceRouterId")]
    Ipv4SourceRouterId(IsisSubIpv4SourceRouterId),
    #[nom(Selector = "IsisPrefixCode::Ipv6SourceRouterId")]
    Ipv6SourceRouterId(IsisSubIpv6SourceRouterId),
    #[nom(Selector = "_")]
    Unknown(IsisSubTlvUnknown),
}

#[bitfield(u8, debug = true)]
#[derive(PartialEq)]
pub struct PrefixSidFlags {
    #[bits(2)]
    pub resvd: u8,
    pub l_flag: bool,
    pub v_flag: bool,
    pub e_flag: bool,
    pub p_flag: bool,
    pub n_flag: bool,
    pub r_flag: bool,
}

impl ParseBe<PrefixSidFlags> for PrefixSidFlags {
    fn parse_be(input: &[u8]) -> IResult<&[u8], Self> {
        let (input, flags) = be_u8(input)?;
        Ok((input, flags.into()))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct IsisSubPrefixSid {
    pub flags: PrefixSidFlags,
    pub algo: Algo,
    pub sid: SidLabelValue,
}

impl ParseBe<IsisSubPrefixSid> for IsisSubPrefixSid {
    fn parse_be(input: &[u8]) -> IResult<&[u8], Self> {
        let (input, flags) = PrefixSidFlags::parse_be(input)?;
        let (input, algo) = Algo::parse_be(input)?;
        // RFC 8667 §2.1.1.1: the V/L flags decide the SID form — see
        // `SidLabelValue::parse_be_flags`.
        let (input, sid) = SidLabelValue::parse_be_flags(input, flags.v_flag(), flags.l_flag())?;
        Ok((input, Self { flags, algo, sid }))
    }
}

impl TlvEmitter for IsisSubPrefixSid {
    fn typ(&self) -> u8 {
        IsisPrefixCode::PrefixSid.into()
    }

    fn len(&self) -> u8 {
        2 + self.sid.len()
    }

    fn emit(&self, buf: &mut BytesMut) {
        // Derive V/L from the SID form (RFC 8667: V=L=1 label, V=L=0
        // index) so the emitted flags can never disagree with the
        // width that follows.
        let flags = match self.sid {
            SidLabelValue::Label(_) => self.flags.with_v_flag(true).with_l_flag(true),
            SidLabelValue::Index(_) => self.flags.with_v_flag(false).with_l_flag(false),
        };
        buf.put_u8(flags.into());
        buf.put_u8(self.algo.into());
        self.sid.emit(buf);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct IsisSubSrv6EndSid {
    pub flags: u8,
    pub behavior: Behavior,
    pub sid: Ipv6Addr,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub sub2s: Vec<IsisSub2Tlv>,
}

impl ParseBe<IsisSubSrv6EndSid> for IsisSubSrv6EndSid {
    fn parse_be(input: &[u8]) -> IResult<&[u8], Self> {
        let (input, flags) = be_u8(input)?;
        let (input, behavior) = be_u16(input)?;
        let (input, sid) = Ipv6Addr::parse_be(input)?;
        let (input, sub2s) = parse_sid_sub2s(input)?;
        Ok((
            input,
            Self {
                flags,
                behavior: behavior.into(),
                sid,
                sub2s,
            },
        ))
    }
}

impl TlvEmitter for IsisSubSrv6EndSid {
    fn typ(&self) -> u8 {
        IsisPrefixCode::Srv6EndSid.into()
    }

    fn len(&self) -> u8 {
        // Flags(1)+Behavior(2)+Sid(16)+Sub2Len(1)+Sub2
        let len: usize = self.sub2s.iter().map(|sub| sub.len() as usize + 2).sum();
        (1 + 2 + 16 + 1 + len).min(255) as u8
    }

    fn emit(&self, buf: &mut BytesMut) {
        buf.put_u8(self.flags);
        buf.put_u16(self.behavior.into());
        buf.put(&self.sid.octets()[..]);
        emit_sub_tlvs(buf, |buf| {
            for sub2 in &self.sub2s {
                sub2.emit(buf);
            }
        });
    }
}

/// draft-ietf-rtgwg-srv6-egress-protection — SRv6 Mirror SID sub-TLV
/// (type 8 inside the SRv6 Locator TLV). Wire layout mirrors the SRv6
/// End SID sub-TLV (RFC 9352 §7.2): Flags(1) + SRv6 Endpoint
/// Behavior(2, = End.M / 74) + SID(16) + sub-sub-TLV-length(1) +
/// sub-sub-TLVs. The draft requires exactly one Protected Locators
/// sub-sub-TLV identifying the protected egress locator(s).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct IsisSubSrv6MirrorSid {
    pub flags: u8,
    pub behavior: Behavior,
    pub sid: Ipv6Addr,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub sub2s: Vec<IsisMirrorSub2Tlv>,
}

impl ParseBe<IsisSubSrv6MirrorSid> for IsisSubSrv6MirrorSid {
    fn parse_be(input: &[u8]) -> IResult<&[u8], Self> {
        let (input, flags) = be_u8(input)?;
        let (input, behavior) = be_u16(input)?;
        let (input, sid) = Ipv6Addr::parse_be(input)?;
        let (input, sub2s) = parse_sub_block(input, IsisMirrorSub2Tlv::parse_subs)?;
        Ok((
            input,
            Self {
                flags,
                behavior: behavior.into(),
                sid,
                sub2s,
            },
        ))
    }
}

impl TlvEmitter for IsisSubSrv6MirrorSid {
    fn typ(&self) -> u8 {
        IsisPrefixCode::Srv6MirrorSid.into()
    }

    fn len(&self) -> u8 {
        // Flags(1)+Behavior(2)+Sid(16)+Sub2Len(1)+Sub2
        let len: usize = self.sub2s.iter().map(|sub| sub.len() as usize + 2).sum();
        (1 + 2 + 16 + 1 + len).min(255) as u8
    }

    fn emit(&self, buf: &mut BytesMut) {
        buf.put_u8(self.flags);
        buf.put_u16(self.behavior.into());
        buf.put(&self.sid.octets()[..]);
        emit_sub_tlvs(buf, |buf| {
            for sub2 in &self.sub2s {
                sub2.emit(buf);
            }
        });
    }
}

/// Protected Locators sub-sub-TLV (type 1) carried inside the SRv6
/// Mirror SID sub-TLV. Encodes one protected egress locator as a
/// Locator-Size (number of significant bits, 1..=128) followed by the
/// ceil(bits/8) most-significant locator octets.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct IsisSub2ProtectedLocators {
    pub locator: Ipv6Net,
}

impl ParseBe<IsisSub2ProtectedLocators> for IsisSub2ProtectedLocators {
    fn parse_be(input: &[u8]) -> IResult<&[u8], Self> {
        let (input, locator_size) = be_u8(input)?;
        let (input, locator) = ptakev6(input, locator_size)?;
        Ok((input, Self { locator }))
    }
}

impl TlvEmitter for IsisSub2ProtectedLocators {
    fn typ(&self) -> u8 {
        IsisSrv6MirrorSub2Code::ProtectedLocators.into()
    }

    fn len(&self) -> u8 {
        1 + psize(self.locator.prefix_len()) as u8
    }

    fn emit(&self, buf: &mut BytesMut) {
        buf.put_u8(self.locator.prefix_len());
        let plen = psize(self.locator.prefix_len());
        if plen != 0 {
            buf.put(&self.locator.addr().octets()[..plen]);
        }
    }
}

#[derive(Debug, NomBE, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "kebab-case")]
#[nom(Selector = "IsisSrv6MirrorSub2Code")]
pub enum IsisMirrorSub2Tlv {
    #[nom(Selector = "IsisSrv6MirrorSub2Code::ProtectedLocators")]
    ProtectedLocators(IsisSub2ProtectedLocators),
    #[nom(Selector = "_")]
    Unknown(IsisSubTlvUnknown),
}

impl IsisMirrorSub2Tlv {
    pub fn len(&self) -> u8 {
        use IsisMirrorSub2Tlv::*;
        match self {
            ProtectedLocators(v) => v.len(),
            Unknown(v) => v.len(),
        }
    }

    pub fn emit(&self, buf: &mut BytesMut) {
        use IsisMirrorSub2Tlv::*;
        match self {
            ProtectedLocators(v) => v.tlv_emit(buf),
            Unknown(v) => v.tlv_emit(buf),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct IsisSub2SidStructure {
    pub lb_len: u8,
    pub ln_len: u8,
    pub fun_len: u8,
    pub arg_len: u8,
}

impl IsisSub2SidStructure {
    /// The four parts describe one 128-bit SID (RFC 8986 §3.1).
    fn fits_sid(&self) -> bool {
        [self.lb_len, self.ln_len, self.fun_len, self.arg_len]
            .into_iter()
            .map(u16::from)
            .sum::<u16>()
            <= 128
    }
}

/// Parse the sub-sub-TLV block of an SRv6 End, End.X or LAN End.X SID.
///
/// RFC 9352 §9: "the parent sub-TLV MUST be ignored by the receiver" when
/// the SID Structure appears more than once in it, readable or not, or
/// when its four sizes add up to more than 128 bits. The error fails the
/// parent's parser, and its registry keeps the parent as `Unknown`.
pub(super) fn parse_sid_sub2s(input: &[u8]) -> IResult<&[u8], Vec<IsisSub2Tlv>> {
    let (rest, sub2s) = parse_sub_block(input, IsisSub2Tlv::parse_subs)?;
    let mut structures = sub2s.iter().filter_map(|sub2| match sub2 {
        IsisSub2Tlv::SidStructure(s) => Some(s.fits_sid()),
        IsisSub2Tlv::Unknown(u) if u.code == IsisSrv6SidSub2Code::SidStructure.into() => Some(true),
        IsisSub2Tlv::Unknown(_) => None,
    });
    let valid = structures.next().unwrap_or(true) && structures.next().is_none();
    if !valid {
        return Err(nom::Err::Error(nom::error::make_error(
            input,
            nom::error::ErrorKind::Verify,
        )));
    }
    Ok((rest, sub2s))
}

impl ParseBe<IsisSub2SidStructure> for IsisSub2SidStructure {
    fn parse_be(input: &[u8]) -> IResult<&[u8], Self> {
        let (input, lb_len) = be_u8(input)?;
        let (input, ln_len) = be_u8(input)?;
        let (input, fun_len) = be_u8(input)?;
        let (input, arg_len) = be_u8(input)?;
        Ok((
            input,
            Self {
                lb_len,
                ln_len,
                fun_len,
                arg_len,
            },
        ))
    }
}

impl TlvEmitter for IsisSub2SidStructure {
    fn typ(&self) -> u8 {
        IsisSrv6SidSub2Code::SidStructure.into()
    }

    fn len(&self) -> u8 {
        4
    }

    fn emit(&self, buf: &mut BytesMut) {
        buf.put_u8(self.lb_len);
        buf.put_u8(self.ln_len);
        buf.put_u8(self.fun_len);
        buf.put_u8(self.arg_len);
    }
}

#[derive(Debug, NomBE, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "kebab-case")]
#[nom(Selector = "IsisSrv6SidSub2Code")]
pub enum IsisSub2Tlv {
    #[nom(Selector = "IsisSrv6SidSub2Code::SidStructure")]
    SidStructure(IsisSub2SidStructure),
    #[nom(Selector = "_")]
    Unknown(IsisSubTlvUnknown),
}

impl IsisSub2Tlv {
    pub fn len(&self) -> u8 {
        use IsisSub2Tlv::*;
        match self {
            SidStructure(v) => v.len(),
            Unknown(v) => v.len(),
        }
    }

    pub fn emit(&self, buf: &mut BytesMut) {
        use IsisSub2Tlv::*;
        match self {
            SidStructure(v) => v.tlv_emit(buf),
            Unknown(v) => v.tlv_emit(buf),
        }
    }
}

impl IsisSubTlv {
    pub fn len(&self) -> u8 {
        use IsisSubTlv::*;
        match self {
            PrefixSid(v) => v.len(),
            PrefixAttrFlags(v) => v.len(),
            Srv6EndSid(v) => v.len(),
            Srv6MirrorSid(v) => v.len(),
            Ipv4SourceRouterId(v) => v.len(),
            Ipv6SourceRouterId(v) => v.len(),
            Unknown(v) => v.len,
        }
    }

    pub fn emit(&self, buf: &mut BytesMut) {
        use IsisSubTlv::*;
        match self {
            PrefixSid(v) => v.tlv_emit(buf),
            PrefixAttrFlags(v) => v.tlv_emit(buf),
            Srv6EndSid(v) => v.tlv_emit(buf),
            Srv6MirrorSid(v) => v.tlv_emit(buf),
            Ipv4SourceRouterId(v) => v.tlv_emit(buf),
            Ipv6SourceRouterId(v) => v.tlv_emit(buf),
            Unknown(v) => v.tlv_emit(buf),
        }
    }
}

/// The flags of the first octet of the Prefix Attribute Flags sub-TLV
/// ([`IsisSubPrefixAttrFlags`]). Bit 0 of the registry is the octet's
/// most significant bit:
///
/// - X (bit 0, RFC 7794): the prefix was redistributed into IS-IS from
///   another protocol. TLVs 135 and 235 have no other way to say so.
/// - R (bit 1, RFC 7794): the prefix was leaked from one level to
///   another, upwards or downwards.
/// - N (bit 2, RFC 7794): the prefix identifies the advertising node
///   (a host prefix of one of its addresses).
/// - E (bit 3, RFC 9088): entropy label capability (ELC).
/// - A (bit 4, RFC 9352): the prefix is an anycast address.
///
/// The three low bits (registry bits 5 to 7) are not named here. They
/// are kept as received and emitted back; whether the registry has
/// since given any of them a meaning is not this codec's to say.
#[bitfield(u8, debug = true)]
#[derive(PartialEq)]
pub struct PrefixAttrFlags {
    #[bits(3)]
    pub resvd: u8,
    pub a_flag: bool,
    pub e_flag: bool,
    pub n_flag: bool,
    pub r_flag: bool,
    pub x_flag: bool,
}

/// RFC 7794 §2.1 — IPv4/IPv6 Extended Reachability Attribute Flags
/// sub-TLV (type 4), carried by a prefix of TLVs 135, 235, 236 and 237
/// and of the SRv6 Locator TLV.
///
/// The value is a string of flag octets of any length: bits that were
/// not sent are zero, and undefined bits are ignored. Every bit named
/// here is in the first octet ([`PrefixAttrFlags`]).
///
/// The value is emitted exactly as it was received, octet for octet: a
/// received LSP's TLVs are emitted again when a purge is forwarded with
/// a Purge Originator Identification added, and a value that came back
/// longer than it arrived would push the prefix entry or its TLV past
/// the length it was framed with. So the octets after the first are
/// kept, and a value of no octets at all, which reads as all flags
/// clear, is remembered as that (`flags` is `None`) and emitted with no
/// octet, not as one zero octet.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct IsisSubPrefixAttrFlags {
    /// The value's first octet. `None` when the value has no octet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flags: Option<PrefixAttrFlags>,
    /// The octets after the first, as received. There are none without
    /// a first octet: with `flags` `None` these are not emitted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra: Vec<u8>,
}

impl IsisSubPrefixAttrFlags {
    /// The flags as a reader takes them: a value with no octet has every
    /// flag clear.
    pub fn flags(&self) -> PrefixAttrFlags {
        self.flags.unwrap_or_default()
    }

    /// The value's length on the wire: nothing without a first octet,
    /// else that octet and what follows it, as far as a sub-TLV's
    /// one-octet length reaches.
    fn value_len(&self) -> usize {
        match self.flags {
            Some(_) => (1 + self.extra.len()).min(u8::MAX as usize),
            None => 0,
        }
    }
}

impl ParseBe<IsisSubPrefixAttrFlags> for IsisSubPrefixAttrFlags {
    /// `input` is the sub-TLV's whole value (`parse_subs` cut it at the
    /// sub-TLV's length), and all of it is taken.
    fn parse_be(input: &[u8]) -> IResult<&[u8], Self> {
        let (flags, extra) = match input.split_first() {
            Some((first, rest)) => (Some(PrefixAttrFlags::from(*first)), rest.to_vec()),
            None => (None, Vec::new()),
        };
        Ok((&input[input.len()..], Self { flags, extra }))
    }
}

impl TlvEmitter for IsisSubPrefixAttrFlags {
    fn typ(&self) -> u8 {
        IsisPrefixCode::PrefixAttrFlags.into()
    }

    fn len(&self) -> u8 {
        self.value_len() as u8
    }

    fn emit(&self, buf: &mut BytesMut) {
        if let Some(flags) = self.flags {
            buf.put_u8(flags.into());
            buf.put(&self.extra[..self.value_len() - 1]);
        }
    }
}

impl From<IsisSubPrefixAttrFlags> for IsisSubTlv {
    fn from(v: IsisSubPrefixAttrFlags) -> Self {
        IsisSubTlv::PrefixAttrFlags(v)
    }
}

/// RFC 7794 §3.1 — IPv4 Source Router ID sub-TLV (type 11).
///
/// Carries the 32-bit IPv4 TE Router ID (TLV 134) of the router that
/// originally advertised the enclosing prefix. The originator MAY
/// include it on first origination; once present, an L1/L2 router
/// leaking the prefix to another level MUST carry it across unchanged
/// so downstream routers can attribute the prefix to its true origin
/// rather than to the leaker.
#[derive(Debug, NomBE, Clone, Serialize, Deserialize, PartialEq)]
pub struct IsisSubIpv4SourceRouterId {
    pub router_id: Ipv4Addr,
}

impl TlvEmitter for IsisSubIpv4SourceRouterId {
    fn typ(&self) -> u8 {
        IsisPrefixCode::Ipv4SourceRouterId.into()
    }

    fn len(&self) -> u8 {
        4
    }

    fn emit(&self, buf: &mut BytesMut) {
        buf.put(&self.router_id.octets()[..]);
    }
}

impl From<IsisSubIpv4SourceRouterId> for IsisSubTlv {
    fn from(v: IsisSubIpv4SourceRouterId) -> Self {
        IsisSubTlv::Ipv4SourceRouterId(v)
    }
}

/// RFC 7794 §3.2 — IPv6 Source Router ID sub-TLV (type 12).
///
/// Carries the 128-bit IPv6 TE Router ID (TLV 140) of the prefix
/// originator. Same leaking semantics as the IPv4 variant: optional
/// at origination, mandatory to copy through on L1↔L2 leaks once
/// present.
#[derive(Debug, NomBE, Clone, Serialize, Deserialize, PartialEq)]
pub struct IsisSubIpv6SourceRouterId {
    pub router_id: Ipv6Addr,
}

impl TlvEmitter for IsisSubIpv6SourceRouterId {
    fn typ(&self) -> u8 {
        IsisPrefixCode::Ipv6SourceRouterId.into()
    }

    fn len(&self) -> u8 {
        16
    }

    fn emit(&self, buf: &mut BytesMut) {
        buf.put(&self.router_id.octets()[..]);
    }
}

impl From<IsisSubIpv6SourceRouterId> for IsisSubTlv {
    fn from(v: IsisSubIpv6SourceRouterId) -> Self {
        IsisSubTlv::Ipv6SourceRouterId(v)
    }
}

#[bitfield(u8, debug = true)]
#[derive(PartialEq)]
pub struct Ipv4ControlInfo {
    #[bits(6)]
    pub prefixlen: usize,
    pub sub_tlv: bool,
    pub distribution: bool,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq)]
pub struct IsisTlvExtIpReach {
    pub entries: Vec<IsisTlvExtIpReachEntry>,
}

impl ParseBe<IsisTlvExtIpReach> for IsisTlvExtIpReach {
    fn parse_be(input: &[u8]) -> IResult<&[u8], Self> {
        let (input, entries) = parse_reach_entries(
            input,
            IsisTlvExtIpReachEntry::parse_be,
            ext_ip_reach_entry_span,
        )?;
        Ok((input, Self { entries }))
    }
}

impl IsisTlvExtIpReach {
    /// True value length in bytes, unsaturated. The u8 `len()`
    /// saturates at 255 by design; this is the packer's source of
    /// truth for probing a not-yet-split TLV without serializing it.
    pub fn value_wire_len(&self) -> usize {
        self.entries.iter().map(|e| e.len() as usize).sum()
    }
}

impl TlvEmitter for IsisTlvExtIpReach {
    fn typ(&self) -> u8 {
        IsisTlvType::ExtIpReach.into()
    }

    fn len(&self) -> u8 {
        // See note on `IsisTlvExtIsReach::len`: saturate so the
        // packer can measure oversized instances via wire_len in
        // debug builds before sharding them.
        self.entries
            .iter()
            .map(|entry| entry.len())
            .fold(0u8, u8::saturating_add)
    }

    fn emit(&self, buf: &mut BytesMut) {
        self.entries.iter().for_each(|entry| entry.emit(buf));
    }
}

impl From<IsisTlvExtIpReach> for IsisTlv {
    fn from(tlv: IsisTlvExtIpReach) -> Self {
        IsisTlv::ExtIpReach(tlv)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct IsisTlvMtIpReach {
    pub mt: MultiTopologyId,
    pub entries: Vec<IsisTlvExtIpReachEntry>,
}

impl ParseBe<IsisTlvMtIpReach> for IsisTlvMtIpReach {
    fn parse_be(input: &[u8]) -> IResult<&[u8], Self> {
        let (input, mt) = be_u16(input)?;
        let (input, entries) = parse_reach_entries(
            input,
            IsisTlvExtIpReachEntry::parse_be,
            ext_ip_reach_entry_span,
        )?;
        Ok((
            input,
            Self {
                mt: mt.into(),
                entries,
            },
        ))
    }
}

impl IsisTlvMtIpReach {
    /// See `IsisTlvExtIpReach::value_wire_len` — plus the 2-byte MT ID.
    pub fn value_wire_len(&self) -> usize {
        2 + self.entries.iter().map(|e| e.len() as usize).sum::<usize>()
    }
}

impl TlvEmitter for IsisTlvMtIpReach {
    fn typ(&self) -> u8 {
        IsisTlvType::MtIpReach.into()
    }

    fn len(&self) -> u8 {
        // See note on `IsisTlvExtIsReach::len`.
        let entries_len = self
            .entries
            .iter()
            .map(|entry| entry.len())
            .fold(0u8, u8::saturating_add);
        entries_len.saturating_add(2)
    }

    fn emit(&self, buf: &mut BytesMut) {
        buf.put_u16(self.mt.into());
        self.entries.iter().for_each(|entry| entry.emit(buf));
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct IsisTlvExtIpReachEntry {
    pub metric: u32,
    pub flags: Ipv4ControlInfo,
    pub prefix: Ipv4Net,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub subs: Vec<IsisSubTlv>,
}

impl IsisTlvExtIpReachEntry {
    fn len(&self) -> u8 {
        if self.subs.is_empty() {
            // Metric:4 + Flags:1 + Prefix.
            (4 + 1 + psize(self.prefix.prefix_len())) as u8
        } else {
            // Metric:4 + Flags:1 + Prefix + Sub TLV length + Sub TLV.
            // usize + min keeps the packer's wire_len() probe of an
            // over-full entry debug-safe (see `IsisTlvExtIsReach::len`).
            (4 + 1 + psize(self.prefix.prefix_len()) + 1 + self.sub_len()).min(255) as u8
        }
    }

    fn sub_len(&self) -> usize {
        self.subs.iter().map(|sub| sub.len() as usize + 2).sum()
    }

    fn emit(&self, buf: &mut BytesMut) {
        buf.put_u32(self.metric);
        // The receiver keys the sub-TLV block's presence on the S bit
        // and the prefix octet count on the control byte's 6-bit
        // prefixlen, while this emit gates the block on `subs` and
        // writes `psize(prefix.prefix_len())` octets — derive both
        // fields from the actual data so the stored flags (from a
        // parsed packet or a hand-built entry) can never disagree with
        // the bytes that follow and desync the receiver.
        let flags = self
            .flags
            .with_prefixlen(self.prefix.prefix_len() as usize)
            .with_sub_tlv(!self.subs.is_empty());
        buf.put_u8(flags.into());
        let plen = psize(self.prefix.prefix_len());
        if plen != 0 {
            buf.put(&self.prefix.addr().octets()[..plen]);
        }
        if self.subs.is_empty() {
            return;
        }
        emit_sub_tlvs(buf, |buf| {
            for sub in self.subs.iter() {
                sub.emit(buf);
            }
        });
    }

    pub fn prefix_sid(&self) -> Option<IsisSubPrefixSid> {
        for sub in self.subs.iter() {
            if let IsisSubTlv::PrefixSid(prefix_sid) = sub {
                return Some(prefix_sid.clone());
            }
        }
        None
    }
}

#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq)]
pub struct IsisTlvIpv6Reach {
    pub entries: Vec<IsisTlvIpv6ReachEntry>,
}

impl ParseBe<IsisTlvIpv6Reach> for IsisTlvIpv6Reach {
    fn parse_be(input: &[u8]) -> IResult<&[u8], Self> {
        let (input, entries) = parse_reach_entries(
            input,
            IsisTlvIpv6ReachEntry::parse_be,
            ipv6_reach_entry_span,
        )?;
        Ok((input, Self { entries }))
    }
}

impl IsisTlvIpv6Reach {
    /// See `IsisTlvExtIpReach::value_wire_len`.
    pub fn value_wire_len(&self) -> usize {
        self.entries.iter().map(|e| e.len() as usize).sum()
    }
}

impl TlvEmitter for IsisTlvIpv6Reach {
    fn typ(&self) -> u8 {
        IsisTlvType::Ipv6Reach.into()
    }

    fn len(&self) -> u8 {
        // See note on `IsisTlvExtIsReach::len`.
        self.entries
            .iter()
            .map(|entry| entry.len())
            .fold(0u8, u8::saturating_add)
    }

    fn emit(&self, buf: &mut BytesMut) {
        self.entries.iter().for_each(|entry| entry.emit(buf));
    }
}

impl From<IsisTlvIpv6Reach> for IsisTlv {
    fn from(tlv: IsisTlvIpv6Reach) -> Self {
        IsisTlv::Ipv6Reach(tlv)
    }
}

// RFC 5120 §7.2 wire layout for an MT identifier:
//   bit:  0 1 2 3  4 5 6 7 8 9 10 11 12 13 14 15
//        +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//        |R R R R| MT ID                  |
//        +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// As a big-endian u16, the 4 reserved bits sit in the MSB and the
// 12-bit MT ID in the LSB. `bitfield(u16)` is LSB-first by default,
// so the *first* declared field lands at the lowest bit positions —
// declare `id` first to land at bits 0-11 and `resvd` second at bits
// 12-15. The previous order produced .id()=0 for an MT 2 LSP because
// MT ID was being read out of the reserved bits.
#[bitfield(u16, debug = true)]
#[derive(PartialEq)]
pub struct MultiTopologyId {
    #[bits(12)]
    pub id: u16,
    #[bits(4)]
    pub resvd: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct IsisTlvMultiTopology {
    pub entries: Vec<MultiTopologyId>,
}

impl ParseBe<IsisTlvMultiTopology> for IsisTlvMultiTopology {
    fn parse_be(input: &[u8]) -> IResult<&[u8], Self> {
        let (input, entries) = many0_complete(|i| {
            let (i, mt) = be_u16(i)?;
            Ok((i, mt.into()))
        })
        .parse(input)?;
        Ok((input, Self { entries }))
    }
}

impl TlvEmitter for IsisTlvMultiTopology {
    fn typ(&self) -> u8 {
        IsisTlvType::MultiTopology.into()
    }

    fn len(&self) -> u8 {
        (self.entries.len() * 2) as u8
    }

    fn emit(&self, buf: &mut BytesMut) {
        for entry in &self.entries {
            buf.put_u16((*entry).into());
        }
    }
}

impl From<IsisTlvMultiTopology> for IsisTlv {
    fn from(tlv: IsisTlvMultiTopology) -> Self {
        IsisTlv::MultiTopology(tlv)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct IsisTlvMtIpv6Reach {
    pub mt: MultiTopologyId,
    pub entries: Vec<IsisTlvIpv6ReachEntry>,
}

impl ParseBe<IsisTlvMtIpv6Reach> for IsisTlvMtIpv6Reach {
    fn parse_be(input: &[u8]) -> IResult<&[u8], Self> {
        let (input, mt) = be_u16(input)?;
        let (input, entries) = parse_reach_entries(
            input,
            IsisTlvIpv6ReachEntry::parse_be,
            ipv6_reach_entry_span,
        )?;
        Ok((
            input,
            Self {
                mt: mt.into(),
                entries,
            },
        ))
    }
}

impl IsisTlvMtIpv6Reach {
    /// See `IsisTlvExtIpReach::value_wire_len` — plus the 2-byte MT ID.
    pub fn value_wire_len(&self) -> usize {
        2 + self.entries.iter().map(|e| e.len() as usize).sum::<usize>()
    }
}

impl TlvEmitter for IsisTlvMtIpv6Reach {
    fn typ(&self) -> u8 {
        IsisTlvType::MtIpv6Reach.into()
    }

    fn len(&self) -> u8 {
        // See note on `IsisTlvExtIsReach::len`.
        let entries_len = self
            .entries
            .iter()
            .map(|entry| entry.len())
            .fold(0u8, u8::saturating_add);
        entries_len.saturating_add(2)
    }

    fn emit(&self, buf: &mut BytesMut) {
        buf.put_u16(self.mt.into());
        self.entries.iter().for_each(|entry| entry.emit(buf));
    }
}

impl From<IsisTlvMtIpv6Reach> for IsisTlv {
    fn from(tlv: IsisTlvMtIpv6Reach) -> Self {
        IsisTlv::MtIpv6Reach(tlv)
    }
}

#[bitfield(u8, debug = true)]
#[derive(PartialEq)]
pub struct Ipv6ControlInfo {
    #[bits(5)]
    pub resvd: usize,
    pub sub_tlv: bool,
    pub dist_internal: bool,
    pub dist_up: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct IsisTlvIpv6ReachEntry {
    pub metric: u32,
    pub flags: Ipv6ControlInfo,
    pub prefix: Ipv6Net,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub subs: Vec<IsisSubTlv>,
}

impl IsisTlvIpv6ReachEntry {
    fn len(&self) -> u8 {
        if self.subs.is_empty() {
            // Metric:4 + Flags:1 + Prefixlen:1.
            (4 + 1 + 1 + psize(self.prefix.prefix_len())) as u8
        } else {
            // Metric:4 + Flags:1 + Prefix len:1 + Sub TLV length + Sub TLV.
            // usize + min keeps the packer's wire_len() probe of an
            // over-full entry debug-safe (see `IsisTlvExtIsReach::len`).
            (4 + 1 + 1 + psize(self.prefix.prefix_len()) + 1 + self.sub_len()).min(255) as u8
        }
    }

    fn sub_len(&self) -> usize {
        self.subs.iter().map(|sub| sub.len() as usize + 2).sum()
    }

    fn emit(&self, buf: &mut BytesMut) {
        buf.put_u32(self.metric);
        // See `IsisTlvExtIpReachEntry::emit` — derive the S bit from
        // `subs` so the flag and the block's presence always agree.
        buf.put_u8(self.flags.with_sub_tlv(!self.subs.is_empty()).into());
        buf.put_u8(self.prefix.prefix_len());
        let plen = psize(self.prefix.prefix_len());
        if plen != 0 {
            buf.put(&self.prefix.addr().octets()[..plen]);
        }
        if self.subs.is_empty() {
            return;
        }
        emit_sub_tlvs(buf, |buf| {
            for sub in &self.subs {
                sub.emit(buf);
            }
        });
    }
}

/// SID/Label Binding TLV (type 149) flags — RFC 8667 §2.4. Wire order
/// is MSB-first (F at bit 7); the `bitfield` macro lays fields LSB-first,
/// so the *last*-declared field lands at the MSB. The **M-flag (Mirror
/// Context)** is what egress protection's SR-MPLS path (RFC 8679 context
/// label) keys on: M-set means the binding advertises a *context label*
/// (in a SID/Label sub-TLV) for the prefix's mirroring context rather
/// than a normal Prefix-SID mapping.
#[bitfield(u8, debug = true)]
#[derive(PartialEq)]
pub struct BindingFlags {
    #[bits(3)]
    pub resvd: u8,
    /// A-flag — Attached.
    pub a_flag: bool,
    /// D-flag — leaked Down from L2 to L1.
    pub d_flag: bool,
    /// S-flag — leak into another level.
    pub s_flag: bool,
    /// M-flag — Mirror Context (RFC 8679 egress protection).
    pub m_flag: bool,
    /// F-flag — Address Family of the prefix: 0 = IPv4, 1 = IPv6.
    pub f_flag: bool,
}

impl ParseBe<BindingFlags> for BindingFlags {
    fn parse_be(input: &[u8]) -> IResult<&[u8], Self> {
        let (input, flags) = be_u8(input)?;
        Ok((input, flags.into()))
    }
}

/// FEC prefix carried by the Binding TLV; family is selected by the
/// TLV's F-flag (kept here as a typed enum so consumers don't re-derive
/// it).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum BindingPrefix {
    V4(Ipv4Net),
    V6(Ipv6Net),
}

impl BindingPrefix {
    fn prefix_len(&self) -> u8 {
        match self {
            BindingPrefix::V4(p) => p.prefix_len(),
            BindingPrefix::V6(p) => p.prefix_len(),
        }
    }

    fn emit(&self, buf: &mut BytesMut) {
        let plen = psize(self.prefix_len());
        buf.put_u8(self.prefix_len());
        match self {
            BindingPrefix::V4(p) => buf.put(&p.addr().octets()[..plen]),
            BindingPrefix::V6(p) => buf.put(&p.addr().octets()[..plen]),
        }
    }
}

/// One sub-TLV of a Binding TLV. The codec is permissive: it understands
/// the SID/Label sub-TLV (type 1, RFC 8667 §2.3 — the context label for a
/// Mirror Context binding) and round-trips everything else as raw bytes.
/// Validation (M-set ⇒ exactly one SID/Label sub-TLV, no Prefix-SID) lives
/// in the IS-IS layer, not here.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum IsisBindingSubTlv {
    /// SID/Label sub-TLV (type 1) — a 20-bit label (len 3) or 32-bit
    /// index (len 4).
    SidLabel(SidLabelValue),
    Unknown {
        typ: u8,
        value: Vec<u8>,
    },
}

impl IsisBindingSubTlv {
    fn parse_be(input: &[u8]) -> IResult<&[u8], Self> {
        let (input, typ) = be_u8(input)?;
        let (input, len) = be_u8(input)?;
        let (input, value) = safe_split_at(input, len as usize)?;
        match typ {
            1 => {
                let (_, sid) = SidLabelValue::parse_be(value)?;
                Ok((input, Self::SidLabel(sid)))
            }
            other => Ok((
                input,
                Self::Unknown {
                    typ: other,
                    value: value.to_vec(),
                },
            )),
        }
    }

    /// Value length (excludes the 2-byte type+length header).
    fn value_len(&self) -> u8 {
        match self {
            Self::SidLabel(sid) => sid.len(),
            Self::Unknown { value, .. } => value.len() as u8,
        }
    }

    fn emit(&self, buf: &mut BytesMut) {
        match self {
            Self::SidLabel(sid) => {
                buf.put_u8(1);
                buf.put_u8(sid.len());
                sid.emit(buf);
            }
            Self::Unknown { typ, value } => {
                buf.put_u8(*typ);
                buf.put_u8(value.len() as u8);
                buf.put(&value[..]);
            }
        }
    }
}

/// SID/Label Binding TLV (type 149) — RFC 8667 §2.4. Advertises a
/// mapping from a FEC prefix (range of prefixes) to a SID/Label, plus
/// sub-TLVs. With the **M-flag** set it is a Mirror Context binding
/// (RFC 8679): the SID/Label sub-TLV carries the context label a PLR
/// pushes to steer protected traffic to the protector. The codec is
/// permissive — the M-set ⇒ SID/Label-present / Prefix-SID-absent
/// invariant is enforced at origination in the IS-IS layer.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct IsisTlvSidLabelBinding {
    pub flags: BindingFlags,
    pub weight: u8,
    pub range: u16,
    pub prefix: BindingPrefix,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub subs: Vec<IsisBindingSubTlv>,
}

impl ParseBe<IsisTlvSidLabelBinding> for IsisTlvSidLabelBinding {
    fn parse_be(input: &[u8]) -> IResult<&[u8], Self> {
        let (input, flags) = BindingFlags::parse_be(input)?;
        let (input, weight) = be_u8(input)?;
        let (input, range) = be_u16(input)?;
        let (input, prefixlen) = be_u8(input)?;
        let (input, prefix) = if flags.f_flag() {
            let (input, p) = ptakev6(input, prefixlen)?;
            (input, BindingPrefix::V6(p))
        } else {
            let (input, p) = ptake(input, prefixlen)?;
            (input, BindingPrefix::V4(p))
        };
        // The remainder of the TLV value is sub-TLVs (no separate
        // sub-TLV-length field — the TLV length bounds them).
        let (input, subs) = many0_complete(IsisBindingSubTlv::parse_be).parse(input)?;
        Ok((
            input,
            Self {
                flags,
                weight,
                range,
                prefix,
                subs,
            },
        ))
    }
}

impl TlvEmitter for IsisTlvSidLabelBinding {
    fn typ(&self) -> u8 {
        IsisTlvType::SidLabelBinding.into()
    }

    fn len(&self) -> u8 {
        // Flags(1)+Weight(1)+Range(2)+PrefixLen(1)+Prefix+Sub-TLVs.
        let prefix = psize(self.prefix.prefix_len()) as u8;
        let subs: u8 = self
            .subs
            .iter()
            .map(|sub| sub.value_len() + 2)
            .fold(0u8, u8::saturating_add);
        1u8.saturating_add(1)
            .saturating_add(2)
            .saturating_add(1)
            .saturating_add(prefix)
            .saturating_add(subs)
    }

    fn emit(&self, buf: &mut BytesMut) {
        buf.put_u8(self.flags.into());
        buf.put_u8(self.weight);
        buf.put_u16(self.range);
        self.prefix.emit(buf);
        for sub in &self.subs {
            sub.emit(buf);
        }
    }
}

impl From<IsisTlvSidLabelBinding> for IsisTlv {
    fn from(tlv: IsisTlvSidLabelBinding) -> Self {
        IsisTlv::SidLabelBinding(tlv)
    }
}

pub fn psize(plen: u8) -> usize {
    // From Rust 1.73 we can use .dev_ceil()
    // ((plen + 7) / 8) as usize
    (plen as usize).div_ceil(8)
}

pub fn ptake(input: &[u8], prefixlen: u8) -> IResult<&[u8], Ipv4Net> {
    if prefixlen == 0 {
        return Ok((
            input,
            Ipv4Net::new(Ipv4Addr::UNSPECIFIED, 0).expect("prefix length 0 is always valid"),
        ));
    }
    if prefixlen > 32 {
        return Err(nom::Err::Error(nom::error::make_error(
            input,
            nom::error::ErrorKind::Verify,
        )));
    }
    let psize = psize(prefixlen);
    if input.len() < psize {
        return Err(nom::Err::Incomplete(Needed::new(psize)));
    }
    let mut addr = [0u8; 4];
    addr[..psize].copy_from_slice(&input[..psize]);
    let (input, _) = take(psize)(input)?;
    let Ok(prefix) = Ipv4Net::new(Ipv4Addr::from(addr), prefixlen) else {
        return Err(nom::Err::Error(nom::error::make_error(
            input,
            nom::error::ErrorKind::Verify,
        )));
    };
    Ok((input, prefix))
}

pub fn ptakev6(input: &[u8], prefixlen: u8) -> IResult<&[u8], Ipv6Net> {
    if prefixlen == 0 {
        return Ok((
            input,
            Ipv6Net::new(Ipv6Addr::UNSPECIFIED, 0).expect("prefix length 0 is always valid"),
        ));
    }
    if prefixlen > 128 {
        return Err(nom::Err::Error(nom::error::make_error(
            input,
            nom::error::ErrorKind::Verify,
        )));
    }
    let psize = psize(prefixlen);
    if input.len() < psize {
        return Err(nom::Err::Incomplete(Needed::new(psize)));
    }
    let mut addr = [0u8; 16];
    addr[..psize].copy_from_slice(&input[..psize]);
    let (input, _) = take(psize)(input)?;
    let Ok(prefix) = Ipv6Net::new(Ipv6Addr::from(addr), prefixlen) else {
        return Err(nom::Err::Error(nom::error::make_error(
            input,
            nom::error::ErrorKind::Verify,
        )));
    };
    Ok((input, prefix))
}

/// Byte span of one TLV 135 entry computed from its header fields
/// alone, so a semantically invalid entry (e.g. control-byte prefixlen
/// 33..63) can be skipped without desyncing the entries that follow.
/// Returns `None` when the claimed span overruns `input` — that tail is
/// unframeable garbage.
fn ext_ip_reach_entry_span(input: &[u8]) -> Option<usize> {
    // Metric(4) + Control(1).
    if input.len() < 5 {
        return None;
    }
    let flags: Ipv4ControlInfo = input[4].into();
    let mut span = 5 + psize(flags.prefixlen() as u8);
    if flags.sub_tlv() {
        span += 1 + *input.get(span)? as usize;
    }
    (input.len() >= span).then_some(span)
}

/// TLV 236 sibling of [`ext_ip_reach_entry_span`] (prefixlen is an
/// explicit octet, invalid when > 128).
fn ipv6_reach_entry_span(input: &[u8]) -> Option<usize> {
    // Metric(4) + Flags(1) + PrefixLen(1).
    if input.len() < 6 {
        return None;
    }
    let flags: Ipv6ControlInfo = input[4].into();
    let mut span = 6 + psize(input[5]);
    if flags.sub_tlv() {
        span += 1 + *input.get(span)? as usize;
    }
    (input.len() >= span).then_some(span)
}

/// Parse a reach-entry list, *skipping* a malformed entry instead of
/// truncating the list at it (`many0` treats an entry error as
/// end-of-list, which silently dropped every valid entry after a bad
/// one). `parse` reads one entry; `span` frames one entry from raw
/// bytes. An unframeable tail returns an error so the enclosing TLV
/// degrades to Unknown at the top-level loop rather than silently
/// discarding bytes.
fn parse_reach_entries<T>(
    mut input: &[u8],
    parse: impl Fn(&[u8]) -> IResult<&[u8], T>,
    span: impl Fn(&[u8]) -> Option<usize>,
) -> IResult<&[u8], Vec<T>> {
    let mut entries = Vec::new();
    while !input.is_empty() {
        match parse(input) {
            Ok((rest, entry)) => {
                entries.push(entry);
                input = rest;
            }
            Err(_) => match span(input) {
                Some(n) => input = &input[n..],
                None => {
                    return Err(nom::Err::Error(nom::error::make_error(
                        input,
                        nom::error::ErrorKind::Verify,
                    )));
                }
            },
        }
    }
    Ok((input, entries))
}

impl ParseBe<IsisTlvExtIpReachEntry> for IsisTlvExtIpReachEntry {
    fn parse_be(input: &[u8]) -> IResult<&[u8], Self> {
        let (input, metric) = be_u32(input)?;
        let (input, flags) = be_u8(input)?;
        let flags: Ipv4ControlInfo = flags.into();
        let (input, prefix) = ptake(input, flags.prefixlen() as u8)?;
        let mut tlv = Self {
            metric,
            flags,
            prefix,
            subs: Vec::new(),
        };
        if !flags.sub_tlv() {
            return Ok((input, tlv));
        }
        let (input, subs) = parse_sub_block(input, IsisSubTlv::parse_subs)?;
        tlv.subs = subs;
        Ok((input, tlv))
    }
}

impl ParseBe<IsisTlvIpv6ReachEntry> for IsisTlvIpv6ReachEntry {
    fn parse_be(input: &[u8]) -> IResult<&[u8], Self> {
        let (input, metric) = be_u32(input)?;
        let (input, flags) = be_u8(input)?;
        let flags: Ipv6ControlInfo = flags.into();
        let (input, prefixlen) = be_u8(input)?;
        let (input, prefix) = ptakev6(input, prefixlen)?;
        let mut tlv = Self {
            metric,
            flags,
            prefix,
            subs: Vec::new(),
        };
        if !flags.sub_tlv() {
            return Ok((input, tlv));
        }
        let (input, subs) = parse_sub_block(input, IsisSubTlv::parse_subs)?;
        tlv.subs = subs;
        Ok((input, tlv))
    }
}

// RFC 9352 §7.1: the SRv6 Locator TLV (type 27) opens with the same
// 2-octet MT header as RFC 5120 — 4 reserved bits in the MSBs, then a
// 12-bit MT ID. `bitfield(u16)` is LSB-first (see `MultiTopologyId`
// above): declare `mtid` first to land at bits 0-11 and `resvd` second
// at bits 12-15. The previous order (`resvd` first, MT ID misnamed
// `v_flag`) read the MT ID out of the reserved bits, so an MT-2 locator
// parsed as MT-0 and a locally-built MTID=2 emitted 0x0020.
#[bitfield(u16, debug = true)]
#[derive(PartialEq)]
pub struct Srv6TlvFlags {
    #[bits(12)]
    pub mtid: u16,
    #[bits(4)]
    pub resvd: u8,
}

impl ParseBe<Srv6TlvFlags> for Srv6TlvFlags {
    fn parse_be(input: &[u8]) -> IResult<&[u8], Self> {
        let (input, flags) = be_u16(input)?;
        Ok((input, flags.into()))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Srv6Locator {
    pub metric: u32,
    pub flags: u8,
    pub algo: Algo,
    pub locator: Ipv6Net,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub subs: Vec<IsisSubTlv>,
}

impl Srv6Locator {
    fn len(&self) -> u8 {
        // Metric(4)+Flags(1)+Algo(1)+PrefixLen(1)+Locator+SubLen(1)+Subs
        let sub_len: usize = self.subs.iter().map(|sub| sub.len() as usize + 2).sum();
        (4 + 1 + 1 + 1 + psize(self.locator.prefix_len()) + 1 + sub_len).min(255) as u8
    }

    fn emit(&self, buf: &mut BytesMut) {
        buf.put_u32(self.metric);
        buf.put_u8(self.flags);
        buf.put_u8(self.algo.into());
        buf.put_u8(self.locator.prefix_len());
        let plen = psize(self.locator.prefix_len());
        if plen != 0 {
            buf.put(&self.locator.addr().octets()[..plen]);
        }
        emit_sub_tlvs(buf, |buf| {
            for sub in &self.subs {
                sub.emit(buf);
            }
        });
    }
}

/// Parses one SRv6 Locator TLV entry. A Loc-Size outside 1-128 is a
/// [`nom::Err::Failure`], which the TLV parse does not get past: RFC 9352
/// §7.1 makes the whole TLV ignored for it, not only the entry.
impl ParseBe<Srv6Locator> for Srv6Locator {
    fn parse_be(input: &[u8]) -> IResult<&[u8], Self> {
        let (input, metric) = be_u32(input)?;
        let (input, flags) = be_u8(input)?;
        let (input, algo) = be_u8(input)?;
        let (input, prefixlen) = be_u8(input)?;
        if !(1..=128).contains(&prefixlen) {
            return Err(nom::Err::Failure(nom::error::make_error(
                input,
                nom::error::ErrorKind::Verify,
            )));
        }
        let (input, locator) = ptakev6(input, prefixlen)?;
        let mut tlv = Self {
            metric,
            flags,
            algo: algo.into(),
            locator,
            subs: Vec::new(),
        };
        let (input, subs) = parse_sub_block(input, IsisSubTlv::parse_subs)?;
        tlv.subs = subs;
        Ok((input, tlv))
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct IsisTlvSrv6 {
    pub flags: Srv6TlvFlags,
    pub locators: Vec<Srv6Locator>,
}

/// Parses the SRv6 Locator TLV. It fails when an entry has a Loc-Size
/// outside 1-128, and [`IsisTlv::parse_tlv`] then keeps the TLV as an
/// unknown one: ignored as a whole, as RFC 9352 §7.1 requires.
impl ParseBe<IsisTlvSrv6> for IsisTlvSrv6 {
    fn parse_be(input: &[u8]) -> IResult<&[u8], Self> {
        let (input, flags) = be_u16(input)?;
        let (input, locators) = many0_complete(Srv6Locator::parse_be).parse(input)?;
        Ok((
            input,
            Self {
                flags: flags.into(),
                locators,
            },
        ))
    }
}

impl IsisTlvSrv6 {
    /// See `IsisTlvExtIpReach::value_wire_len` — plus the 2-byte MT
    /// header.
    pub fn value_wire_len(&self) -> usize {
        2 + self
            .locators
            .iter()
            .map(|l| l.len() as usize)
            .sum::<usize>()
    }
}

impl TlvEmitter for IsisTlvSrv6 {
    fn typ(&self) -> u8 {
        IsisTlvType::Srv6.into()
    }

    fn len(&self) -> u8 {
        // See note on `IsisTlvExtIsReach::len` — saturate so the packer's
        // wire_len() probe of a not-yet-split TLV stays debug-safe.
        let len: usize = self
            .locators
            .iter()
            .map(|locator| locator.len() as usize)
            .sum();
        (len + 2).min(255) as u8
    }

    fn emit(&self, buf: &mut BytesMut) {
        buf.put_u16(self.flags.into());
        for locator in &self.locators {
            locator.emit(buf);
        }
    }
}

#[cfg(test)]
#[path = "tests/rfc9352_locator.rs"]
mod rfc9352_locator_tests;

#[cfg(test)]
#[path = "tests/rfc9352_sid_structure.rs"]
mod rfc9352_sid_structure_tests;

#[cfg(test)]
mod tests {
    use super::*;

    /// Finding #10 (v4): a semantically invalid entry (control-byte
    /// prefixlen 33, illegal for IPv4) used to stop `many0` and
    /// silently drop every valid entry after it. It is now framed from
    /// its header and skipped alone.
    #[test]
    fn malformed_v4_reach_entry_is_skipped_not_truncating() {
        #[rustfmt::skip]
        let raw = [
            // Entry 1 (malformed): metric 10, control 0x21 = prefixlen
            // 33 (no subs), ceil(33/8) = 5 prefix octets.
            0, 0, 0, 10, 0x21, 1, 2, 3, 4, 5,
            // Entry 2 (valid): metric 20, control 0x18 = /24, 10.1.1/24.
            0, 0, 0, 20, 0x18, 10, 1, 1,
        ];
        let (rest, tlv) = IsisTlvExtIpReach::parse_be(&raw).expect("parse");
        assert!(rest.is_empty());
        assert_eq!(tlv.entries.len(), 1);
        assert_eq!(tlv.entries[0].prefix, "10.1.1.0/24".parse().unwrap());
    }

    /// Finding #10 (v6): prefixlen 200 (> 128) in the first entry must
    /// not swallow the valid /64 entry after it.
    #[test]
    fn malformed_v6_reach_entry_is_skipped_not_truncating() {
        let mut raw = vec![0u8, 0, 0, 10, 0x00, 200];
        raw.extend(vec![0xEE; psize(200)]); // ceil(200/8) = 25
        // Valid entry: metric 20, flags 0, 2001:db8::/64.
        raw.extend([0, 0, 0, 20, 0x00, 64, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0]);
        let (rest, tlv) = IsisTlvIpv6Reach::parse_be(&raw).expect("parse");
        assert!(rest.is_empty());
        assert_eq!(tlv.entries.len(), 1);
        assert_eq!(tlv.entries[0].prefix, "2001:db8::/64".parse().unwrap());
    }

    /// Follow-up #1: RFC 8667 §2.1.1.1 — the V/L flags are
    /// authoritative for the SID form. A flag/width mismatch or an
    /// invalid combination is rejected (degrading to Unknown) instead
    /// of silently reinterpreted.
    #[test]
    fn prefix_sid_width_follows_v_l_flags() {
        // V=L=1 (0x0C) + 3-octet label 16001.
        let raw = [3u8, 5, 0x0C, 0, 0x00, 0x3E, 0x81];
        let (rest, sub) = IsisSubTlv::parse_subs(&raw).expect("label parse");
        assert!(rest.is_empty());
        let IsisSubTlv::PrefixSid(p) = &sub else {
            panic!("expected PrefixSid, got {sub:?}");
        };
        assert_eq!(p.sid, SidLabelValue::Label(16001));

        // V=L=0 (here with N=0x40) + 4-octet index.
        let raw = [3u8, 6, 0x40, 0, 0, 0, 0, 100];
        let (rest, sub) = IsisSubTlv::parse_subs(&raw).expect("index parse");
        assert!(rest.is_empty());
        let IsisSubTlv::PrefixSid(p) = &sub else {
            panic!("expected PrefixSid, got {sub:?}");
        };
        assert_eq!(p.sid, SidLabelValue::Index(100));

        // Flag/width mismatch: V=L=1 claiming a label but carrying 4
        // SID octets → Unknown; the following sub-TLV still parses.
        let raw = [3u8, 6, 0x0C, 0, 0, 0, 0, 100, 11, 4, 10, 0, 0, 1];
        let (rest, first) = IsisSubTlv::parse_subs(&raw).expect("first");
        assert!(matches!(first, IsisSubTlv::Unknown(_)));
        let (rest, second) = IsisSubTlv::parse_subs(rest).expect("second");
        assert!(matches!(second, IsisSubTlv::Ipv4SourceRouterId(_)));
        assert!(rest.is_empty());

        // Invalid combination V=1/L=0 (0x08) → Unknown.
        let raw = [3u8, 5, 0x08, 0, 0x00, 0x3E, 0x81];
        let (_, sub) = IsisSubTlv::parse_subs(&raw).expect("parse");
        assert!(matches!(sub, IsisSubTlv::Unknown(_)));
    }

    /// Emit derives V/L from the SID variant, so a hand-built entry
    /// with blank flags still round-trips.
    #[test]
    fn prefix_sid_emit_derives_v_l_flags() {
        let sid = IsisSubPrefixSid {
            flags: 0.into(),
            algo: Algo::Spf,
            sid: SidLabelValue::Label(16001),
        };
        let mut buf = BytesMut::new();
        IsisSubTlv::PrefixSid(sid).emit(&mut buf);
        // V|L = 0x0C set in the emitted flags byte.
        assert_eq!(buf[2] & 0x0C, 0x0C);
        let (rest, parsed) = IsisSubTlv::parse_subs(&buf).expect("re-parse");
        assert!(rest.is_empty());
        let IsisSubTlv::PrefixSid(p) = parsed else {
            panic!("expected PrefixSid");
        };
        assert_eq!(p.sid, SidLabelValue::Label(16001));
    }

    /// Finding #11: the receiver keys the sub-TLV block on the S bit,
    /// emit gates it on `subs` — the emitted S bit must be derived from
    /// `subs`, not copied from the stored flags.
    #[test]
    fn v4_reach_entry_emit_derives_s_flag_from_subs() {
        // Parsed form: S=1 (control 0x58 = sub_tlv | /24) with an empty
        // sub block. Re-emitting the stored S=1 without a sublen byte
        // would make the receiver read the next entry's metric MSB as a
        // sub-TLV length.
        let raw = [0u8, 0, 0, 10, 0x58, 10, 1, 1, 0];
        let (rest, e) = IsisTlvExtIpReachEntry::parse_be(&raw).expect("parse");
        assert!(rest.is_empty());
        assert!(e.flags.sub_tlv());
        assert!(e.subs.is_empty());
        let mut buf = BytesMut::new();
        e.emit(&mut buf);
        // S cleared, no sublen byte — self-consistent wire form.
        assert_eq!(&buf[..], &[0, 0, 0, 10, 0x18, 10, 1, 1]);

        // Hand-built form: subs present but stored flags never had S
        // set — emit must set S and write the block so the entry
        // round-trips instead of the block being read as a next entry.
        let entry = IsisTlvExtIpReachEntry {
            metric: 10,
            flags: 0.into(),
            prefix: "10.1.1.0/24".parse().unwrap(),
            subs: vec![IsisSubTlv::Ipv4SourceRouterId(IsisSubIpv4SourceRouterId {
                router_id: "10.0.0.1".parse().unwrap(),
            })],
        };
        let mut buf = BytesMut::new();
        entry.emit(&mut buf);
        let (rest, parsed) = IsisTlvExtIpReachEntry::parse_be(&buf).expect("re-parse");
        assert!(rest.is_empty());
        assert!(parsed.flags.sub_tlv());
        assert_eq!(parsed.subs, entry.subs);
    }

    /// Finding #11, TLV 236 sibling (S bit = 0x20 in the v6 flags).
    #[test]
    fn v6_reach_entry_emit_derives_s_flag_from_subs() {
        #[rustfmt::skip]
        let raw = [
            0u8, 0, 0, 10, 0x20, 64,
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, // 2001:db8::/64
            0,                                  // S=1 but empty sub block
        ];
        let (rest, e) = IsisTlvIpv6ReachEntry::parse_be(&raw).expect("parse");
        assert!(rest.is_empty());
        assert!(e.flags.sub_tlv());
        assert!(e.subs.is_empty());
        let mut buf = BytesMut::new();
        e.emit(&mut buf);
        assert_eq!(
            &buf[..],
            &[0, 0, 0, 10, 0x00, 64, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0]
        );
    }

    /// Finding #10 (sub-TLVs): a malformed *known* sub-TLV degrades to
    /// Unknown with its bytes preserved instead of truncating the list.
    #[test]
    fn malformed_known_sub_tlv_degrades_to_unknown() {
        #[rustfmt::skip]
        let raw = [
            3u8, 1, 0xFF,        // PrefixSid (code 3) with a 1-byte body: malformed.
            11, 4, 10, 0, 0, 1,  // Ipv4SourceRouterId (code 11): valid.
        ];
        let (rest, first) = IsisSubTlv::parse_subs(&raw).expect("first");
        let IsisSubTlv::Unknown(u) = &first else {
            panic!("expected Unknown, got {first:?}");
        };
        assert_eq!((u.code, u.len, u.data.as_slice()), (3, 1, &[0xFF][..]));
        let (rest, second) = IsisSubTlv::parse_subs(rest).expect("second");
        assert!(matches!(second, IsisSubTlv::Ipv4SourceRouterId(_)));
        assert!(rest.is_empty());
    }

    /// The Extended IP Reachability TLV a Cisco IOS router sends with
    /// `metric-style wide`: each prefix carries the RFC 7794 Prefix
    /// Attribute Flags sub-TLV (type 4, one octet, no flag set). It was
    /// shown as `Unknown: Code 4, Length 1`.
    #[test]
    fn prefix_attr_flags_of_a_cisco_ios_lsp() {
        #[rustfmt::skip]
        let raw = [
            // 192.168.1.0/24, metric 10: control 0x58 = sub-TLVs + /24,
            // 3 octets of sub-TLVs: code 4, length 1, flags 0x00.
            0, 0, 0, 10, 0x58, 192, 168, 1, 3, 4, 1, 0x00,
            // 192.168.3.0/24, the same.
            0, 0, 0, 10, 0x58, 192, 168, 3, 3, 4, 1, 0x00,
        ];
        let (rest, tlv) = IsisTlvExtIpReach::parse_be(&raw).expect("parse");
        assert!(rest.is_empty());
        assert_eq!(tlv.entries.len(), 2);
        for (entry, prefix) in tlv.entries.iter().zip(["192.168.1.0/24", "192.168.3.0/24"]) {
            assert_eq!(entry.prefix, prefix.parse().unwrap());
            assert_eq!(entry.metric, 10);
            let [IsisSubTlv::PrefixAttrFlags(attr)] = entry.subs.as_slice() else {
                panic!("expected one Prefix Attribute Flags, got {:?}", entry.subs);
            };
            assert_eq!(attr.flags, Some(PrefixAttrFlags::new()));
            assert!(attr.extra.is_empty());
            assert_eq!(
                entry.to_string(),
                format!(
                    "  Extended IP Reachability: {prefix} (Metric: 10)\n   \
                     Prefix Attribute Flags: X:0 R:0 N:0 E:0 A:0"
                )
            );
        }
        // And back to the same octets.
        let mut buf = BytesMut::new();
        tlv.emit(&mut buf);
        assert_eq!(&buf[..], &raw[..]);
    }

    /// Bit 0 of the registry is the octet's most significant bit: X
    /// 0x80, R 0x40, N 0x20 (RFC 7794), E 0x10 (RFC 9088), A 0x08
    /// (RFC 9352). The three low bits are not named and are kept.
    #[test]
    fn prefix_attr_flags_bit_positions() {
        for (octet, shown) in [
            (0x80u8, "X:1 R:0 N:0 E:0 A:0"),
            (0x40, "X:0 R:1 N:0 E:0 A:0"),
            (0x20, "X:0 R:0 N:1 E:0 A:0"),
            (0x10, "X:0 R:0 N:0 E:1 A:0"),
            (0x08, "X:0 R:0 N:0 E:0 A:1"),
            (0xE0, "X:1 R:1 N:1 E:0 A:0"),
            (0x07, "X:0 R:0 N:0 E:0 A:0"),
        ] {
            let raw = [4, 1, octet];
            let (rest, sub) = IsisSubTlv::parse_subs(&raw).expect("parse");
            assert!(rest.is_empty());
            let IsisSubTlv::PrefixAttrFlags(attr) = &sub else {
                panic!("expected Prefix Attribute Flags, got {sub:?}");
            };
            assert_eq!(attr.flags().to_string(), shown, "octet {octet:#04x}");
            let mut buf = BytesMut::new();
            sub.emit(&mut buf);
            assert_eq!(&buf[..], &raw[..], "octet {octet:#04x}");
        }
        let flags = PrefixAttrFlags::new().with_x_flag(true).with_n_flag(true);
        assert_eq!(u8::from(flags), 0xA0);
    }

    /// The value is a string of octets of any length (RFC 7794 2.1).
    /// Octets after the first come back out as they came in, and no
    /// octet at all, which reads as all flags clear, comes back out as
    /// no octet. The sub-TLV after it is still found.
    #[test]
    fn prefix_attr_flags_of_other_lengths() {
        #[rustfmt::skip]
        let raw = [
            4u8, 3, 0x20, 0xAB, 0xCD,  // three octets: N, then two more.
            4, 0,                      // no octet.
            11, 4, 10, 0, 0, 1,        // Ipv4SourceRouterId, to be reached.
        ];
        let (rest, long) = IsisSubTlv::parse_subs(&raw).expect("long");
        let IsisSubTlv::PrefixAttrFlags(attr) = &long else {
            panic!("expected Prefix Attribute Flags, got {long:?}");
        };
        assert!(attr.flags().n_flag() && !attr.flags().x_flag());
        assert_eq!(attr.extra, [0xAB, 0xCD]);
        assert_eq!(long.len(), 3);
        let mut buf = BytesMut::new();
        long.emit(&mut buf);
        assert_eq!(&buf[..], &raw[..5]);

        let (rest, empty) = IsisSubTlv::parse_subs(rest).expect("empty");
        let IsisSubTlv::PrefixAttrFlags(attr) = &empty else {
            panic!("expected Prefix Attribute Flags, got {empty:?}");
        };
        assert_eq!(attr.flags, None);
        assert_eq!(u8::from(attr.flags()), 0);
        assert!(attr.extra.is_empty());
        assert_eq!(empty.len(), 0);
        assert_eq!(
            empty.to_string(),
            "   Prefix Attribute Flags: X:0 R:0 N:0 E:0 A:0"
        );
        let mut buf = BytesMut::new();
        empty.emit(&mut buf);
        assert_eq!(&buf[..], &[4, 0]);

        let (rest, last) = IsisSubTlv::parse_subs(rest).expect("last");
        assert!(matches!(last, IsisSubTlv::Ipv4SourceRouterId(_)));
        assert!(rest.is_empty());
    }

    /// A sub-TLV's length is one octet: a value built with more than
    /// 254 octets after the flags is emitted at 255, its length octet
    /// saying what is there.
    #[test]
    fn prefix_attr_flags_emit_stays_within_one_length_octet() {
        let sub = IsisSubTlv::PrefixAttrFlags(IsisSubPrefixAttrFlags {
            flags: Some(PrefixAttrFlags::new().with_r_flag(true)),
            extra: vec![0x11; 400],
        });
        assert_eq!(sub.len(), 255);
        let mut buf = BytesMut::new();
        sub.emit(&mut buf);
        assert_eq!(buf.len(), 2 + 255);
        assert_eq!(&buf[..3], &[4, 255, 0x40]);
        let (rest, back) = IsisSubTlv::parse_subs(&buf).expect("parse");
        assert!(rest.is_empty());
        assert_eq!(back.len(), 255);
    }

    /// The sub-TLV is read under an IPv6 prefix as under an IPv4 one,
    /// and an unknown sub-TLV of a prefix is shown indented under it.
    #[test]
    fn prefix_attr_flags_under_an_ipv6_prefix() {
        #[rustfmt::skip]
        let raw = [
            // metric 10, flags 0x20 = sub-TLVs present, /64, 2001:db8::.
            0u8, 0, 0, 10, 0x20, 64, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0,
            // 6 octets of sub-TLVs: flags N, then an unknown code 200.
            6, 4, 1, 0x20, 200, 1, 0xFF,
        ];
        let (rest, tlv) = IsisTlvIpv6Reach::parse_be(&raw).expect("parse");
        assert!(rest.is_empty());
        assert_eq!(
            tlv.entries[0].to_string(),
            "  IPv6 Reachability: 2001:db8::/64 (Metric: 10)\n   \
             Prefix Attribute Flags: X:0 R:0 N:1 E:0 A:0\n   \
             Unknown: Code 200, Length 1"
        );
        let mut buf = BytesMut::new();
        tlv.emit(&mut buf);
        assert_eq!(&buf[..], &raw[..]);
    }

    /// A value that is parsed is emitted at the length it came with,
    /// whatever that length. A received LSP's TLVs are emitted again
    /// when a purge is forwarded with a Purge Originator Identification
    /// (`maybe_insert_poi_on_forward`), past the splitter that keeps a
    /// TLV within 255 octets, so a sub-TLV that grew on the way through
    /// would grow its TLV past its own length octet.
    ///
    /// The first form of this sub-TLV emitted a value of no octets as
    /// one zero octet. A TLV 135 of 31 prefixes, each with `04 00`, is
    /// 248 octets and came back as 279 under a length octet of 255; one
    /// prefix with 86 of them overran the sub-TLV block's own length
    /// octet, which is a debug assertion in `emit_sub_tlvs`.
    #[test]
    fn prefix_attr_flags_never_grow_on_the_way_through() {
        // Every value length a sub-TLV block of one prefix can hold.
        for len in 0..=253usize {
            let mut raw = vec![4u8, len as u8];
            raw.extend((0..len).map(|i| i as u8));
            let (rest, sub) = IsisSubTlv::parse_subs(&raw).expect("parse");
            assert!(rest.is_empty());
            assert_eq!(sub.len() as usize, len, "value of {len} octets");
            let mut buf = BytesMut::new();
            sub.emit(&mut buf);
            assert_eq!(&buf[..], &raw[..], "value of {len} octets");
        }

        // 31 prefixes of TLV 135, each /0 with a sub-TLV of no octets.
        let mut value = Vec::new();
        for metric in 1..=31u8 {
            value.extend([0, 0, 0, metric, 0x40, 2, 4, 0]);
        }
        assert_eq!(value.len(), 248);
        let (rest, tlv) = IsisTlvExtIpReach::parse_be(&value).expect("parse");
        assert!(rest.is_empty());
        assert_eq!(tlv.entries.len(), 31);
        assert_eq!(tlv.value_wire_len(), 248);
        let mut buf = BytesMut::new();
        tlv.emit(&mut buf);
        assert_eq!(&buf[..], &value[..]);

        // One prefix whose sub-TLV block is 86 of them: 172 octets.
        let mut value = vec![0u8, 0, 0, 10, 0x40, 172];
        for _ in 0..86 {
            value.extend([4, 0]);
        }
        let (rest, tlv) = IsisTlvExtIpReach::parse_be(&value).expect("parse");
        assert!(rest.is_empty());
        assert_eq!(tlv.entries[0].subs.len(), 86);
        let mut buf = BytesMut::new();
        tlv.emit(&mut buf);
        assert_eq!(&buf[..], &value[..]);

        // The same under an IPv6 prefix: 28 prefixes of 9 octets.
        let mut value = Vec::new();
        for metric in 1..=28u8 {
            value.extend([0, 0, 0, metric, 0x20, 0, 2, 4, 0]);
        }
        assert_eq!(value.len(), 252);
        let (rest, tlv) = IsisTlvIpv6Reach::parse_be(&value).expect("parse");
        assert!(rest.is_empty());
        assert_eq!(tlv.entries.len(), 28);
        let mut buf = BytesMut::new();
        tlv.emit(&mut buf);
        assert_eq!(&buf[..], &value[..]);
    }

    /// A first octet with a bit this codec does not name, or a value of
    /// more than one octet, shows its octets beside the named flags:
    /// the flags alone would say nothing was there.
    #[test]
    fn prefix_attr_flags_show_what_is_not_named() {
        for (raw, shown) in [
            (&[4u8, 1, 0x26][..], "X:0 R:0 N:1 E:0 A:0 (value 26)"),
            (
                &[4, 3, 0x06, 0xAB, 0xCD][..],
                "X:0 R:0 N:0 E:0 A:0 (value 06 ab cd)",
            ),
            (&[4, 2, 0x80, 0x00][..], "X:1 R:0 N:0 E:0 A:0 (value 80 00)"),
            (&[4, 1, 0xF8][..], "X:1 R:1 N:1 E:1 A:1"),
        ] {
            let (_, sub) = IsisSubTlv::parse_subs(raw).expect("parse");
            assert_eq!(
                sub.to_string(),
                format!("   Prefix Attribute Flags: {shown}")
            );
        }
    }

    #[test]
    fn srv6_tlv_mtid_bit_positions() {
        // RFC 9352 §7.1 / RFC 5120 §7.2: 4 reserved MSBs, 12-bit MT ID
        // in the LSBs — wire 0x0002 is MT 2, and MT 2 emits 0x0002.
        let flags = Srv6TlvFlags::from(0x0002u16);
        assert_eq!(flags.mtid(), 2);
        assert_eq!(flags.resvd(), 0);

        let emitted: u16 = Srv6TlvFlags::new().with_mtid(2).into();
        assert_eq!(emitted, 0x0002);

        // Reserved bits stay in the top nibble.
        let flags = Srv6TlvFlags::from(0xF002u16);
        assert_eq!(flags.mtid(), 2);
        assert_eq!(flags.resvd(), 0xF);

        // Full TLV round-trip keeps the MT ID.
        let tlv = IsisTlvSrv6 {
            flags: Srv6TlvFlags::new().with_mtid(2),
            locators: vec![],
        };
        let mut buf = BytesMut::new();
        tlv.emit(&mut buf);
        assert_eq!(&buf[..], &[0x00, 0x02]);
        let (rest, parsed) = IsisTlvSrv6::parse_be(&buf).expect("parse");
        assert!(rest.is_empty());
        assert_eq!(parsed.flags.mtid(), 2);
    }

    /// A prefix whose up/down bit is set says so, at the end of its
    /// metric, as a narrow entry does: it came down from level 2. One
    /// whose bit is clear prints as before.
    #[test]
    fn a_prefix_with_the_up_down_bit_is_shown_down() {
        #[rustfmt::skip]
        let raw = [
            // metric 20, control 0x98 = up/down bit, /24, 10.1.1/24.
            0u8, 0, 0, 20, 0x98, 10, 1, 1,
            // metric 30, control 0x18 = /24, 10.1.2/24.
            0, 0, 0, 30, 0x18, 10, 1, 2,
        ];
        let (rest, tlv) = IsisTlvExtIpReach::parse_be(&raw).expect("parse");
        assert!(rest.is_empty());
        assert_eq!(
            tlv.to_string(),
            "  Extended IP Reachability: 10.1.1.0/24 (Metric: 20, Down)\n  \
             Extended IP Reachability: 10.1.2.0/24 (Metric: 30)"
        );

        #[rustfmt::skip]
        let raw = [
            // metric 20, flags 0x80 = up/down bit, /64, 2001:db8::.
            0u8, 0, 0, 20, 0x80, 64, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0,
            // metric 30, flags 0x40 = external, /64, 2001:db8:1::.
            0, 0, 0, 30, 0x40, 64, 0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0,
        ];
        let (rest, tlv) = IsisTlvIpv6Reach::parse_be(&raw).expect("parse");
        assert!(rest.is_empty());
        assert_eq!(
            tlv.to_string(),
            "  IPv6 Reachability: 2001:db8::/64 (Metric: 20, Down)\n  \
             IPv6 Reachability: 2001:db8:1::/64 (Metric: 30)"
        );
    }

    /// The same in the multi-topology TLVs, before the topology's name.
    #[test]
    fn a_multi_topology_prefix_with_the_up_down_bit_is_shown_down() {
        #[rustfmt::skip]
        let raw = [
            // MT ID 0, then metric 20, control 0x98, 10.1.1/24.
            0u8, 0, 0, 0, 0, 20, 0x98, 10, 1, 1,
        ];
        let (rest, tlv) = IsisTlvMtIpReach::parse_be(&raw).expect("parse");
        assert!(rest.is_empty());
        assert_eq!(
            tlv.to_string(),
            "  MT IP Reachability: 10.1.1.0/24 (Metric: 20, Down) ipv4-unicast"
        );

        #[rustfmt::skip]
        let raw = [
            // MT ID 2, then metric 20, flags 0x80, 2001:db8::/64; then
            // metric 30, flags 0, 2001:db8:1::/64.
            0u8, 2,
            0, 0, 0, 20, 0x80, 64, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0,
            0, 0, 0, 30, 0x00, 64, 0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0,
        ];
        let (rest, tlv) = IsisTlvMtIpv6Reach::parse_be(&raw).expect("parse");
        assert!(rest.is_empty());
        let topology = crate::sub::prefix_disp::mt_topology_name(2);
        assert_eq!(
            tlv.to_string(),
            format!(
                "  MT IPv6 Reachability: 2001:db8::/64 (Metric: 20, Down) {topology}\n  \
                 MT IPv6 Reachability: 2001:db8:1::/64 (Metric: 30) {topology}"
            )
        );
    }
}
