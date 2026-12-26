use std::fmt;
use std::net::Ipv6Addr;

use bytes::{BufMut, BytesMut};
use nom::IResult;
use nom::number::complete::{be_u8, be_u16, be_u32};

use crate::{AttrType, ParseBe};

use super::{AttrEmitter, AttrFlags};

/// SRv6 Endpoint Behavior codepoints (IANA "SRv6 Endpoint Behaviors",
/// RFC 8986). The L3VPN decap behaviors plus the L2 behaviors used by
/// EVPN-over-SRv6: VPWS cross-connect (`End.DX2`/`End.DX2V`, RFC 9252
/// §6.3 on Type-1), unicast bridging (`End.DT2U`, §6.1/§6.2 on Type-2)
/// and multicast/BUM (`End.DT2M`, §6.4 on Type-3).
pub const SRV6_BEHAVIOR_END_DX6: u16 = 0x0010;
pub const SRV6_BEHAVIOR_END_DX4: u16 = 0x0011;
pub const SRV6_BEHAVIOR_END_DT6: u16 = 0x0012;
pub const SRV6_BEHAVIOR_END_DT4: u16 = 0x0013;
pub const SRV6_BEHAVIOR_END_DT46: u16 = 0x0014;
pub const SRV6_BEHAVIOR_END_DX2: u16 = 0x0015;
pub const SRV6_BEHAVIOR_END_DX2V: u16 = 0x0016;
pub const SRV6_BEHAVIOR_END_DT2U: u16 = 0x0017;
pub const SRV6_BEHAVIOR_END_DT2M: u16 = 0x0018;

/// The behavior a NEXT-CSID (micro-SID) service behavior is a flavor of:
/// `End.DT2U` for uDT2U. IANA lists uDX6 to uDT2M (60-68) in the order of
/// `End.DX6` to `End.DT2M` (16-24). Any other codepoint is its own base.
///
/// A PE with a uSID locator advertises these. The flavor changes how the
/// egress matches the SID, not the service: compare a received behavior by
/// its base.
pub const fn srv6_behavior_base(behavior: u16) -> u16 {
    match behavior {
        60..=68 => behavior - 60 + SRV6_BEHAVIOR_END_DX6,
        other => other,
    }
}

/// Whether `behavior` is an SRv6 Endpoint Behavior zebra-rs knows, of a
/// service or not: the codepoints the IS-IS codec names, and the NEXT-CSID
/// service ones. An argument cannot be checked against any other (RFC 9252
/// §3.2.1).
pub const fn srv6_behavior_recognized(behavior: u16) -> bool {
    matches!(
        behavior,
        1..=12
            | 14..=24
            | 27..=39
            | 43..=50
            | 52..=68
            | 74
            | 85..=97
            | 101..=108
            | 128..=135
    )
}

/// Whether a SID of `behavior` may have an argument, of the behaviors
/// recognized here ([`srv6_behavior_recognized`]): `End.DT2M` has Arg.FE2
/// (RFC 8986 §4.12), and a SID with the NEXT-CSID or REPLACE-CSID flavor has
/// all bits after its Function (RFC 9800 §4.1, §4.2). On any other the
/// Argument Length is 0 (RFC 9252 §3.2.1).
pub const fn srv6_behavior_takes_argument(behavior: u16) -> bool {
    matches!(
        behavior,
        SRV6_BEHAVIOR_END_DT2M
            // NEXT-CSID.
            | 43..=50
            | 52..=68
            | 85..=97
            // REPLACE-CSID.
            | 101..=108
            | 128..=135
    )
}

/// Pick the SRv6 L3 Service SID a destination of the given address
/// family should be steered into, from a route's `(SID, behavior)`
/// pairs in wire order (`BgpAttr::srv6_l3_sids`). An originator may
/// advertise a split `End.DT4` + `End.DT6` pair instead of one
/// `End.DT46`, so taking the first SID can encapsulate traffic toward
/// a decap behavior of the wrong family (an `End.DT4` drops IPv6).
/// Preference: the exact per-family decap behavior (`End.DT4` for v4,
/// `End.DT6` for v6), then `End.DT46`. `None` when the SIDs carry
/// known L3-decap behaviors but none is family-compatible — the route
/// cannot service this destination. When no SID carries a known
/// L3-decap behavior at all (unmodeled codepoints), fall back to the
/// first SID rather than second-guessing semantics we don't know. A
/// NEXT-CSID behavior counts as its base ([`srv6_behavior_base`]); the
/// behavior returned is the one advertised.
pub fn srv6_l3_sid_for_dest(sids: &[(Ipv6Addr, u16)], dest_v4: bool) -> Option<(Ipv6Addr, u16)> {
    let exact = if dest_v4 {
        SRV6_BEHAVIOR_END_DT4
    } else {
        SRV6_BEHAVIOR_END_DT6
    };
    if let Some(hit) = sids.iter().find(|(_, b)| srv6_behavior_base(*b) == exact) {
        return Some(*hit);
    }
    if let Some(hit) = sids
        .iter()
        .find(|(_, b)| srv6_behavior_base(*b) == SRV6_BEHAVIOR_END_DT46)
    {
        return Some(*hit);
    }
    const L3_DECAP: [u16; 3] = [
        SRV6_BEHAVIOR_END_DT4,
        SRV6_BEHAVIOR_END_DT6,
        SRV6_BEHAVIOR_END_DT46,
    ];
    if sids
        .iter()
        .any(|(_, b)| L3_DECAP.contains(&srv6_behavior_base(*b)))
    {
        return None;
    }
    sids.first().copied()
}

/// BGP Prefix-SID TLV Types (IANA "BGP Prefix-SID TLV Types", RFC 8669 /
/// RFC 9252 §8.1).
const PREFIX_SID_TLV_LABEL_INDEX: u8 = 1;
const PREFIX_SID_TLV_ORIGINATOR_SRGB: u8 = 3;
const PREFIX_SID_TLV_SRV6_L3_SERVICE: u8 = 5;
const PREFIX_SID_TLV_SRV6_L2_SERVICE: u8 = 6;

/// SRv6 Service Sub-TLV Type for the SID Information sub-TLV (RFC 9252
/// §3.1 / §8.2).
const SRV6_SUBTLV_SID_INFO: u8 = 1;
/// SRv6 Service Data Sub-Sub-TLV Type for the SID Structure sub-sub-TLV
/// (RFC 9252 §3.2.1 / §8.3).
const SRV6_SUBSUBTLV_SID_STRUCTURE: u8 = 1;
/// Minimum SID Information sub-TLV Value length: RESERVED1(1) + SID(16) +
/// Flags(1) + Behavior(2) + RESERVED2(1). RFC 9252 §7 deems the sub-TLV
/// malformed below this.
const SRV6_SID_INFO_MIN_LEN: usize = 21;
/// Fixed Value length of the SID Structure sub-sub-TLV (RFC 9252 §3.2.1).
const SRV6_SID_STRUCTURE_LEN: usize = 6;

/// BGP Prefix-SID path attribute (type 40, RFC 8669) plus SRv6 service
/// extensions (RFC 9252).
///
/// The attribute carries an ordered list of TLVs. We decode the
/// well-known ones (Label-Index, Originator-SRGB) into structured
/// variants; SRv6 L3/L2 service TLVs and any future codepoints are
/// preserved as opaque bytes so the round-trip stays bit-exact while
/// the SRv6 services layer is built out in a later PR.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct PrefixSid {
    pub tlvs: Vec<PrefixSidTlv>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PrefixSidTlv {
    /// RFC 8669 §3.1 Label-Index TLV. Wire layout:
    /// `reserved(1) | flags(2) | label_index(4)`. Carries the index
    /// the originator assigns to the prefix within its SRGB; receivers
    /// derive the local label as `local_srgb.base + label_index`.
    LabelIndex { flags: u16, label_index: u32 },

    /// RFC 8669 §3.2 Originator SRGB TLV. Wire layout: `flags(2) |
    /// SRGB[0..N]`. Each SRGB entry is `base(3) | range(3)` (24-bit
    /// values stored in the low bits of `u32`). Used by receivers to
    /// resolve a Label-Index against the originator's label block.
    OriginatorSrgb { flags: u16, srgbs: Vec<SrgbRange> },

    /// RFC 9252 §2 SRv6 L3 Service TLV — carries the per-prefix /
    /// per-VRF SRv6 SID(s) for L3 services (L3VPN, 6PE). Decoded into
    /// the SID Information sub-TLVs; unknown sub-/sub-sub-TLVs are not
    /// preserved (we re-emit in canonical form).
    Srv6L3Service(Srv6ServiceTlv),

    /// RFC 9252 §2 SRv6 L2 Service TLV — same shape, used for EVPN.
    Srv6L2Service(Srv6ServiceTlv),

    /// Unknown TLV type — preserved verbatim so a router that doesn't
    /// understand a new IANA codepoint can still propagate the
    /// attribute byte-for-byte.
    Unknown { typ: u8, value: Vec<u8> },
}

/// An SRv6 Service TLV body (RFC 9252 §2): a leading RESERVED octet then
/// an unordered list of SRv6 Service sub-TLVs. The L3VPN case carries
/// exactly one SID Information sub-TLV.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct Srv6ServiceTlv {
    /// Leading RESERVED octet (RFC 9252 §2). A sender MUST set it to 0; a
    /// receiver MUST ignore it but MUST propagate it unchanged, so we
    /// keep the received value rather than forcing 0 on re-emit.
    pub reserved: u8,
    /// SRv6 SID Information sub-TLVs (type 1), in receive order.
    pub sids: Vec<Srv6SidInfo>,
    /// Sub-TLVs whose Type we don't model, preserved verbatim. RFC 9252
    /// §2 requires unrecognized sub-TLVs to be propagated further when
    /// the BGP next hop is unchanged. They are re-emitted after the
    /// modelled SID sub-TLVs — the list is unordered per §2, so this is
    /// conformant.
    pub unknown_sub_tlvs: Vec<RawSubTlv>,
}

/// A TLV-encoded element (an SRv6 Service sub-TLV or sub-sub-TLV) whose
/// Type this implementation does not model. `value` excludes the
/// 3-octet `type(1) | length(2)` header. Preserved so the attribute can
/// be re-emitted unchanged when propagated with the next hop unchanged
/// (RFC 9252 §2).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RawSubTlv {
    pub typ: u8,
    pub value: Vec<u8>,
}

/// SRv6 SID Information Sub-TLV (RFC 9252 §3.1).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Srv6SidInfo {
    /// RESERVED1 (RFC 9252 §3.1). MUST be 0 on origination; preserved
    /// verbatim on receive for propagation.
    pub reserved1: u8,
    /// The 16-byte SRv6 SID value (e.g. an End.DT46 SID).
    pub sid: Ipv6Addr,
    /// SRv6 Service SID Flags.
    pub flags: u8,
    /// SRv6 Endpoint Behavior (one of the `SRV6_BEHAVIOR_*` codepoints).
    pub behavior: u16,
    /// RESERVED2 (RFC 9252 §3.1). MUST be 0 on origination; preserved
    /// verbatim on receive for propagation.
    pub reserved2: u8,
    /// SRv6 SID Structure Sub-Sub-TLV, when present.
    pub structure: Option<Srv6SidStructure>,
    /// Sub-sub-TLVs whose Type we don't model, preserved verbatim
    /// (RFC 9252 §2). Re-emitted after the SID Structure sub-sub-TLV.
    pub unknown_sub_sub_tlvs: Vec<RawSubTlv>,
    /// Not on the wire: the receiver found the SID not valid on the route
    /// it came on ([`Self::is_valid`]), and does not use it. It is kept so
    /// the attribute can be passed on the way it came.
    pub ignored: bool,
}

impl Srv6SidInfo {
    /// Build a SID Information sub-TLV the way a producer originates it:
    /// zeroed RESERVED octets and no unknown sub-sub-TLVs.
    pub fn new(
        sid: Ipv6Addr,
        flags: u8,
        behavior: u16,
        structure: Option<Srv6SidStructure>,
    ) -> Self {
        Self {
            reserved1: 0,
            sid,
            flags,
            behavior,
            reserved2: 0,
            structure,
            unknown_sub_sub_tlvs: Vec::new(),
            ignored: false,
        }
    }

    /// Whether the SID is valid on a route whose label field has
    /// `field_bits` bits, 0 for a route without one (RFC 9252 §3.2.1, §7):
    /// its parts fit 128 bits, what is transposed fits the label field and
    /// lies within the parts, and it has an argument only when its behavior
    /// takes one ([`srv6_behavior_takes_argument`]; whether an unrecognized
    /// one does is not known). A SID without a structure is valid.
    ///
    /// The RFC's text wants the parts to be longer than Transposition
    /// Offset plus Length. Its example, and every sender that transposes the
    /// last part, has them equal, which is taken. So is an offset with
    /// nothing transposed: it says nothing about the SID.
    pub fn is_valid(&self, field_bits: u8) -> bool {
        let Some(st) = self.structure else {
            return true;
        };
        let parts = u16::from(st.locator_block_len)
            + u16::from(st.locator_node_len)
            + u16::from(st.function_len)
            + u16::from(st.argument_len);
        let transposed_end = u16::from(st.transposition_offset) + u16::from(st.transposition_len);
        parts <= 128
            && (!st.is_transposed()
                || (st.transposition_len <= field_bits && transposed_end <= parts))
            && (st.argument_len == 0 || srv6_behavior_takes_argument(self.behavior))
    }
}

/// SRv6 SID Structure Sub-Sub-TLV (RFC 9252 §3.2.1) — the bit-length
/// breakdown of the SID. Lets a receiver locate the function/argument
/// for label transposition (transposition len 0 here = full SID).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Srv6SidStructure {
    pub locator_block_len: u8,
    pub locator_node_len: u8,
    pub function_len: u8,
    pub argument_len: u8,
    pub transposition_len: u8,
    pub transposition_offset: u8,
}

impl Srv6SidStructure {
    /// Whether the SID this structure describes has part of its value
    /// carried in a label field (RFC 9252 §4 Transposition Scheme).
    pub fn is_transposed(&self) -> bool {
        self.transposition_len != 0
    }
}

/// Width of the RFC 8277 Label Value a VPNv4 / VPNv6 NLRI carries: the
/// most bits a VPN route may transpose (RFC 9252 §5.1, §5.2).
pub const SRV6_TRANSPOSITION_LABEL_BITS: u8 = 20;

/// Width of an EVPN NLRI's MPLS Label field: the most bits an EVPN
/// route may transpose (RFC 9252 §6).
pub const SRV6_TRANSPOSITION_EVPN_BITS: u8 = 24;

/// The bits of the label field a route has for the SIDs of each SRv6
/// Service TLV, 0 where it has none (RFC 9252 §5, §6). A label field is of
/// one service: a SID of the other cannot be transposed into it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Srv6LabelBits {
    pub l2: u8,
    pub l3: u8,
}

/// The bits of a `len`-bit run at bit `off` of a 128-bit value, `None`
/// when the run is empty or does not fit.
fn sid_run_mask(off: u8, len: u8) -> Option<(u32, u128)> {
    let (off, len) = (u32::from(off), u32::from(len));
    if len == 0 || len > 32 || off + len > 128 {
        return None;
    }
    let shift = 128 - off - len;
    Some((shift, ((1u128 << len) - 1) << shift))
}

/// RFC 9252 §4, sending: move the `len` bits at bit `off` of `sid` into
/// the high-order bits of a `field_bits`-wide label field. Returns the
/// SID with those bits set to 0 (as the RFC requires) and the label
/// field, right-aligned in `field_bits` bits. `None` when the run is
/// empty, wider than the field, or past the end of the SID.
///
/// The bits go high-order first, so a 16-bit Function `F` rides in a
/// 20-bit Label Value as `F << 4`: what FRR and the vendor stacks put
/// there, and what they read back.
pub fn srv6_sid_transpose(
    sid: Ipv6Addr,
    off: u8,
    len: u8,
    field_bits: u8,
) -> Option<(Ipv6Addr, u32)> {
    if len > field_bits || field_bits > 32 {
        return None;
    }
    let (shift, mask) = sid_run_mask(off, len)?;
    let bits = ((u128::from(sid) & mask) >> shift) as u64;
    let field = (bits << (field_bits - len)) as u32;
    Some((Ipv6Addr::from(u128::from(sid) & !mask), field))
}

/// RFC 9252 §4, receiving: rebuild the SID a transposing sender split.
/// The `transposition_len` high-order bits of `field` (a label field
/// right-aligned in `field_bits` bits) are put back at bit
/// `transposition_offset` of `sid`. A structure that transposes nothing
/// gives `sid` back unchanged. `None` when the structure's run is wider
/// than the field or past the end of the SID: the bits cannot be put
/// back.
pub fn srv6_sid_untranspose(
    sid: Ipv6Addr,
    st: &Srv6SidStructure,
    field: u32,
    field_bits: u8,
) -> Option<Ipv6Addr> {
    let len = st.transposition_len;
    if len == 0 {
        return Some(sid);
    }
    if len > field_bits || field_bits > 32 {
        return None;
    }
    let (shift, mask) = sid_run_mask(st.transposition_offset, len)?;
    let bits = (u64::from(field) >> (field_bits - len)) & ((1u64 << len) - 1);
    Some(Ipv6Addr::from(
        (u128::from(sid) & !mask) | (u128::from(bits) << shift),
    ))
}

impl PrefixSid {
    /// Whether any SRv6 Service SID here is transposed (RFC 9252 §4), an
    /// ignored one aside.
    pub fn has_transposed_sid(&self) -> bool {
        self.srv6_service_tlvs()
            .flat_map(|svc| svc.sids.iter())
            .any(|info| !info.ignored && info.structure.is_some_and(|st| st.is_transposed()))
    }

    /// The attribute with every transposed SRv6 Service SID rebuilt from
    /// `field`, the label field of the route's NLRI right-aligned in
    /// `field_bits` bits (RFC 9252 §4): the SID value then carries the
    /// whole SID, and its structure says nothing is transposed, the form
    /// a non-transposing sender would have used. A SID whose bits cannot
    /// be put back, or that is ignored, is left as it came.
    pub fn untransposed(&self, field: u32, field_bits: u8) -> PrefixSid {
        self.untransposed_by_service(field, field, field_bits)
    }

    /// [`Self::untransposed`] for a route with a label field for each
    /// service: an EVPN Type-2, whose Label1 is of the L2 Service SID and
    /// Label2 of the L3 one (RFC 9252 §6.2).
    pub fn untransposed_by_service(
        &self,
        l2_field: u32,
        l3_field: u32,
        field_bits: u8,
    ) -> PrefixSid {
        let mut out = self.clone();
        for tlv in out.tlvs.iter_mut() {
            let (svc, field) = match tlv {
                PrefixSidTlv::Srv6L2Service(svc) => (svc, l2_field),
                PrefixSidTlv::Srv6L3Service(svc) => (svc, l3_field),
                _ => continue,
            };
            for info in svc.sids.iter_mut() {
                let Some(st) = info.structure.as_mut() else {
                    continue;
                };
                if info.ignored || !st.is_transposed() {
                    continue;
                }
                if let Some(sid) = srv6_sid_untranspose(info.sid, st, field, field_bits) {
                    info.sid = sid;
                    st.transposition_len = 0;
                    st.transposition_offset = 0;
                }
            }
        }
        out
    }

    /// Whether the attribute has SRv6 Service SIDs and not one of them is
    /// valid ([`Srv6SidInfo::is_valid`]): the path is then not eligible for
    /// best path (RFC 9252 §7).
    pub fn has_no_valid_srv6_sid(&self, bits: Srv6LabelBits) -> bool {
        let mut valid = self.srv6_sid_validity(bits).peekable();
        valid.peek().is_some() && !valid.any(|valid| valid)
    }

    /// Whether an SRv6 Service SID here is not valid.
    pub fn has_invalid_srv6_sid(&self, bits: Srv6LabelBits) -> bool {
        self.srv6_sid_validity(bits).any(|valid| !valid)
    }

    fn srv6_sid_validity(&self, bits: Srv6LabelBits) -> impl Iterator<Item = bool> + '_ {
        self.tlvs
            .iter()
            .filter_map(move |t| match t {
                PrefixSidTlv::Srv6L2Service(svc) => Some((svc, bits.l2)),
                PrefixSidTlv::Srv6L3Service(svc) => Some((svc, bits.l3)),
                _ => None,
            })
            .flat_map(|(svc, bits)| svc.sids.iter().map(move |info| info.is_valid(bits)))
    }

    /// Mark the SRv6 Service SIDs that are not valid as ignored.
    pub fn ignore_invalid_srv6_sids(&mut self, bits: Srv6LabelBits) {
        for tlv in self.tlvs.iter_mut() {
            let (svc, bits) = match tlv {
                PrefixSidTlv::Srv6L2Service(svc) => (svc, bits.l2),
                PrefixSidTlv::Srv6L3Service(svc) => (svc, bits.l3),
                _ => continue,
            };
            for info in svc.sids.iter_mut() {
                info.ignored = !info.is_valid(bits);
            }
        }
    }

    /// Take the ignored SRv6 Service SIDs out, for a copy of the attribute
    /// that is not passed on the way it came.
    pub fn drop_ignored_srv6_sids(&mut self) {
        for tlv in self.tlvs.iter_mut() {
            if let PrefixSidTlv::Srv6L3Service(svc) | PrefixSidTlv::Srv6L2Service(svc) = tlv {
                svc.sids.retain(|info| !info.ignored);
            }
        }
    }

    fn srv6_service_tlvs(&self) -> impl Iterator<Item = &Srv6ServiceTlv> {
        self.tlvs.iter().filter_map(|t| match t {
            PrefixSidTlv::Srv6L3Service(svc) | PrefixSidTlv::Srv6L2Service(svc) => Some(svc),
            _ => None,
        })
    }
}

/// One SRGB range advertised inside the Originator SRGB TLV. Both
/// fields are 24-bit on the wire (3 octets each) but stored as `u32`
/// for ergonomics. The high byte of each is always zero on read and
/// is masked off on emit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SrgbRange {
    pub base: u32,
    pub range: u32,
}

impl ParseBe<PrefixSid> for PrefixSid {
    fn parse_be(input: &[u8]) -> IResult<&[u8], PrefixSid> {
        let mut remaining = input;
        let mut tlvs = Vec::new();
        while !remaining.is_empty() {
            let (rest, typ) = be_u8(remaining)?;
            let (rest, len) = be_u16(rest)?;
            let (rest, value) = nom::bytes::complete::take(len as usize)(rest)?;
            let (_, decoded) = decode_tlv(typ, value)?;
            tlvs.push(decoded);
            remaining = rest;
        }
        Ok((remaining, PrefixSid { tlvs }))
    }
}

fn decode_tlv(typ: u8, value: &[u8]) -> IResult<&[u8], PrefixSidTlv> {
    match typ {
        PREFIX_SID_TLV_LABEL_INDEX => {
            // Label-Index TLV: reserved(1) | flags(2) | label_index(4) = 7 octets.
            let (rest, _reserved) = be_u8(value)?;
            let (rest, flags) = be_u16(rest)?;
            let (rest, label_index) = be_u32(rest)?;
            // Any trailing bytes are a malformed TLV per §3.1; surface
            // by failing parse so callers can mark the attribute as
            // unreachable rather than silently dropping data.
            if !rest.is_empty() {
                return Err(nom::Err::Error(nom::error::make_error(
                    rest,
                    nom::error::ErrorKind::Verify,
                )));
            }
            Ok((rest, PrefixSidTlv::LabelIndex { flags, label_index }))
        }
        PREFIX_SID_TLV_ORIGINATOR_SRGB => {
            // Originator-SRGB TLV: flags(2) | SRGB(6) repeating.
            let (mut rest, flags) = be_u16(value)?;
            if rest.len() % 6 != 0 {
                return Err(nom::Err::Error(nom::error::make_error(
                    rest,
                    nom::error::ErrorKind::Verify,
                )));
            }
            let mut srgbs = Vec::with_capacity(rest.len() / 6);
            while !rest.is_empty() {
                let (r, base) = parse_be_u24(rest)?;
                let (r, range) = parse_be_u24(r)?;
                srgbs.push(SrgbRange { base, range });
                rest = r;
            }
            Ok((rest, PrefixSidTlv::OriginatorSrgb { flags, srgbs }))
        }
        PREFIX_SID_TLV_SRV6_L3_SERVICE => {
            let (rest, svc) = decode_srv6_service(value)?;
            Ok((rest, PrefixSidTlv::Srv6L3Service(svc)))
        }
        PREFIX_SID_TLV_SRV6_L2_SERVICE => {
            let (rest, svc) = decode_srv6_service(value)?;
            Ok((rest, PrefixSidTlv::Srv6L2Service(svc)))
        }
        other => Ok((
            &[],
            PrefixSidTlv::Unknown {
                typ: other,
                value: value.to_vec(),
            },
        )),
    }
}

/// Decode an SRv6 Service TLV body (RFC 9252 §2): a leading RESERVED
/// byte then an unordered list of SRv6 Service sub-TLVs. SID Information
/// sub-TLVs (type 1) are modelled; every other sub-TLV — and any
/// sub-sub-TLV we don't model — is preserved verbatim so the attribute
/// can be propagated unchanged (§2). A SID Information sub-TLV shorter
/// than its fixed 21-octet head is malformed (§7) and fails the parse so
/// the caller can treat-as-withdraw (RFC 7606).
fn decode_srv6_service(value: &[u8]) -> IResult<&[u8], Srv6ServiceTlv> {
    let (mut rest, reserved) = be_u8(value)?;
    let mut sids = Vec::new();
    let mut unknown_sub_tlvs = Vec::new();
    while !rest.is_empty() {
        let (r, sub_type) = be_u8(rest)?;
        let (r, sub_len) = be_u16(r)?;
        let (r, sub_val) = nom::bytes::complete::take(sub_len as usize)(r)?;
        rest = r;
        if sub_type != SRV6_SUBTLV_SID_INFO {
            unknown_sub_tlvs.push(RawSubTlv {
                typ: sub_type,
                value: sub_val.to_vec(),
            });
            continue;
        }
        // SID Information: RESERVED1(1) SID(16) Flags(1) Behavior(2) RESERVED2(1).
        if sub_val.len() < SRV6_SID_INFO_MIN_LEN {
            return Err(nom::Err::Error(nom::error::make_error(
                sub_val,
                nom::error::ErrorKind::Verify,
            )));
        }
        let (sv, reserved1) = be_u8(sub_val)?;
        let (sv, sid_bytes) = nom::bytes::complete::take(16usize)(sv)?;
        let mut octets = [0u8; 16];
        octets.copy_from_slice(sid_bytes);
        let sid = Ipv6Addr::from(octets);
        let (sv, flags) = be_u8(sv)?;
        let (sv, behavior) = be_u16(sv)?;
        let (mut sv, reserved2) = be_u8(sv)?;
        let mut structure = None;
        let mut unknown_sub_sub_tlvs = Vec::new();
        while !sv.is_empty() {
            let (s, ss_type) = be_u8(sv)?;
            let (s, ss_len) = be_u16(s)?;
            let (s, ss_val) = nom::bytes::complete::take(ss_len as usize)(s)?;
            sv = s;
            // Decode the SID Structure sub-sub-TLV only at its exact
            // 6-octet length, and only the first instance; anything else
            // (incl. a type-1 of a different length) is preserved
            // verbatim rather than reinterpreted.
            if ss_type == SRV6_SUBSUBTLV_SID_STRUCTURE
                && ss_val.len() == SRV6_SID_STRUCTURE_LEN
                && structure.is_none()
            {
                structure = Some(Srv6SidStructure {
                    locator_block_len: ss_val[0],
                    locator_node_len: ss_val[1],
                    function_len: ss_val[2],
                    argument_len: ss_val[3],
                    transposition_len: ss_val[4],
                    transposition_offset: ss_val[5],
                });
            } else {
                unknown_sub_sub_tlvs.push(RawSubTlv {
                    typ: ss_type,
                    value: ss_val.to_vec(),
                });
            }
        }
        sids.push(Srv6SidInfo {
            reserved1,
            sid,
            flags,
            behavior,
            reserved2,
            structure,
            unknown_sub_sub_tlvs,
            ignored: false,
        });
    }
    Ok((
        rest,
        Srv6ServiceTlv {
            reserved,
            sids,
            unknown_sub_tlvs,
        },
    ))
}

/// Encoded length of an SRv6 Service TLV body: RESERVED(1) + each SID
/// Information sub-TLV (header 3 + 21 body + optional 9-byte structure
/// sub-sub-TLV).
fn srv6_service_len(svc: &Srv6ServiceTlv) -> usize {
    let mut len = 1; // RESERVED
    for sid in &svc.sids {
        len += 3 + sid_info_len(sid); // sub-TLV header + Value
    }
    for raw in &svc.unknown_sub_tlvs {
        len += 3 + raw.value.len();
    }
    len
}

/// Encoded Value length of one SID Information sub-TLV: the 21-octet
/// fixed head plus an optional SID Structure sub-sub-TLV (3 + 6) plus
/// any preserved unknown sub-sub-TLVs.
fn sid_info_len(sid: &Srv6SidInfo) -> usize {
    let mut len = SRV6_SID_INFO_MIN_LEN;
    if sid.structure.is_some() {
        len += 3 + SRV6_SID_STRUCTURE_LEN;
    }
    for raw in &sid.unknown_sub_sub_tlvs {
        len += 3 + raw.value.len();
    }
    len
}

fn emit_raw_sub_tlv(buf: &mut BytesMut, raw: &RawSubTlv) {
    buf.put_u8(raw.typ);
    buf.put_u16(raw.value.len() as u16);
    buf.put(&raw.value[..]);
}

fn emit_srv6_service(buf: &mut BytesMut, svc: &Srv6ServiceTlv) {
    buf.put_u8(svc.reserved); // RESERVED (preserved)
    for sid in &svc.sids {
        buf.put_u8(SRV6_SUBTLV_SID_INFO);
        buf.put_u16(sid_info_len(sid) as u16);
        buf.put_u8(sid.reserved1); // RESERVED1 (preserved)
        buf.put(&sid.sid.octets()[..]);
        buf.put_u8(sid.flags);
        buf.put_u16(sid.behavior);
        buf.put_u8(sid.reserved2); // RESERVED2 (preserved)
        if let Some(st) = sid.structure {
            buf.put_u8(SRV6_SUBSUBTLV_SID_STRUCTURE);
            buf.put_u16(SRV6_SID_STRUCTURE_LEN as u16);
            buf.put_u8(st.locator_block_len);
            buf.put_u8(st.locator_node_len);
            buf.put_u8(st.function_len);
            buf.put_u8(st.argument_len);
            buf.put_u8(st.transposition_len);
            buf.put_u8(st.transposition_offset);
        }
        for raw in &sid.unknown_sub_sub_tlvs {
            emit_raw_sub_tlv(buf, raw);
        }
    }
    for raw in &svc.unknown_sub_tlvs {
        emit_raw_sub_tlv(buf, raw);
    }
}

fn parse_be_u24(input: &[u8]) -> IResult<&[u8], u32> {
    let (rest, bytes) = nom::bytes::complete::take(3usize)(input)?;
    Ok((
        rest,
        ((bytes[0] as u32) << 16) | ((bytes[1] as u32) << 8) | (bytes[2] as u32),
    ))
}

fn put_be_u24(buf: &mut BytesMut, value: u32) {
    buf.put_u8(((value >> 16) & 0xff) as u8);
    buf.put_u8(((value >> 8) & 0xff) as u8);
    buf.put_u8((value & 0xff) as u8);
}

impl PrefixSid {
    /// Sum the encoded length of every TLV plus its 3-octet header so
    /// the AttrEmitter wrapper can pick standard vs extended length
    /// without buffering.
    fn encoded_len(&self) -> usize {
        self.tlvs.iter().map(tlv_encoded_len).sum()
    }
}

fn tlv_encoded_len(tlv: &PrefixSidTlv) -> usize {
    let body = match tlv {
        PrefixSidTlv::LabelIndex { .. } => 7,
        PrefixSidTlv::OriginatorSrgb { srgbs, .. } => 2 + srgbs.len() * 6,
        PrefixSidTlv::Srv6L3Service(svc) | PrefixSidTlv::Srv6L2Service(svc) => {
            srv6_service_len(svc)
        }
        PrefixSidTlv::Unknown { value, .. } => value.len(),
    };
    3 + body
}

fn emit_tlv(buf: &mut BytesMut, tlv: &PrefixSidTlv) {
    let (typ, body_len) = match tlv {
        PrefixSidTlv::LabelIndex { .. } => (1u8, 7u16),
        PrefixSidTlv::OriginatorSrgb { srgbs, .. } => (3u8, (2 + srgbs.len() * 6) as u16),
        PrefixSidTlv::Srv6L3Service(svc) => (5u8, srv6_service_len(svc) as u16),
        PrefixSidTlv::Srv6L2Service(svc) => (6u8, srv6_service_len(svc) as u16),
        PrefixSidTlv::Unknown { typ, value } => (*typ, value.len() as u16),
    };
    buf.put_u8(typ);
    buf.put_u16(body_len);
    match tlv {
        PrefixSidTlv::LabelIndex { flags, label_index } => {
            buf.put_u8(0); // reserved
            buf.put_u16(*flags);
            buf.put_u32(*label_index);
        }
        PrefixSidTlv::OriginatorSrgb { flags, srgbs } => {
            buf.put_u16(*flags);
            for srgb in srgbs {
                put_be_u24(buf, srgb.base & 0x00ff_ffff);
                put_be_u24(buf, srgb.range & 0x00ff_ffff);
            }
        }
        PrefixSidTlv::Srv6L3Service(svc) | PrefixSidTlv::Srv6L2Service(svc) => {
            emit_srv6_service(buf, svc);
        }
        PrefixSidTlv::Unknown { value, .. } => {
            buf.put(&value[..]);
        }
    }
}

impl AttrEmitter for PrefixSid {
    fn attr_flags(&self) -> AttrFlags {
        // RFC 8669 §3: Optional, Transitive.
        AttrFlags::new().with_optional(true).with_transitive(true)
    }

    fn attr_type(&self) -> AttrType {
        AttrType::PrefixSid
    }

    fn len(&self) -> Option<usize> {
        Some(self.encoded_len())
    }

    fn emit(&self, buf: &mut BytesMut) {
        for tlv in &self.tlvs {
            emit_tlv(buf, tlv);
        }
    }
}

impl fmt::Display for PrefixSid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PrefixSid[")?;
        for (i, tlv) in self.tlvs.iter().enumerate() {
            if i > 0 {
                write!(f, ", ")?;
            }
            match tlv {
                PrefixSidTlv::LabelIndex { label_index, .. } => {
                    write!(f, "LabelIndex={label_index}")?;
                }
                PrefixSidTlv::OriginatorSrgb { srgbs, .. } => {
                    write!(f, "OriginatorSRGB(")?;
                    for (j, s) in srgbs.iter().enumerate() {
                        if j > 0 {
                            write!(f, ",")?;
                        }
                        write!(f, "{}/{}", s.base, s.range)?;
                    }
                    write!(f, ")")?;
                }
                PrefixSidTlv::Srv6L3Service(svc) => {
                    write!(f, "SRv6L3Service(")?;
                    for (j, s) in svc.sids.iter().enumerate() {
                        if j > 0 {
                            write!(f, ",")?;
                        }
                        write!(f, "{} behavior={:#06x}", s.sid, s.behavior)?;
                    }
                    write!(f, ")")?;
                }
                PrefixSidTlv::Srv6L2Service(svc) => {
                    write!(f, "SRv6L2Service({} SIDs)", svc.sids.len())?;
                }
                PrefixSidTlv::Unknown { typ, value } => {
                    write!(f, "Unknown(type={typ}, {} bytes)", value.len())?;
                }
            }
        }
        write!(f, "]")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn srv6_l3_sid_for_dest_prefers_exact_family_then_dt46() {
        let dt4: Ipv6Addr = "fcbb:1::4".parse().unwrap();
        let dt6: Ipv6Addr = "fcbb:1::6".parse().unwrap();
        let dt46: Ipv6Addr = "fcbb:1::46".parse().unwrap();
        // Split DT4+DT6 pair: each family gets its own SID regardless of
        // wire order (DT6 listed first here).
        let split = [(dt6, SRV6_BEHAVIOR_END_DT6), (dt4, SRV6_BEHAVIOR_END_DT4)];
        assert_eq!(
            srv6_l3_sid_for_dest(&split, true),
            Some((dt4, SRV6_BEHAVIOR_END_DT4))
        );
        assert_eq!(
            srv6_l3_sid_for_dest(&split, false),
            Some((dt6, SRV6_BEHAVIOR_END_DT6))
        );
        // The exact-family SID wins over an also-present DT46; without an
        // exact match, DT46 serves either family.
        let mixed = [(dt46, SRV6_BEHAVIOR_END_DT46), (dt4, SRV6_BEHAVIOR_END_DT4)];
        assert_eq!(
            srv6_l3_sid_for_dest(&mixed, true),
            Some((dt4, SRV6_BEHAVIOR_END_DT4))
        );
        assert_eq!(
            srv6_l3_sid_for_dest(&mixed, false),
            Some((dt46, SRV6_BEHAVIOR_END_DT46))
        );
    }

    #[test]
    fn srv6_l3_sid_for_dest_rejects_family_incompatible_decap() {
        // A DT4-only segment cannot service an IPv6 destination (End.DT4
        // decaps into the IPv4 table only) — and vice versa.
        let dt4: Ipv6Addr = "fcbb:1::4".parse().unwrap();
        let only_v4 = [(dt4, SRV6_BEHAVIOR_END_DT4)];
        assert_eq!(srv6_l3_sid_for_dest(&only_v4, false), None);
        let dt6: Ipv6Addr = "fcbb:1::6".parse().unwrap();
        let only_v6 = [(dt6, SRV6_BEHAVIOR_END_DT6)];
        assert_eq!(srv6_l3_sid_for_dest(&only_v6, true), None);
    }

    #[test]
    fn srv6_l3_sid_for_dest_falls_back_to_first_for_unmodeled_behaviors() {
        // No known L3-decap behavior at all → first SID (semantics we
        // don't model, so keep the historical pick). Empty → None.
        let odd: Ipv6Addr = "fcbb:1::99".parse().unwrap();
        let vendor = [(odd, 0x7fff_u16)];
        assert_eq!(srv6_l3_sid_for_dest(&vendor, true), Some((odd, 0x7fff)));
        assert_eq!(srv6_l3_sid_for_dest(&vendor, false), Some((odd, 0x7fff)));
        assert_eq!(srv6_l3_sid_for_dest(&[], true), None);
    }

    fn round_trip(sid: PrefixSid) -> PrefixSid {
        let mut buf = BytesMut::new();
        sid.emit(&mut buf);
        let bytes: Vec<u8> = buf.to_vec();
        let (rest, parsed) = PrefixSid::parse_be(&bytes).expect("parse");
        assert!(rest.is_empty(), "trailing bytes after parse");
        parsed
    }

    /// Pin the IANA "SRv6 Endpoint Behaviors" codepoints — End.DX2/DX2V
    /// sit at 21/22 and End.DT2U/DT2M at 23/24; an off-by-two here once
    /// shipped DT2U/DT2M as 21/22.
    #[test]
    fn behavior_codepoints_match_iana() {
        assert_eq!(SRV6_BEHAVIOR_END_DT6, 18);
        assert_eq!(SRV6_BEHAVIOR_END_DT4, 19);
        assert_eq!(SRV6_BEHAVIOR_END_DT46, 20);
        assert_eq!(SRV6_BEHAVIOR_END_DX2, 21);
        assert_eq!(SRV6_BEHAVIOR_END_DX2V, 22);
        assert_eq!(SRV6_BEHAVIOR_END_DT2U, 23);
        assert_eq!(SRV6_BEHAVIOR_END_DT2M, 24);
    }

    #[test]
    fn label_index_round_trip() {
        let sid = PrefixSid {
            tlvs: vec![PrefixSidTlv::LabelIndex {
                flags: 0x4000,
                label_index: 128,
            }],
        };
        assert_eq!(round_trip(sid.clone()), sid);
    }

    #[test]
    fn originator_srgb_round_trip_zero_srgbs() {
        let sid = PrefixSid {
            tlvs: vec![PrefixSidTlv::OriginatorSrgb {
                flags: 0,
                srgbs: vec![],
            }],
        };
        assert_eq!(round_trip(sid.clone()), sid);
    }

    #[test]
    fn originator_srgb_round_trip_multiple_ranges() {
        let sid = PrefixSid {
            tlvs: vec![PrefixSidTlv::OriginatorSrgb {
                flags: 0,
                srgbs: vec![
                    SrgbRange {
                        base: 16000,
                        range: 8000,
                    },
                    SrgbRange {
                        base: 100000,
                        range: 4096,
                    },
                ],
            }],
        };
        assert_eq!(round_trip(sid.clone()), sid);
    }

    #[test]
    fn mixed_tlvs_preserve_order() {
        let sid = PrefixSid {
            tlvs: vec![
                PrefixSidTlv::LabelIndex {
                    flags: 0,
                    label_index: 42,
                },
                PrefixSidTlv::OriginatorSrgb {
                    flags: 0,
                    srgbs: vec![SrgbRange {
                        base: 24000,
                        range: 1000,
                    }],
                },
            ],
        };
        let rt = round_trip(sid.clone());
        assert_eq!(rt, sid);
        assert!(matches!(rt.tlvs[0], PrefixSidTlv::LabelIndex { .. }));
        assert!(matches!(rt.tlvs[1], PrefixSidTlv::OriginatorSrgb { .. }));
    }

    #[test]
    fn srv6_l3_service_round_trips_structured() {
        // One End.DT46 SID with a full SID-structure sub-sub-TLV — the
        // L3VPN-over-SRv6 advertise shape.
        let sid = PrefixSid {
            tlvs: vec![PrefixSidTlv::Srv6L3Service(Srv6ServiceTlv {
                sids: vec![Srv6SidInfo::new(
                    "2001:db8:1:1::".parse().unwrap(),
                    0,
                    SRV6_BEHAVIOR_END_DT46,
                    Some(Srv6SidStructure {
                        locator_block_len: 32,
                        locator_node_len: 16,
                        function_len: 16,
                        argument_len: 0,
                        transposition_len: 0,
                        transposition_offset: 0,
                    }),
                )],
                ..Default::default()
            })],
        };
        let rt = round_trip(sid.clone());
        assert_eq!(rt, sid);
        // The SID + behavior decode back out.
        match &rt.tlvs[0] {
            PrefixSidTlv::Srv6L3Service(svc) => {
                assert_eq!(svc.sids[0].behavior, SRV6_BEHAVIOR_END_DT46);
                assert_eq!(
                    svc.sids[0].sid,
                    "2001:db8:1:1::".parse::<Ipv6Addr>().unwrap()
                );
            }
            _ => panic!("expected SRv6 L3 Service TLV"),
        }
    }

    #[test]
    fn srv6_l2_service_end_dt2m_round_trips() {
        // One End.DT2M SID in an SRv6 L2 Service TLV (sub-TLV type 6) — the
        // EVPN-over-SRv6 BUM-replication advertise shape on a Type-3 IMET.
        let sid = PrefixSid {
            tlvs: vec![PrefixSidTlv::Srv6L2Service(Srv6ServiceTlv {
                sids: vec![Srv6SidInfo::new(
                    "2001:db8:1:2::".parse().unwrap(),
                    0,
                    SRV6_BEHAVIOR_END_DT2M,
                    Some(Srv6SidStructure {
                        locator_block_len: 32,
                        locator_node_len: 16,
                        function_len: 16,
                        argument_len: 0,
                        transposition_len: 0,
                        transposition_offset: 0,
                    }),
                )],
                ..Default::default()
            })],
        };
        let rt = round_trip(sid.clone());
        assert_eq!(rt, sid);
        match &rt.tlvs[0] {
            PrefixSidTlv::Srv6L2Service(svc) => {
                assert_eq!(svc.sids[0].behavior, SRV6_BEHAVIOR_END_DT2M);
                assert_eq!(
                    svc.sids[0].sid,
                    "2001:db8:1:2::".parse::<Ipv6Addr>().unwrap()
                );
            }
            _ => panic!("expected SRv6 L2 Service TLV"),
        }
    }

    /// The structure FRR (and a zebra-rs locator) advertise for a 16-bit
    /// Function after a 48-bit locator, transposed into the label.
    fn transposed_structure() -> Srv6SidStructure {
        Srv6SidStructure {
            locator_block_len: 32,
            locator_node_len: 16,
            function_len: 16,
            argument_len: 0,
            transposition_len: 16,
            transposition_offset: 48,
        }
    }

    #[test]
    fn transpose_moves_the_function_to_the_top_of_the_label() {
        let sid: Ipv6Addr = "fc00:0:1:e004::".parse().unwrap();
        let (bare, field) = srv6_sid_transpose(sid, 48, 16, SRV6_TRANSPOSITION_LABEL_BITS).unwrap();
        // The Function leaves the SID as zeros and rides high-order in
        // the 20-bit Label Value: 0xe004 << 4.
        assert_eq!(bare, "fc00:0:1::".parse::<Ipv6Addr>().unwrap());
        assert_eq!(field, 0xe0040);
        // In a 24-bit EVPN label field the same bits sit 8 below the top.
        let (_, evpn) = srv6_sid_transpose(sid, 48, 16, SRV6_TRANSPOSITION_EVPN_BITS).unwrap();
        assert_eq!(evpn, 0xe00400);
    }

    #[test]
    fn untranspose_rebuilds_what_transpose_split() {
        let st = transposed_structure();
        let bare: Ipv6Addr = "fc00:0:1::".parse().unwrap();
        let full: Ipv6Addr = "fc00:0:1:e004::".parse().unwrap();
        assert_eq!(
            srv6_sid_untranspose(bare, &st, 0xe0040, SRV6_TRANSPOSITION_LABEL_BITS),
            Some(full)
        );
        assert_eq!(
            srv6_sid_untranspose(bare, &st, 0xe00400, SRV6_TRANSPOSITION_EVPN_BITS),
            Some(full)
        );
        // RFC 9252 §4's second example: the low 20 bits of a 24-bit
        // Function, at offset 68 after a 64-bit locator.
        let st = Srv6SidStructure {
            locator_block_len: 40,
            locator_node_len: 24,
            function_len: 24,
            argument_len: 0,
            transposition_len: 20,
            transposition_offset: 68,
        };
        let full: Ipv6Addr = "2001:db8:0:1:a12:3450::".parse().unwrap();
        let (bare, field) =
            srv6_sid_transpose(full, 68, 20, SRV6_TRANSPOSITION_LABEL_BITS).unwrap();
        // The Function is 0x0a1234; its low 20 bits leave, the top 4 (0)
        // and the 0x50 after it stay.
        assert_eq!(bare, "2001:db8:0:1:0:50::".parse::<Ipv6Addr>().unwrap());
        assert_eq!(field, 0xa1234);
        assert_eq!(
            srv6_sid_untranspose(bare, &st, field, SRV6_TRANSPOSITION_LABEL_BITS),
            Some(full)
        );
    }

    #[test]
    fn untranspose_overwrites_bits_the_sender_left_set() {
        // RFC 9252 §4 says the transposed bits MUST be 0 in the SID; the
        // label's bits win over whatever a sender left there.
        let st = transposed_structure();
        let dirty: Ipv6Addr = "fc00:0:1:ffff::".parse().unwrap();
        assert_eq!(
            srv6_sid_untranspose(dirty, &st, 0xe0040, SRV6_TRANSPOSITION_LABEL_BITS),
            Some("fc00:0:1:e004::".parse().unwrap())
        );
    }

    #[test]
    fn transposition_that_does_not_fit_is_refused() {
        let sid: Ipv6Addr = "fc00:0:1:e004::".parse().unwrap();
        // Wider than the 20-bit Label Value.
        assert_eq!(
            srv6_sid_transpose(sid, 48, 21, SRV6_TRANSPOSITION_LABEL_BITS),
            None
        );
        let wide = Srv6SidStructure {
            transposition_len: 21,
            ..transposed_structure()
        };
        assert_eq!(
            srv6_sid_untranspose(sid, &wide, 0, SRV6_TRANSPOSITION_LABEL_BITS),
            None
        );
        // Past the end of the SID.
        assert_eq!(
            srv6_sid_transpose(sid, 120, 16, SRV6_TRANSPOSITION_LABEL_BITS),
            None
        );
        let late = Srv6SidStructure {
            transposition_offset: 120,
            ..transposed_structure()
        };
        assert_eq!(
            srv6_sid_untranspose(sid, &late, 0, SRV6_TRANSPOSITION_LABEL_BITS),
            None
        );
        // Nothing to move.
        assert_eq!(
            srv6_sid_transpose(sid, 48, 0, SRV6_TRANSPOSITION_LABEL_BITS),
            None
        );
        let none = Srv6SidStructure {
            transposition_len: 0,
            transposition_offset: 0,
            ..transposed_structure()
        };
        assert_eq!(
            srv6_sid_untranspose(sid, &none, 0xe0040, SRV6_TRANSPOSITION_LABEL_BITS),
            Some(sid)
        );
    }

    #[test]
    fn untransposed_attribute_carries_the_whole_sid() {
        let bare: Ipv6Addr = "fc00:0:1::".parse().unwrap();
        let plain: Ipv6Addr = "fc00:0:2:e009::".parse().unwrap();
        let st = transposed_structure();
        let bad = Srv6SidStructure {
            transposition_offset: 120,
            ..st
        };
        let wire = PrefixSid {
            tlvs: vec![PrefixSidTlv::Srv6L3Service(Srv6ServiceTlv {
                sids: vec![
                    Srv6SidInfo::new(bare, 0, SRV6_BEHAVIOR_END_DT46, Some(st)),
                    Srv6SidInfo::new(plain, 0, SRV6_BEHAVIOR_END_DT6, None),
                    Srv6SidInfo::new(bare, 0, SRV6_BEHAVIOR_END_DT4, Some(bad)),
                ],
                ..Default::default()
            })],
        };
        // Through the codec, as a received attribute would be.
        let wire = round_trip(wire);
        assert!(wire.has_transposed_sid());
        let whole = wire.untransposed(0xe0040, SRV6_TRANSPOSITION_LABEL_BITS);
        let PrefixSidTlv::Srv6L3Service(svc) = &whole.tlvs[0] else {
            panic!("L3 service TLV");
        };
        // The transposed SID is whole, and its structure says so.
        assert_eq!(
            svc.sids[0].sid,
            "fc00:0:1:e004::".parse::<Ipv6Addr>().unwrap()
        );
        let st = svc.sids[0].structure.unwrap();
        assert_eq!((st.transposition_len, st.transposition_offset), (0, 0));
        assert_eq!(
            (st.locator_block_len, st.locator_node_len, st.function_len),
            (32, 16, 16)
        );
        // A SID that was whole already is untouched, and so is one whose
        // bits cannot be put back.
        assert_eq!(svc.sids[1].sid, plain);
        assert_eq!(svc.sids[2].sid, bare);
        assert_eq!(svc.sids[2].structure, Some(bad));
        assert!(whole.has_transposed_sid(), "the bad one still says so");
    }

    #[test]
    fn an_ignored_sid_goes_out_as_it_came() {
        let st = |transposition_len| {
            Some(Srv6SidStructure {
                locator_block_len: 32,
                locator_node_len: 16,
                function_len: 16,
                argument_len: 0,
                transposition_len,
                transposition_offset: 48,
            })
        };
        let info = |st| Srv6SidInfo::new("fccc:1:2::".parse().unwrap(), 0, 0xffff, st);
        let came = PrefixSid {
            tlvs: vec![PrefixSidTlv::Srv6L3Service(Srv6ServiceTlv {
                sids: vec![info(st(16)), info(None)],
                ..Default::default()
            })],
        };
        // The label field of the other service does not count.
        let none = Srv6LabelBits { l2: 20, l3: 0 };
        assert!(came.has_invalid_srv6_sid(none) && !came.has_no_valid_srv6_sid(none));
        assert!(!came.has_invalid_srv6_sid(Srv6LabelBits { l2: 0, l3: 20 }));
        let mut used = came.clone();
        used.ignore_invalid_srv6_sids(none);
        assert_ne!(used, came);
        // Not read as a transposed one, nor put back together.
        assert!(!used.has_transposed_sid());
        assert_eq!(used.untransposed(0xe0000, 20), used);
        assert_eq!(round_trip(used.clone()), came);
        used.drop_ignored_srv6_sids();
        assert_eq!(used.srv6_service_tlvs().next().unwrap().sids, [info(None)]);
    }

    #[test]
    fn srv6_sid_without_structure_round_trips() {
        let sid = PrefixSid {
            tlvs: vec![PrefixSidTlv::Srv6L3Service(Srv6ServiceTlv {
                sids: vec![Srv6SidInfo::new(
                    "2001:db8::1".parse().unwrap(),
                    0,
                    SRV6_BEHAVIOR_END_DT4,
                    None,
                )],
                ..Default::default()
            })],
        };
        assert_eq!(round_trip(sid.clone()), sid);
    }

    #[test]
    fn srv6_service_with_unknowns_struct_round_trips() {
        // A hand-built service TLV carrying an unrecognized sub-TLV and
        // an unrecognized sub-sub-TLV round-trips through emit→parse.
        let sid = PrefixSid {
            tlvs: vec![PrefixSidTlv::Srv6L3Service(Srv6ServiceTlv {
                reserved: 0,
                sids: vec![Srv6SidInfo {
                    reserved1: 0,
                    sid: "2001:db8::1".parse().unwrap(),
                    flags: 0,
                    behavior: SRV6_BEHAVIOR_END_DT46,
                    reserved2: 0,
                    structure: None,
                    unknown_sub_sub_tlvs: vec![RawSubTlv {
                        typ: 7,
                        value: vec![9, 9],
                    }],
                    ignored: false,
                }],
                unknown_sub_tlvs: vec![RawSubTlv {
                    typ: 250,
                    value: vec![1, 2, 3, 4],
                }],
            })],
        };
        assert_eq!(round_trip(sid.clone()), sid);
    }

    #[test]
    fn srv6_service_preserves_reserved_and_unknown_tlvs_bit_exact() {
        // An SRv6 L3 Service TLV whose RESERVED octets are non-zero and
        // which carries an unrecognized sub-TLV (type 9) plus an
        // unrecognized sub-sub-TLV (type 7) inside the SID Information
        // sub-TLV. RFC 9252 §2 requires all of this — Reserved fields
        // included — to survive a receive→propagate (parse→emit) cycle
        // unchanged when the next hop is unchanged.
        let mut sid_info_value = vec![0xAA]; // RESERVED1 (non-zero)
        sid_info_value.extend_from_slice(&[0u8; 16]); // SID
        sid_info_value.push(0x00); // flags
        sid_info_value.extend_from_slice(&SRV6_BEHAVIOR_END_DT46.to_be_bytes());
        sid_info_value.push(0xBB); // RESERVED2 (non-zero)
        sid_info_value.extend_from_slice(&[7, 0x00, 0x02, 0xDE, 0xAD]); // unknown sub-sub-TLV

        let mut service_value = vec![0xCC]; // service RESERVED (non-zero)
        service_value.push(SRV6_SUBTLV_SID_INFO);
        service_value.extend_from_slice(&(sid_info_value.len() as u16).to_be_bytes());
        service_value.extend_from_slice(&sid_info_value);
        service_value.extend_from_slice(&[9, 0x00, 0x03, 1, 2, 3]); // unknown sub-TLV

        let mut attr_bytes = vec![PREFIX_SID_TLV_SRV6_L3_SERVICE];
        attr_bytes.extend_from_slice(&(service_value.len() as u16).to_be_bytes());
        attr_bytes.extend_from_slice(&service_value);

        let (rest, parsed) = PrefixSid::parse_be(&attr_bytes).expect("parse");
        assert!(rest.is_empty());
        match &parsed.tlvs[0] {
            PrefixSidTlv::Srv6L3Service(svc) => {
                assert_eq!(svc.reserved, 0xCC);
                assert_eq!(
                    svc.unknown_sub_tlvs,
                    vec![RawSubTlv {
                        typ: 9,
                        value: vec![1, 2, 3]
                    }]
                );
                let s = &svc.sids[0];
                assert_eq!(s.reserved1, 0xAA);
                assert_eq!(s.reserved2, 0xBB);
                assert_eq!(
                    s.unknown_sub_sub_tlvs,
                    vec![RawSubTlv {
                        typ: 7,
                        value: vec![0xDE, 0xAD]
                    }]
                );
            }
            _ => panic!("expected SRv6 L3 Service TLV"),
        }

        let mut buf = BytesMut::new();
        parsed.emit(&mut buf);
        assert_eq!(buf.to_vec(), attr_bytes, "re-emit must be byte-for-byte");
    }

    #[test]
    fn srv6_sid_info_shorter_than_21_is_rejected() {
        // SID Information sub-TLV (type 1) with a Value length of 20, one
        // short of the fixed 21-octet head. RFC 9252 §7 deems it
        // malformed; the parse must fail so the caller treats-as-withdraw.
        let mut service_value = vec![0x00]; // service RESERVED
        service_value.push(SRV6_SUBTLV_SID_INFO);
        service_value.extend_from_slice(&20u16.to_be_bytes());
        service_value.extend_from_slice(&[0u8; 20]);

        let mut attr_bytes = vec![PREFIX_SID_TLV_SRV6_L3_SERVICE];
        attr_bytes.extend_from_slice(&(service_value.len() as u16).to_be_bytes());
        attr_bytes.extend_from_slice(&service_value);

        assert!(PrefixSid::parse_be(&attr_bytes).is_err());
    }

    #[test]
    fn unknown_tlv_round_trips_verbatim() {
        let sid = PrefixSid {
            tlvs: vec![PrefixSidTlv::Unknown {
                typ: 99,
                value: vec![0xde, 0xad, 0xbe, 0xef],
            }],
        };
        assert_eq!(round_trip(sid.clone()), sid);
    }

    #[test]
    fn label_index_with_trailing_bytes_is_rejected() {
        // Type=1, len=8 (one extra byte beyond the 7-octet spec).
        let bytes: Vec<u8> = vec![
            1, // type
            0, 8, // length 8
            0, // reserved
            0, 0, // flags
            0, 0, 0, 1,    // label_index
            0xff, // surplus byte → must reject
        ];
        assert!(PrefixSid::parse_be(&bytes).is_err());
    }

    #[test]
    fn originator_srgb_with_partial_range_is_rejected() {
        // Flags(2) + 5 bytes (not a multiple of 6).
        let bytes: Vec<u8> = vec![
            3, // type
            0, 7, // length 7
            0, 0, // flags
            0, 0, 0, // base low
            0, 0, // truncated range
        ];
        assert!(PrefixSid::parse_be(&bytes).is_err());
    }

    #[test]
    fn empty_attribute_parses_to_empty_tlv_list() {
        let (rest, parsed) = PrefixSid::parse_be(&[]).expect("empty parse");
        assert!(rest.is_empty());
        assert!(parsed.tlvs.is_empty());
    }
}
