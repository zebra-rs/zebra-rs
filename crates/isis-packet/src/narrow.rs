//! Old-style reachability TLVs: the ones with a six-bit "narrow" metric.
//!
//! * [`IsisTlvIsReach`]    — TLV 2, IS Reachability (ISO 10589).
//! * [`IsisTlvIpIntReach`] — TLV 128, IP Internal Reachability (RFC 1195).
//! * [`IsisTlvIpExtReach`] — TLV 130, IP External Reachability (RFC 1195).
//!
//! A router that does not use the wide metrics of RFC 5305 describes its
//! neighbours and its IPv4 prefixes with these in place of TLVs 22 and
//! 135; one in transition sends both.
//!
//! Every entry has a fixed size, 11 octets for a neighbour and 12 for a
//! prefix, so a value whose length is not a whole number of entries is
//! not one of these TLVs: its parse fails and the TLV loop keeps the
//! octets as an unknown TLV.
//!
//! An entry is emitted octet for octet as it was received, the bits no
//! reader uses included. A received LSP's TLVs are emitted again when a
//! purge is forwarded with a Purge Originator Identification added, and
//! a TLV must not come back longer than it arrived.

use std::fmt::{Display, Formatter};
use std::net::Ipv4Addr;

use bytes::{BufMut, BytesMut};
use ipnet::Ipv4Net;
use nom::IResult;
use serde::{Deserialize, Serialize};

use crate::tlv_type::IsisTlvType;
use crate::util::{ParseBe, TlvEmitter};
use crate::{IsisNeighborId, IsisTlv};

/// The largest metric an old-style entry carries: six bits.
pub const NARROW_METRIC_MAX: u8 = 63;

/// A neighbour on the wire: four metric octets and a neighbour ID.
const IS_ENTRY_LEN: usize = 11;
/// A prefix on the wire: four metric octets, an address and a mask.
const IP_ENTRY_LEN: usize = 12;

/// The metric bits of a metric octet.
const METRIC_BITS: u8 = 0x3f;
/// Bit 7 of a metric octet. I/E on the default metric.
const BIT7: u8 = 0x40;
/// Bit 8 of a metric octet. S on the optional metrics; up/down on the
/// default metric of TLVs 128 and 130.
const BIT8: u8 = 0x80;

fn is_false(v: &bool) -> bool {
    !*v
}

fn is_zero(v: &u8) -> bool {
    *v == 0
}

/// The default metric octet, from its three parts. A metric above
/// [`NARROW_METRIC_MAX`] is sent as that maximum: the field has no room
/// for more, and the low six bits of a larger number would be a smaller
/// metric than the one meant.
fn default_metric_octet(metric: u8, bit7: bool, bit8: bool) -> u8 {
    let mut octet = metric.min(NARROW_METRIC_MAX);
    if bit7 {
        octet |= BIT7;
    }
    if bit8 {
        octet |= BIT8;
    }
    octet
}

/// A value that is not a whole number of entries.
fn bad_length(input: &[u8]) -> nom::Err<nom::error::Error<&[u8]>> {
    nom::Err::Error(nom::error::make_error(input, nom::error::ErrorKind::Verify))
}

/// One of the three optional metric octets of an old-style entry: the
/// delay, expense and error metrics.
///
/// Bit 8 is S: set, the router does not support the metric and the
/// other bits say nothing. That is what routers send, and what
/// [`NarrowOptMetric::UNSUPPORTED`] is. The octet is kept as received.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct NarrowOptMetric(pub u8);

impl NarrowOptMetric {
    /// S set and nothing else.
    pub const UNSUPPORTED: Self = Self(BIT8);

    /// The S bit: the router does not support this metric.
    pub fn is_unsupported(&self) -> bool {
        self.0 & BIT8 != 0
    }

    /// The metric, when the router supports it.
    pub fn value(&self) -> Option<u8> {
        (!self.is_unsupported()).then_some(self.0 & METRIC_BITS)
    }

    /// The octet every router sends, which the JSON form leaves out.
    fn is_plain(&self) -> bool {
        *self == Self::UNSUPPORTED
    }
}

impl Default for NarrowOptMetric {
    fn default() -> Self {
        Self::UNSUPPORTED
    }
}

/// The optional metrics a router does support, as ", Delay: 5".
fn fmt_opt_metrics(
    f: &mut Formatter<'_>,
    delay: NarrowOptMetric,
    expense: NarrowOptMetric,
    error: NarrowOptMetric,
) -> std::fmt::Result {
    for (name, metric) in [("Delay", delay), ("Expense", expense), ("Error", error)] {
        if let Some(value) = metric.value() {
            write!(f, ", {}: {}", name, value)?;
        }
    }
    Ok(())
}

/// IS Reachability TLV (type 2, ISO 10589): the router's neighbours,
/// each with a six-bit metric. A pseudonode's LSP lists the routers on
/// its LAN the same way.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IsisTlvIsReach {
    /// The Virtual Flag octet, non-zero on a virtual link that repairs a
    /// partitioned area. Kept as received.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub virtual_flag: u8,
    pub entries: Vec<IsisTlvIsReachEntry>,
}

impl IsisTlvIsReach {
    /// The most entries one TLV holds: the Virtual Flag takes one of the
    /// 255 octets a TLV's length reaches, and 254 / 11 = 23. `len` and
    /// `emit` stop here together; a builder with more neighbours puts
    /// them in several TLVs.
    pub const MAX_ENTRIES: usize = (u8::MAX as usize - 1) / IS_ENTRY_LEN;

    /// The value's length for every entry held, past what one TLV can
    /// carry. The fragment packer measures a TLV it has yet to split
    /// with this.
    pub fn value_wire_len(&self) -> usize {
        1 + self.entries.len() * IS_ENTRY_LEN
    }
}

impl ParseBe<IsisTlvIsReach> for IsisTlvIsReach {
    /// `input` is the TLV's whole value, and all of it is taken.
    fn parse_be(input: &[u8]) -> IResult<&[u8], Self> {
        let Some((virtual_flag, body)) = input.split_first() else {
            return Err(bad_length(input));
        };
        let (chunks, rest) = body.as_chunks::<IS_ENTRY_LEN>();
        if !rest.is_empty() {
            return Err(bad_length(input));
        }
        let entries = chunks.iter().map(IsisTlvIsReachEntry::from_wire).collect();
        let tlv = Self {
            virtual_flag: *virtual_flag,
            entries,
        };
        Ok((&input[input.len()..], tlv))
    }
}

impl TlvEmitter for IsisTlvIsReach {
    fn typ(&self) -> u8 {
        IsisTlvType::IsReach.into()
    }

    fn len(&self) -> u8 {
        (1 + self.entries.len().min(Self::MAX_ENTRIES) * IS_ENTRY_LEN) as u8
    }

    fn emit(&self, buf: &mut BytesMut) {
        buf.put_u8(self.virtual_flag);
        for entry in self.entries.iter().take(Self::MAX_ENTRIES) {
            entry.emit(buf);
        }
    }
}

impl From<IsisTlvIsReach> for IsisTlv {
    fn from(tlv: IsisTlvIsReach) -> Self {
        IsisTlv::IsReach(tlv)
    }
}

impl Display for IsisTlvIsReach {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "  IS Reachability")?;
        if self.virtual_flag != 0 {
            write!(f, " (Virtual)")?;
        }
        write!(f, ":")?;
        for entry in self.entries.iter() {
            write!(f, "\n{}", entry)?;
        }
        Ok(())
    }
}

/// One neighbour of an IS Reachability TLV.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IsisTlvIsReachEntry {
    pub neighbor_id: IsisNeighborId,
    /// The default metric, 0 to [`NARROW_METRIC_MAX`].
    pub metric: u8,
    /// I/E, bit 7 of the default metric octet: the metric is of the
    /// external type. A neighbour's is internal.
    #[serde(default, skip_serializing_if = "is_false")]
    pub external: bool,
    /// Bit 8 of the default metric octet, which is reserved. Kept as
    /// received.
    #[serde(default, skip_serializing_if = "is_false")]
    pub resvd: bool,
    #[serde(default, skip_serializing_if = "NarrowOptMetric::is_plain")]
    pub delay: NarrowOptMetric,
    #[serde(default, skip_serializing_if = "NarrowOptMetric::is_plain")]
    pub expense: NarrowOptMetric,
    #[serde(default, skip_serializing_if = "NarrowOptMetric::is_plain")]
    pub error: NarrowOptMetric,
}

impl IsisTlvIsReachEntry {
    /// A neighbour at `metric`, as a router that has only the default
    /// metric advertises it. A metric above [`NARROW_METRIC_MAX`] becomes
    /// that maximum.
    pub fn new(neighbor_id: IsisNeighborId, metric: u8) -> Self {
        Self {
            neighbor_id,
            metric: metric.min(NARROW_METRIC_MAX),
            external: false,
            resvd: false,
            delay: NarrowOptMetric::UNSUPPORTED,
            expense: NarrowOptMetric::UNSUPPORTED,
            error: NarrowOptMetric::UNSUPPORTED,
        }
    }

    fn from_wire(octets: &[u8; IS_ENTRY_LEN]) -> Self {
        let [default_metric, delay, expense, error, id @ ..] = *octets;
        Self {
            neighbor_id: IsisNeighborId { id },
            metric: default_metric & METRIC_BITS,
            external: default_metric & BIT7 != 0,
            resvd: default_metric & BIT8 != 0,
            delay: NarrowOptMetric(delay),
            expense: NarrowOptMetric(expense),
            error: NarrowOptMetric(error),
        }
    }

    fn emit(&self, buf: &mut BytesMut) {
        buf.put_u8(default_metric_octet(self.metric, self.external, self.resvd));
        buf.put_u8(self.delay.0);
        buf.put_u8(self.expense.0);
        buf.put_u8(self.error.0);
        buf.put(&self.neighbor_id.id[..]);
    }
}

impl Display for IsisTlvIsReachEntry {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "   Neighbor ID: {}, Metric: {}",
            self.neighbor_id, self.metric
        )?;
        if self.external {
            write!(f, ", External Metric")?;
        }
        fmt_opt_metrics(f, self.delay, self.expense, self.error)
    }
}

/// The value of the two old-style IPv4 reachability TLVs, which differ
/// in their code alone: a list of address and mask pairs, each with a
/// six-bit metric. `CODE` is the TLV's type.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IsisTlvIpReach<const CODE: u8> {
    pub entries: Vec<IsisTlvIpReachEntry>,
}

/// IP Internal Reachability TLV (type 128, RFC 1195): the prefixes of
/// the routing domain a router reaches on its own interfaces.
pub type IsisTlvIpIntReach = IsisTlvIpReach<128>;

/// IP External Reachability TLV (type 130, RFC 1195): the prefixes a
/// router brought into the routing domain from outside it.
pub type IsisTlvIpExtReach = IsisTlvIpReach<130>;

impl<const CODE: u8> IsisTlvIpReach<CODE> {
    /// The most entries one TLV holds: 255 / 12 = 21. `len` and `emit`
    /// stop here together; a builder with more prefixes puts them in
    /// several TLVs.
    pub const MAX_ENTRIES: usize = u8::MAX as usize / IP_ENTRY_LEN;

    /// The value's length for every entry held, past what one TLV can
    /// carry. The fragment packer measures a TLV it has yet to split
    /// with this.
    pub fn value_wire_len(&self) -> usize {
        self.entries.len() * IP_ENTRY_LEN
    }
}

impl<const CODE: u8> ParseBe<IsisTlvIpReach<CODE>> for IsisTlvIpReach<CODE> {
    /// `input` is the TLV's whole value, and all of it is taken.
    fn parse_be(input: &[u8]) -> IResult<&[u8], Self> {
        let (chunks, rest) = input.as_chunks::<IP_ENTRY_LEN>();
        if !rest.is_empty() {
            return Err(bad_length(input));
        }
        let entries = chunks.iter().map(IsisTlvIpReachEntry::from_wire).collect();
        Ok((&input[input.len()..], Self { entries }))
    }
}

impl<const CODE: u8> TlvEmitter for IsisTlvIpReach<CODE> {
    fn typ(&self) -> u8 {
        CODE
    }

    fn len(&self) -> u8 {
        (self.entries.len().min(Self::MAX_ENTRIES) * IP_ENTRY_LEN) as u8
    }

    fn emit(&self, buf: &mut BytesMut) {
        for entry in self.entries.iter().take(Self::MAX_ENTRIES) {
            entry.emit(buf);
        }
    }
}

impl From<IsisTlvIpIntReach> for IsisTlv {
    fn from(tlv: IsisTlvIpIntReach) -> Self {
        IsisTlv::IpIntReach(tlv)
    }
}

impl From<IsisTlvIpExtReach> for IsisTlv {
    fn from(tlv: IsisTlvIpExtReach) -> Self {
        IsisTlv::IpExtReach(tlv)
    }
}

impl<const CODE: u8> Display for IsisTlvIpReach<CODE> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let name = if CODE == u8::from(IsisTlvType::IpExtReach) {
            "IP External Reachability"
        } else {
            "IP Internal Reachability"
        };
        for (pos, entry) in self.entries.iter().enumerate() {
            if pos != 0 {
                writeln!(f)?;
            }
            write!(f, "  {}: {}", name, entry)?;
        }
        Ok(())
    }
}

/// One prefix of an IP Internal or IP External Reachability TLV.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IsisTlvIpReachEntry {
    /// The default metric, 0 to [`NARROW_METRIC_MAX`].
    pub metric: u8,
    /// I/E, bit 7 of the default metric octet: the metric is of the
    /// external type, which no internal metric compares with. A route
    /// with one is used only when there is none with an internal metric
    /// (RFC 5302 section 3.2).
    #[serde(default, skip_serializing_if = "is_false")]
    pub external: bool,
    /// Up/down, bit 8 of the default metric octet (RFC 5302 section 2):
    /// the prefix was passed down from level 2 into level 1 and is not
    /// to go back up.
    #[serde(default, skip_serializing_if = "is_false")]
    pub down: bool,
    #[serde(default, skip_serializing_if = "NarrowOptMetric::is_plain")]
    pub delay: NarrowOptMetric,
    #[serde(default, skip_serializing_if = "NarrowOptMetric::is_plain")]
    pub expense: NarrowOptMetric,
    #[serde(default, skip_serializing_if = "NarrowOptMetric::is_plain")]
    pub error: NarrowOptMetric,
    /// The address, as received: its host bits may be set.
    pub addr: Ipv4Addr,
    /// The subnet mask, as received: it may be one no prefix length
    /// stands for. [`IsisTlvIpReachEntry::prefix`] reads the two.
    pub mask: Ipv4Addr,
}

impl IsisTlvIpReachEntry {
    /// `prefix` at `metric`, as a router that has only the default
    /// metric advertises it. A metric above [`NARROW_METRIC_MAX`] becomes
    /// that maximum.
    pub fn new(prefix: Ipv4Net, metric: u8) -> Self {
        Self {
            metric: metric.min(NARROW_METRIC_MAX),
            external: false,
            down: false,
            delay: NarrowOptMetric::UNSUPPORTED,
            expense: NarrowOptMetric::UNSUPPORTED,
            error: NarrowOptMetric::UNSUPPORTED,
            addr: prefix.network(),
            mask: prefix.netmask(),
        }
    }

    /// The prefix the address and mask stand for, host bits cleared.
    /// `None` when the mask's one bits are not all at its head: such an
    /// entry is no prefix, and nothing can be routed by it.
    pub fn prefix(&self) -> Option<Ipv4Net> {
        let len = ipnet::ipv4_mask_to_prefix(self.mask).ok()?;
        Ipv4Net::new(self.addr, len).ok().map(|net| net.trunc())
    }

    fn from_wire(octets: &[u8; IP_ENTRY_LEN]) -> Self {
        let [
            default_metric,
            delay,
            expense,
            error,
            a0,
            a1,
            a2,
            a3,
            m0,
            m1,
            m2,
            m3,
        ] = *octets;
        Self {
            metric: default_metric & METRIC_BITS,
            external: default_metric & BIT7 != 0,
            down: default_metric & BIT8 != 0,
            delay: NarrowOptMetric(delay),
            expense: NarrowOptMetric(expense),
            error: NarrowOptMetric(error),
            addr: Ipv4Addr::new(a0, a1, a2, a3),
            mask: Ipv4Addr::new(m0, m1, m2, m3),
        }
    }

    fn emit(&self, buf: &mut BytesMut) {
        buf.put_u8(default_metric_octet(self.metric, self.external, self.down));
        buf.put_u8(self.delay.0);
        buf.put_u8(self.expense.0);
        buf.put_u8(self.error.0);
        buf.put(&self.addr.octets()[..]);
        buf.put(&self.mask.octets()[..]);
    }
}

impl Display for IsisTlvIpReachEntry {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self.prefix() {
            Some(prefix) => write!(f, "{}", prefix)?,
            None => write!(f, "{} mask {}", self.addr, self.mask)?,
        }
        write!(f, " (Metric: {}", self.metric)?;
        if self.external {
            write!(f, ", External Metric")?;
        }
        if self.down {
            write!(f, ", Down")?;
        }
        fmt_opt_metrics(f, self.delay, self.expense, self.error)?;
        write!(f, ")")
    }
}
