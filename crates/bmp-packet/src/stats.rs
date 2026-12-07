//! The statistics of a Statistics Report (RFC 7854 §4.8, RFC 8671 §6.2).

use bytes::{BufMut, BytesMut};

use crate::error::ParseError;
use crate::tlv::{emit_tlv, take_tlv};

/// One statistic. Counters are 32 bits and only ever grow (wrapping); gauges
/// are 64 bits and go both ways. The per-family gauges name the family by its
/// AFI and SAFI numbers.
///
/// Every statistic is optional: a router reports the ones it keeps. A reader
/// must skip types it does not know and values of a size it does not expect,
/// so both decode as [`Stat::Unknown`] rather than as an error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stat {
    /// 0 — prefixes rejected by inbound policy.
    RejectedPrefixes(u32),
    /// 1 — duplicate prefix advertisements.
    DuplicateAdvertisements(u32),
    /// 2 — duplicate withdraws.
    DuplicateWithdraws(u32),
    /// 3 — updates invalidated by a CLUSTER_LIST loop.
    ClusterListLoops(u32),
    /// 4 — updates invalidated by an AS_PATH loop.
    AsPathLoops(u32),
    /// 5 — updates invalidated by ORIGINATOR_ID.
    OriginatorIdLoops(u32),
    /// 6 — updates invalidated by a loop in AS_CONFED_SEQUENCE or
    /// AS_CONFED_SET.
    AsConfedLoops(u32),
    /// 7 — routes in the Adj-RIBs-In.
    AdjRibIn(u64),
    /// 8 — routes in the Loc-RIB.
    LocRib(u64),
    /// 9 — routes in the Adj-RIB-In of one family.
    AdjRibInFamily { afi: u16, safi: u8, routes: u64 },
    /// 10 — routes in the Loc-RIB of one family.
    LocRibFamily { afi: u16, safi: u8, routes: u64 },
    /// 11 — updates subjected to treat-as-withdraw.
    TreatAsWithdrawUpdates(u32),
    /// 12 — prefixes subjected to treat-as-withdraw.
    TreatAsWithdrawPrefixes(u32),
    /// 13 — duplicate update messages received.
    DuplicateUpdates(u32),
    /// 14 — routes in the pre-policy Adj-RIB-Out.
    AdjRibOutPre(u64),
    /// 15 — routes in the post-policy Adj-RIB-Out.
    AdjRibOutPost(u64),
    /// 16 — routes in the pre-policy Adj-RIB-Out of one family.
    AdjRibOutPreFamily { afi: u16, safi: u8, routes: u64 },
    /// 17 — routes in the post-policy Adj-RIB-Out of one family.
    AdjRibOutPostFamily { afi: u16, safi: u8, routes: u64 },
    /// A type this codec has no name for, or a known type whose value has
    /// an unexpected size, kept as received.
    Unknown { typ: u16, value: Vec<u8> },
}

/// The three value layouts.
enum Value {
    Counter(u32),
    Gauge(u64),
    Family { afi: u16, safi: u8, routes: u64 },
}

impl Stat {
    /// The Stat Type on the wire.
    pub fn typ(&self) -> u16 {
        match self {
            Stat::RejectedPrefixes(_) => 0,
            Stat::DuplicateAdvertisements(_) => 1,
            Stat::DuplicateWithdraws(_) => 2,
            Stat::ClusterListLoops(_) => 3,
            Stat::AsPathLoops(_) => 4,
            Stat::OriginatorIdLoops(_) => 5,
            Stat::AsConfedLoops(_) => 6,
            Stat::AdjRibIn(_) => 7,
            Stat::LocRib(_) => 8,
            Stat::AdjRibInFamily { .. } => 9,
            Stat::LocRibFamily { .. } => 10,
            Stat::TreatAsWithdrawUpdates(_) => 11,
            Stat::TreatAsWithdrawPrefixes(_) => 12,
            Stat::DuplicateUpdates(_) => 13,
            Stat::AdjRibOutPre(_) => 14,
            Stat::AdjRibOutPost(_) => 15,
            Stat::AdjRibOutPreFamily { .. } => 16,
            Stat::AdjRibOutPostFamily { .. } => 17,
            Stat::Unknown { typ, .. } => *typ,
        }
    }

    fn value(&self) -> Option<Value> {
        Some(match *self {
            Stat::RejectedPrefixes(v)
            | Stat::DuplicateAdvertisements(v)
            | Stat::DuplicateWithdraws(v)
            | Stat::ClusterListLoops(v)
            | Stat::AsPathLoops(v)
            | Stat::OriginatorIdLoops(v)
            | Stat::AsConfedLoops(v)
            | Stat::TreatAsWithdrawUpdates(v)
            | Stat::TreatAsWithdrawPrefixes(v)
            | Stat::DuplicateUpdates(v) => Value::Counter(v),
            Stat::AdjRibIn(v)
            | Stat::LocRib(v)
            | Stat::AdjRibOutPre(v)
            | Stat::AdjRibOutPost(v) => Value::Gauge(v),
            Stat::AdjRibInFamily { afi, safi, routes }
            | Stat::LocRibFamily { afi, safi, routes }
            | Stat::AdjRibOutPreFamily { afi, safi, routes }
            | Stat::AdjRibOutPostFamily { afi, safi, routes } => {
                Value::Family { afi, safi, routes }
            }
            Stat::Unknown { .. } => return None,
        })
    }

    fn decode(typ: u16, value: &[u8]) -> Self {
        let unknown = || Stat::Unknown {
            typ,
            value: value.to_vec(),
        };
        let counter = |make: fn(u32) -> Stat| match <[u8; 4]>::try_from(value) {
            Ok(v) => make(u32::from_be_bytes(v)),
            Err(_) => unknown(),
        };
        let gauge = |make: fn(u64) -> Stat| match <[u8; 8]>::try_from(value) {
            Ok(v) => make(u64::from_be_bytes(v)),
            Err(_) => unknown(),
        };
        let family = |make: fn(u16, u8, u64) -> Stat| match <[u8; 11]>::try_from(value) {
            Ok(v) => make(
                u16::from_be_bytes([v[0], v[1]]),
                v[2],
                u64::from_be_bytes(v[3..11].try_into().unwrap()),
            ),
            Err(_) => unknown(),
        };
        match typ {
            0 => counter(Stat::RejectedPrefixes),
            1 => counter(Stat::DuplicateAdvertisements),
            2 => counter(Stat::DuplicateWithdraws),
            3 => counter(Stat::ClusterListLoops),
            4 => counter(Stat::AsPathLoops),
            5 => counter(Stat::OriginatorIdLoops),
            6 => counter(Stat::AsConfedLoops),
            7 => gauge(Stat::AdjRibIn),
            8 => gauge(Stat::LocRib),
            9 => family(|afi, safi, routes| Stat::AdjRibInFamily { afi, safi, routes }),
            10 => family(|afi, safi, routes| Stat::LocRibFamily { afi, safi, routes }),
            11 => counter(Stat::TreatAsWithdrawUpdates),
            12 => counter(Stat::TreatAsWithdrawPrefixes),
            13 => counter(Stat::DuplicateUpdates),
            14 => gauge(Stat::AdjRibOutPre),
            15 => gauge(Stat::AdjRibOutPost),
            16 => family(|afi, safi, routes| Stat::AdjRibOutPreFamily { afi, safi, routes }),
            17 => family(|afi, safi, routes| Stat::AdjRibOutPostFamily { afi, safi, routes }),
            _ => unknown(),
        }
    }

    fn emit(&self, buf: &mut BytesMut) {
        let typ = self.typ();
        match self.value() {
            Some(Value::Counter(v)) => emit_tlv(buf, typ, &v.to_be_bytes()),
            Some(Value::Gauge(v)) => emit_tlv(buf, typ, &v.to_be_bytes()),
            Some(Value::Family { afi, safi, routes }) => {
                buf.put_u16(typ);
                buf.put_u16(11);
                buf.put_u16(afi);
                buf.put_u8(safi);
                buf.put_u64(routes);
            }
            None => {
                if let Stat::Unknown { value, .. } = self {
                    emit_tlv(buf, typ, value);
                }
            }
        }
    }

    /// The body of a Statistics Report after its per-peer header: a 4-octet
    /// Stats Count, then that many statistics.
    pub(crate) fn parse_list(input: &[u8]) -> Result<Vec<Self>, ParseError> {
        const WHAT: &str = "statistic";
        if input.len() < 4 {
            return Err(ParseError::Truncated {
                what: "Stats Count",
                need: 4,
                got: input.len(),
            });
        }
        let count = u32::from_be_bytes(input[..4].try_into().unwrap());
        let mut input = &input[4..];
        // The count comes off the wire: it bounds the loop, never an
        // allocation.
        let mut out = Vec::new();
        for _ in 0..count {
            let (typ, value, rest) = take_tlv(input, WHAT)?;
            out.push(Self::decode(typ, value));
            input = rest;
        }
        if !input.is_empty() {
            return Err(ParseError::TrailingBytes {
                what: "the last statistic",
                extra: input.len(),
            });
        }
        Ok(out)
    }

    pub(crate) fn emit_list(stats: &[Self], buf: &mut BytesMut) {
        buf.put_u32(stats.len() as u32);
        for stat in stats {
            stat.emit(buf);
        }
    }
}
