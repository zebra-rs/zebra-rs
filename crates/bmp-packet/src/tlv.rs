//! Information TLVs: the `Type (2) | Length (2) | Value` items that make up
//! the Initiation and Termination messages and trail Peer Up and Peer Down.
//!
//! The four messages share the TLV shape but not the type numbers: each has
//! its own registry (RFC 9736 split Peer Up's off Initiation's), so each gets
//! its own enum here and a type number is only ever read in the namespace of
//! the message it came in.
//!
//! Text values are UTF-8 on the wire. A value that is not valid UTF-8 is
//! decoded with replacement characters rather than refused: one odd sysDescr
//! must not cost a reader the whole session.

use bytes::{BufMut, BytesMut};

use crate::error::ParseError;

/// Size of a TLV header: Information Type (2) + Information Length (2).
pub const TLV_HEADER_LEN: usize = 4;

/// Split one `type | length | value` item off the front of `input`. Statistics
/// have the same shape, so `what` names the item for the error.
pub(crate) fn take_tlv<'a>(
    input: &'a [u8],
    what: &'static str,
) -> Result<(u16, &'a [u8], &'a [u8]), ParseError> {
    if input.len() < TLV_HEADER_LEN {
        return Err(ParseError::TlvHeaderTruncated {
            what,
            got: input.len(),
        });
    }
    let typ = u16::from_be_bytes([input[0], input[1]]);
    let len = u16::from_be_bytes([input[2], input[3]]) as usize;
    let body = &input[TLV_HEADER_LEN..];
    if body.len() < len {
        return Err(ParseError::TlvTruncated {
            what,
            typ,
            declared: len,
            got: body.len(),
        });
    }
    let (value, rest) = body.split_at(len);
    Ok((typ, value, rest))
}

/// Write one item. The Length field is 16 bits, so a longer value is cut to
/// what it can describe; nothing a router says about itself comes near that.
pub(crate) fn emit_tlv(buf: &mut BytesMut, typ: u16, value: &[u8]) {
    let value = &value[..value.len().min(u16::MAX as usize)];
    buf.put_u16(typ);
    buf.put_u16(value.len() as u16);
    buf.put_slice(value);
}

/// Write a text item, cut — if it has to be — between two characters.
fn emit_text(buf: &mut BytesMut, typ: u16, text: &str) {
    let mut end = text.len().min(u16::MAX as usize);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    emit_tlv(buf, typ, &text.as_bytes()[..end]);
}

fn text(value: &[u8]) -> String {
    String::from_utf8_lossy(value).into_owned()
}

/// One TLV namespace.
pub(crate) trait Tlv: Sized {
    /// Names the namespace in errors.
    const WHAT: &'static str;
    fn decode(typ: u16, value: &[u8]) -> Result<Self, ParseError>;
    fn emit(&self, buf: &mut BytesMut);
}

/// Read TLVs until `input` is used up.
pub(crate) fn parse_list<T: Tlv>(mut input: &[u8]) -> Result<Vec<T>, ParseError> {
    let mut out = Vec::new();
    while !input.is_empty() {
        let (typ, value, rest) = take_tlv(input, T::WHAT)?;
        out.push(T::decode(typ, value)?);
        input = rest;
    }
    Ok(out)
}

pub(crate) fn emit_list<T: Tlv>(tlvs: &[T], buf: &mut BytesMut) {
    for tlv in tlvs {
        tlv.emit(buf);
    }
}

/// A TLV of the Initiation message (RFC 7854 §4.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InitiationTlv {
    /// 0 — free-form text.
    String(String),
    /// 1 — the router's sysDescr (RFC 1213).
    SysDescr(String),
    /// 2 — the router's sysName (RFC 1213).
    SysName(String),
    /// A type this codec has no name for, kept as received.
    Unknown { typ: u16, value: Vec<u8> },
}

impl Tlv for InitiationTlv {
    const WHAT: &'static str = "Initiation TLV";

    fn decode(typ: u16, value: &[u8]) -> Result<Self, ParseError> {
        Ok(match typ {
            0 => Self::String(text(value)),
            1 => Self::SysDescr(text(value)),
            2 => Self::SysName(text(value)),
            typ => Self::Unknown {
                typ,
                value: value.to_vec(),
            },
        })
    }

    fn emit(&self, buf: &mut BytesMut) {
        match self {
            Self::String(s) => emit_text(buf, 0, s),
            Self::SysDescr(s) => emit_text(buf, 1, s),
            Self::SysName(s) => emit_text(buf, 2, s),
            Self::Unknown { typ, value } => emit_tlv(buf, *typ, value),
        }
    }
}

/// Why a router ends a BMP session (RFC 7854 §4.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminationReason {
    /// 0 — closed by the administrator; the router may connect again.
    AdminClosed,
    /// 1 — no reason given.
    Unspecified,
    /// 2 — the router ran out of resources for the session.
    OutOfResources,
    /// 3 — the router found it has another session to the same station.
    RedundantConnection,
    /// 4 — closed by the administrator, and the router will not connect
    /// again.
    PermanentlyAdminClosed,
    /// A code this codec has no name for.
    Unknown(u16),
}

impl From<u16> for TerminationReason {
    fn from(v: u16) -> Self {
        match v {
            0 => Self::AdminClosed,
            1 => Self::Unspecified,
            2 => Self::OutOfResources,
            3 => Self::RedundantConnection,
            4 => Self::PermanentlyAdminClosed,
            v => Self::Unknown(v),
        }
    }
}

impl From<TerminationReason> for u16 {
    fn from(r: TerminationReason) -> u16 {
        match r {
            TerminationReason::AdminClosed => 0,
            TerminationReason::Unspecified => 1,
            TerminationReason::OutOfResources => 2,
            TerminationReason::RedundantConnection => 3,
            TerminationReason::PermanentlyAdminClosed => 4,
            TerminationReason::Unknown(v) => v,
        }
    }
}

/// A TLV of the Termination message (RFC 7854 §4.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TerminationTlv {
    /// 0 — free-form text.
    String(String),
    /// 1 — the reason code.
    Reason(TerminationReason),
    /// A type this codec has no name for, kept as received.
    Unknown { typ: u16, value: Vec<u8> },
}

impl Tlv for TerminationTlv {
    const WHAT: &'static str = "Termination TLV";

    fn decode(typ: u16, value: &[u8]) -> Result<Self, ParseError> {
        Ok(match typ {
            0 => Self::String(text(value)),
            1 => {
                let code: [u8; 2] = value.try_into().map_err(|_| ParseError::BadTlvLength {
                    what: Self::WHAT,
                    typ,
                    len: value.len(),
                })?;
                Self::Reason(u16::from_be_bytes(code).into())
            }
            typ => Self::Unknown {
                typ,
                value: value.to_vec(),
            },
        })
    }

    fn emit(&self, buf: &mut BytesMut) {
        match self {
            Self::String(s) => emit_text(buf, 0, s),
            Self::Reason(r) => emit_tlv(buf, 1, &u16::from(*r).to_be_bytes()),
            Self::Unknown { typ, value } => emit_tlv(buf, *typ, value),
        }
    }
}

/// A TLV at the end of a Peer Up message (RFC 9736 §3.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerUpTlv {
    /// 0 — free-form text.
    String(String),
    /// 3 — the name of the VRF or table the peer or Loc-RIB belongs to
    /// (RFC 9069 §5.2.1); `global` for the default Loc-RIB instance. 1 to
    /// 255 octets, which is the sender's to respect.
    VrfTableName(String),
    /// 4 — a free-form label the administrator gave the peer
    /// (RFC 8671 §6.3.1).
    AdminLabel(String),
    /// A type this codec has no name for, kept as received.
    Unknown { typ: u16, value: Vec<u8> },
}

impl Tlv for PeerUpTlv {
    const WHAT: &'static str = "Peer Up TLV";

    fn decode(typ: u16, value: &[u8]) -> Result<Self, ParseError> {
        Ok(match typ {
            0 => Self::String(text(value)),
            3 => Self::VrfTableName(text(value)),
            4 => Self::AdminLabel(text(value)),
            typ => Self::Unknown {
                typ,
                value: value.to_vec(),
            },
        })
    }

    fn emit(&self, buf: &mut BytesMut) {
        match self {
            Self::String(s) => emit_text(buf, 0, s),
            Self::VrfTableName(s) => emit_text(buf, 3, s),
            Self::AdminLabel(s) => emit_text(buf, 4, s),
            Self::Unknown { typ, value } => emit_tlv(buf, *typ, value),
        }
    }
}

/// A TLV of a Peer Down message with reason 6 (RFC 9069 §5.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerDownTlv {
    /// 3 — the name of the VRF or table, as it was in the Peer Up.
    VrfTableName(String),
    /// A type this codec has no name for, kept as received.
    Unknown { typ: u16, value: Vec<u8> },
}

impl Tlv for PeerDownTlv {
    const WHAT: &'static str = "Peer Down TLV";

    fn decode(typ: u16, value: &[u8]) -> Result<Self, ParseError> {
        Ok(match typ {
            3 => Self::VrfTableName(text(value)),
            typ => Self::Unknown {
                typ,
                value: value.to_vec(),
            },
        })
    }

    fn emit(&self, buf: &mut BytesMut) {
        match self {
            Self::VrfTableName(s) => emit_text(buf, 3, s),
            Self::Unknown { typ, value } => emit_tlv(buf, *typ, value),
        }
    }
}
