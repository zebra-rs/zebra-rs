//! Error codes (RFC 8210 §12) and parse errors.

use std::fmt;

use crate::pdu::Header;

/// Error code of an Error Report PDU (RFC 6810 §10, RFC 8210 §12).
///
/// Codes 0–7 exist in both protocol versions; code 8 was added by
/// version 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum ErrorCode {
    /// The received PDU is corrupt in a way no other code describes.
    CorruptData = 0,
    /// The reporting party hit an internal error unrelated to the
    /// protocol.
    InternalError = 1,
    /// The cache has no data to answer a query with at this time. The
    /// only code that is not fatal.
    NoDataAvailable = 2,
    /// The cache considers the router's request invalid.
    InvalidRequest = 3,
    /// The Protocol Version is not known to the receiver.
    UnsupportedVersion = 4,
    /// The PDU Type is not known to the receiver.
    UnsupportedPduType = 5,
    /// A withdrawal names a record the receiver does not hold.
    WithdrawalOfUnknownRecord = 6,
    /// An announcement names a record the receiver already holds.
    DuplicateAnnouncement = 7,
    /// The Protocol Version differs from the negotiated one (version 1
    /// only).
    UnexpectedVersion = 8,
}

impl ErrorCode {
    /// The code for a wire value, or `None` for an unassigned one.
    pub fn from_u16(code: u16) -> Option<Self> {
        Some(match code {
            0 => Self::CorruptData,
            1 => Self::InternalError,
            2 => Self::NoDataAvailable,
            3 => Self::InvalidRequest,
            4 => Self::UnsupportedVersion,
            5 => Self::UnsupportedPduType,
            6 => Self::WithdrawalOfUnknownRecord,
            7 => Self::DuplicateAnnouncement,
            8 => Self::UnexpectedVersion,
            _ => return None,
        })
    }

    /// The wire value.
    pub fn as_u16(self) -> u16 {
        self as u16
    }

    /// Whether the error ends the session. RFC 8210 §12 marks every
    /// code fatal except No Data Available.
    pub fn is_fatal(self) -> bool {
        self != Self::NoDataAvailable
    }

    /// The name RFC 8210 §12 gives the code.
    pub fn name(self) -> &'static str {
        match self {
            Self::CorruptData => "Corrupt Data",
            Self::InternalError => "Internal Error",
            Self::NoDataAvailable => "No Data Available",
            Self::InvalidRequest => "Invalid Request",
            Self::UnsupportedVersion => "Unsupported Protocol Version",
            Self::UnsupportedPduType => "Unsupported PDU Type",
            Self::WithdrawalOfUnknownRecord => "Withdrawal of Unknown Record",
            Self::DuplicateAnnouncement => "Duplicate Announcement Received",
            Self::UnexpectedVersion => "Unexpected Protocol Version",
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Why a PDU could not be parsed.
///
/// Every variant except [`ParseError::Truncated`] carries the 8-octet
/// [`Header`] of the offending PDU, which is what a session needs to
/// answer with an Error Report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    /// [`crate::Packet::parse`] was given fewer octets than the PDU
    /// needs. [`crate::Packet::decode`] never returns this: it reports
    /// an incomplete PDU as `Ok(None)`.
    Truncated { need: usize, got: usize },
    /// [`crate::Packet::parse`] was given octets beyond the end of the
    /// PDU.
    TrailingBytes { header: Header, extra: usize },
    /// The Protocol Version is not one this codec implements.
    UnsupportedVersion { header: Header },
    /// The PDU Type is not defined in the PDU's protocol version.
    UnsupportedPduType { header: Header },
    /// The Length field is not one the PDU type allows: `min == max`
    /// for a fixed-length type.
    BadLength {
        header: Header,
        min: usize,
        max: usize,
    },
    /// A prefix PDU breaks `prefix length <= max length <= bits`, where
    /// `bits` is 32 for IPv4 and 128 for IPv6.
    BadPrefixLength {
        header: Header,
        prefix_len: u8,
        max_len: u8,
        bits: u8,
    },
    /// An Error Report's Length of Encapsulated PDU and Length of Error
    /// Text do not add up to the PDU's Length.
    BadErrorReport { header: Header },
}

impl ParseError {
    /// The header of the offending PDU, when at least eight octets of it
    /// were available.
    pub fn header(&self) -> Option<Header> {
        match self {
            Self::Truncated { .. } => None,
            Self::TrailingBytes { header, .. }
            | Self::UnsupportedVersion { header }
            | Self::UnsupportedPduType { header }
            | Self::BadLength { header, .. }
            | Self::BadPrefixLength { header, .. }
            | Self::BadErrorReport { header } => Some(*header),
        }
    }

    /// The Error Report code that describes this failure to the peer.
    pub fn error_code(&self) -> ErrorCode {
        match self {
            Self::UnsupportedVersion { .. } => ErrorCode::UnsupportedVersion,
            Self::UnsupportedPduType { .. } => ErrorCode::UnsupportedPduType,
            Self::Truncated { .. }
            | Self::TrailingBytes { .. }
            | Self::BadLength { .. }
            | Self::BadPrefixLength { .. }
            | Self::BadErrorReport { .. } => ErrorCode::CorruptData,
        }
    }

    /// Whether an Error Report may be sent in answer. RFC 8210 §5.11
    /// forbids one when the offending PDU is itself an Error Report; the
    /// session is dropped without a report instead.
    pub fn reportable(&self) -> bool {
        !self.header().is_some_and(|h| h.is_error_report())
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated { need, got } => {
                write!(f, "{got} octets where the PDU needs {need}")
            }
            Self::TrailingBytes { header, extra } => {
                write!(f, "{extra} octets after the end of the PDU ({header})")
            }
            Self::UnsupportedVersion { header } => {
                write!(f, "unsupported protocol version ({header})")
            }
            Self::UnsupportedPduType { header } => {
                write!(f, "unsupported PDU type ({header})")
            }
            Self::BadLength { header, min, max } if min == max => {
                write!(f, "length is not {min} ({header})")
            }
            Self::BadLength { header, min, max } => {
                write!(f, "length is outside {min}..={max} ({header})")
            }
            Self::BadPrefixLength {
                header,
                prefix_len,
                max_len,
                bits,
            } => write!(
                f,
                "prefix length {prefix_len} and max length {max_len} break \
                 prefix <= max <= {bits} ({header})"
            ),
            Self::BadErrorReport { header } => {
                write!(
                    f,
                    "inner lengths of the Error Report do not add up ({header})"
                )
            }
        }
    }
}

impl std::error::Error for ParseError {}
