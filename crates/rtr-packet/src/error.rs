//! Error codes (RFC 8210 §12, 8210bis §12) and parse errors.

use std::fmt;

use crate::pdu::{Header, Version};

/// Error code of an Error Report PDU (RFC 6810 §10, RFC 8210 §12,
/// draft-ietf-sidrops-8210bis-31 §12).
///
/// Codes 0–7 exist in every protocol version; code 8 was added by
/// version 1 and codes 9–13 by version 2. A party sends only the codes
/// of the session's version ([`Self::in_version`]).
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
    /// The Protocol Version differs from the negotiated one (not in
    /// version 0).
    UnexpectedVersion = 8,
    /// The Provider ASes of an ASPA PDU are not a list the protocol
    /// allows (version 2).
    AspaProviderList = 9,
    /// The transport stalled or failed (version 2).
    TransportFailure = 10,
    /// A payload PDU is not where the mandatory order puts it
    /// (version 2).
    OrderingError = 11,
    /// The cache is about to restart and means to be back before the
    /// Expire interval is over: what was learned from it stays
    /// (version 2).
    CacheRestart = 12,
    /// The cache is shut down on purpose and what was learned from it is
    /// to be dropped (version 2).
    CacheShutdown = 13,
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
            9 => Self::AspaProviderList,
            10 => Self::TransportFailure,
            11 => Self::OrderingError,
            12 => Self::CacheRestart,
            13 => Self::CacheShutdown,
            _ => return None,
        })
    }

    /// The wire value.
    pub fn as_u16(self) -> u16 {
        self as u16
    }

    /// Whether the code exists in `version`. A party sends no other
    /// (8210bis §12), and an Error Report with another is an invalid
    /// one: the session is dropped without an answer.
    pub fn in_version(self, version: Version) -> bool {
        match self.as_u16() {
            0..=7 => true,
            8 => version >= Version::V1,
            _ => version >= Version::V2,
        }
    }

    /// Whether the error is fatal in a session of `version`: the session
    /// is dropped and the router flushes what it learned from the cache.
    ///
    /// Versions 0 and 1 mark every code fatal except No Data Available
    /// (RFC 6810 §10, RFC 8210 §12). Version 2 takes Unsupported
    /// Protocol Version out as well, "a session is not [re-]established,
    /// but data previously learned need not be flushed", and adds Cache
    /// Restart as a code that is not fatal (8210bis §12).
    pub fn is_fatal(self, version: Version) -> bool {
        match self {
            Self::NoDataAvailable => false,
            Self::UnsupportedVersion | Self::CacheRestart => version < Version::V2,
            _ => true,
        }
    }

    /// The name RFC 8210 §12 and 8210bis §12 give the code.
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
            Self::AspaProviderList => "ASPA Provider List Error",
            Self::TransportFailure => "Transport Failure",
            Self::OrderingError => "Ordering Error",
            Self::CacheRestart => "Cache Restart",
            Self::CacheShutdown => "Cache Shutdown",
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// What is wrong with an ASPA PDU (8210bis §5.12).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AspaError {
    /// What follows the Customer AS is not a whole number of 32-bit AS
    /// numbers.
    RaggedLength,
    /// An announcement with no Provider AS: "the PDU MUST contain at
    /// least one".
    NoProvider,
    /// `asn` comes after a larger one: the list is not "in increasing
    /// numerical order".
    Unordered { asn: u32 },
    /// `asn` is in the list twice.
    Duplicate { asn: u32 },
    /// AS 0 "alongside other Provider ASNs". By itself it is the
    /// statement that the customer has no provider.
    AsZeroAmongOthers,
}

impl AspaError {
    /// The Error Report code for it. A fault of an announcement's list
    /// is ASPA Provider List Error, the code 8210bis §5.12 names for its
    /// four rules; a length that is not a list at all is Corrupt Data.
    pub fn error_code(self) -> ErrorCode {
        match self {
            Self::RaggedLength => ErrorCode::CorruptData,
            Self::NoProvider
            | Self::Unordered { .. }
            | Self::Duplicate { .. }
            | Self::AsZeroAmongOthers => ErrorCode::AspaProviderList,
        }
    }
}

impl fmt::Display for AspaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RaggedLength => {
                f.write_str("the provider list is not a whole number of AS numbers")
            }
            Self::NoProvider => f.write_str("an announcement with no provider AS"),
            Self::Unordered { asn } => {
                write!(f, "provider AS {asn} is out of increasing order")
            }
            Self::Duplicate { asn } => write!(f, "provider AS {asn} is listed twice"),
            Self::AsZeroAmongOthers => f.write_str("AS 0 is listed beside other provider ASes"),
        }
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
    /// An ASPA PDU whose provider list breaks a rule of 8210bis §5.12.
    BadAspa { header: Header, error: AspaError },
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
            | Self::BadErrorReport { header }
            | Self::BadAspa { header, .. } => Some(*header),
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
            Self::BadAspa { error, .. } => error.error_code(),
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
            Self::BadAspa { header, error } => write!(f, "{error} ({header})"),
        }
    }
}

impl std::error::Error for ParseError {}
