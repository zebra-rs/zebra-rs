//! Errors surfaced while parsing BMP.

use std::fmt;

/// Why a byte string is not a BMP message. The codec never logs; what to do
/// with a session whose stream stopped making sense is the caller's call.
///
/// [`ParseError::Incomplete`] is the one variant a stream reader does not
/// treat as a failure: it means "read more bytes and try again".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    /// The buffer ends before the message does: it holds fewer octets than
    /// the common header, or fewer than the header's Message Length.
    Incomplete { need: usize, got: usize },
    /// The Version field is not 3.
    BadVersion { version: u8 },
    /// The Message Length is smaller than the common header it sits in.
    BadMessageLength { declared: usize },
    /// A fixed-size part of a message runs past the end of the message.
    Truncated {
        what: &'static str,
        need: usize,
        got: usize,
    },
    /// Octets remain, but too few for the 4-octet header of a TLV or stat.
    TlvHeaderTruncated { what: &'static str, got: usize },
    /// The Length of a TLV or stat runs past the end of the message.
    TlvTruncated {
        what: &'static str,
        typ: u16,
        declared: usize,
        got: usize,
    },
    /// A TLV whose value has a fixed size carries another Length.
    BadTlvLength {
        what: &'static str,
        typ: u16,
        len: usize,
    },
    /// An embedded BGP message does not start with the all-ones Marker.
    BadBgpMarker,
    /// The Length field of an embedded BGP message is under 19 or runs past
    /// the octets available for it.
    BadBgpLength { declared: usize, got: usize },
    /// Octets remain after the last field of a message.
    TrailingBytes { what: &'static str, extra: usize },
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParseError::Incomplete { need, got } => {
                write!(f, "{got} octets where the message needs {need}")
            }
            ParseError::BadVersion { version } => {
                write!(f, "BMP version {version} is not 3")
            }
            ParseError::BadMessageLength { declared } => write!(
                f,
                "message length {declared} is shorter than the 6-octet common header"
            ),
            ParseError::Truncated { what, need, got } => {
                write!(f, "{what} needs {need} octets but only {got} remain")
            }
            ParseError::TlvHeaderTruncated { what, got } => {
                write!(f, "{got} octets too few for a 4-octet {what} header")
            }
            ParseError::TlvTruncated {
                what,
                typ,
                declared,
                got,
            } => write!(
                f,
                "{what} type {typ} declares {declared} value octets but only {got} remain"
            ),
            ParseError::BadTlvLength { what, typ, len } => {
                write!(f, "{what} type {typ} cannot have length {len}")
            }
            ParseError::BadBgpMarker => {
                write!(f, "embedded BGP message does not start with the marker")
            }
            ParseError::BadBgpLength { declared, got } => write!(
                f,
                "embedded BGP message declares {declared} octets with {got} available"
            ),
            ParseError::TrailingBytes { what, extra } => {
                write!(f, "{extra} octets left over after {what}")
            }
        }
    }
}

impl std::error::Error for ParseError {}
