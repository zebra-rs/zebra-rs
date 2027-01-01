use thiserror::Error;

use crate::{AttrType, UpdateError};

#[derive(Error, Debug)]
pub enum BgpParseError {
    #[error("Unsupported OPEN optional parameter type {0}")]
    UnsupportedOpenParameter(u8),

    #[error("Failed to parse BGP attribute {attr_type:?}: {source}")]
    AttributeParseError {
        attr_type: AttrType,
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },

    #[error("Invalid attribute length for {attr_type:?}: expected {expected}, got {actual}")]
    InvalidAttributeLength {
        attr_type: AttrType,
        expected: usize,
        actual: usize,
    },

    #[error("Nom parsing error: {0}")]
    NomError(String),

    #[error("Incomplete data: need {needed} more bytes")]
    IncompleteData { needed: usize },

    #[error("Unknown attribute type: {attr_type}")]
    UnknownAttributeType { attr_type: u8 },

    /// RFC 4271 §6.3: an attribute whose Type Code is unrecognized AND
    /// whose Optional bit is clear (i.e. an unrecognized *well-known*
    /// attribute) is an error. The session must be reset with a
    /// NOTIFICATION (Update Message Error, subcode 2). `attr` carries the
    /// full offending attribute TLV (flags, type, length, value) for the
    /// NOTIFICATION Data field.
    #[error("Unrecognized well-known attribute: type {type_code}")]
    UnrecognizedWellknownAttribute { type_code: u8, attr: Vec<u8> },

    #[error("Header length is smaller than expected: got {actual}, expected {expected}")]
    InvalidHeaderLength { expected: usize, actual: usize },

    /// A path attribute of an UPDATE whose Value does not parse, and whose
    /// RFC 7606 error action is session reset. `attr` carries the full
    /// attribute TLV (flags, type, length, value) for the NOTIFICATION
    /// Data field; `optional` is the attribute's Optional flag.
    #[error("Malformed {attr_type:?} attribute: {source}")]
    MalformedAttribute {
        attr_type: AttrType,
        optional: bool,
        attr: Vec<u8>,
        #[source]
        source: Box<BgpParseError>,
    },
}

impl BgpParseError {
    /// The UPDATE Message Error subcode and Data of the NOTIFICATION that
    /// answers an UPDATE which failed to parse with this error (RFC 4271
    /// §6.3):
    /// - an unrecognized well-known attribute: subcode 2, the attribute;
    /// - an optional attribute in error: Optional Attribute Error, the
    ///   attribute;
    /// - AS_PATH: Malformed AS_PATH, no Data;
    /// - any other well-known attribute: Attribute Length Error, the
    ///   attribute. Those whose parse can fail are fixed-length (ORIGIN,
    ///   NEXT_HOP, LOCAL_PREF, ATOMIC_AGGREGATE), so the length is what
    ///   was wrong;
    /// - anything else (the attribute list's framing, the NLRI):
    ///   Malformed Attribute List, no Data.
    pub fn update_error(&self) -> (UpdateError, Vec<u8>) {
        match self {
            BgpParseError::UnrecognizedWellknownAttribute { attr, .. } => {
                (UpdateError::UnrecognizedWellknownAttribute, attr.clone())
            }
            BgpParseError::MalformedAttribute {
                attr_type,
                optional,
                attr,
                ..
            } => match attr_type {
                _ if *optional => (UpdateError::OptionalAttributeError, attr.clone()),
                AttrType::AsPath => (UpdateError::MalformedAspath, Vec::new()),
                _ => (UpdateError::AttributeLengthError, attr.clone()),
            },
            _ => (UpdateError::MalformedAttributeList, Vec::new()),
        }
    }
}

impl From<nom::Err<nom::error::Error<&[u8]>>> for BgpParseError {
    fn from(err: nom::Err<nom::error::Error<&[u8]>>) -> Self {
        match err {
            nom::Err::Incomplete(needed) => {
                let needed_bytes = match needed {
                    nom::Needed::Unknown => 0,
                    nom::Needed::Size(size) => size.get(),
                };
                BgpParseError::IncompleteData {
                    needed: needed_bytes,
                }
            }
            nom::Err::Error(e) | nom::Err::Failure(e) => {
                BgpParseError::NomError(format!("{:?}: {:?}", e.code, e.input))
            }
        }
    }
}

impl<I> nom::error::ParseError<I> for BgpParseError {
    fn from_error_kind(_input: I, kind: nom::error::ErrorKind) -> Self {
        BgpParseError::NomError(format!("Parse error: {:?}", kind))
    }

    fn append(_input: I, kind: nom::error::ErrorKind, other: Self) -> Self {
        match other {
            BgpParseError::NomError(msg) => BgpParseError::NomError(format!("{}, {:?}", msg, kind)),
            _ => other,
        }
    }
}
