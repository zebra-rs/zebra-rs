//! A BGP message carried inside a BMP message.

use bytes::{BufMut, Bytes, BytesMut};

use crate::error::ParseError;

/// Size of the BGP message header: Marker (16), Length (2), Type (1).
pub const BGP_HEADER_LEN: usize = 19;

/// One whole BGP message — header included — as it goes on a BGP session.
///
/// BMP embeds BGP messages without a length of their own: the two OPENs of a
/// Peer Up sit back to back, and the UPDATE of a Route Monitoring message
/// simply runs to the end. What delimits them is the BGP header's own Length
/// field, so that field is all this type looks at, together with the Marker
/// (a misplaced offset shows up there first). The body stays opaque: decoding
/// an UPDATE takes the capabilities both OPENs of the session's Peer Up
/// negotiated, which is the reader's business, not the framing's.
///
/// A value of this type is always exactly one well-framed message, checked
/// when it is built, which is what lets [`crate::BmpMessage::emit`] be
/// infallible.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BgpPdu(Bytes);

impl BgpPdu {
    /// BGP message types (RFC 4271 §4.1, RFC 2918).
    pub const OPEN: u8 = 1;
    pub const UPDATE: u8 = 2;
    pub const NOTIFICATION: u8 = 3;
    pub const KEEPALIVE: u8 = 4;
    pub const ROUTE_REFRESH: u8 = 5;

    /// Wrap `bytes`, which must be exactly one BGP message.
    pub fn new(bytes: impl Into<Bytes>) -> Result<Self, ParseError> {
        let bytes = bytes.into();
        let declared = Self::declared_len(&bytes)?;
        if declared != bytes.len() {
            return Err(ParseError::TrailingBytes {
                what: "BGP message",
                extra: bytes.len() - declared,
            });
        }
        Ok(Self(bytes))
    }

    /// The message's Type field.
    pub fn typ(&self) -> u8 {
        self.0[BGP_HEADER_LEN - 1]
    }

    /// The whole message, header included.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The message without its 19-octet header.
    pub fn body(&self) -> &[u8] {
        &self.0[BGP_HEADER_LEN..]
    }

    /// The Length field of the BGP message at the front of `input`, once the
    /// header is known to be sound and the message to fit in `input`.
    fn declared_len(input: &[u8]) -> Result<usize, ParseError> {
        if input.len() < BGP_HEADER_LEN {
            return Err(ParseError::Truncated {
                what: "BGP message header",
                need: BGP_HEADER_LEN,
                got: input.len(),
            });
        }
        if input[..16].iter().any(|b| *b != 0xff) {
            return Err(ParseError::BadBgpMarker);
        }
        let declared = u16::from_be_bytes([input[16], input[17]]) as usize;
        if declared < BGP_HEADER_LEN || declared > input.len() {
            return Err(ParseError::BadBgpLength {
                declared,
                got: input.len(),
            });
        }
        Ok(declared)
    }

    /// Split the BGP message at the front of `input` off it.
    pub(crate) fn take(input: &[u8]) -> Result<(Self, &[u8]), ParseError> {
        let declared = Self::declared_len(input)?;
        let (pdu, rest) = input.split_at(declared);
        Ok((Self(Bytes::copy_from_slice(pdu)), rest))
    }

    pub(crate) fn emit(&self, buf: &mut BytesMut) {
        buf.put_slice(&self.0);
    }
}
