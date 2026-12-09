//! RPKI-to-Router (RTR) protocol codec.
//!
//! Encodes and decodes the PDUs a router exchanges with an RPKI
//! validator cache: protocol version 0 (RFC 6810), version 1 (RFC 8210)
//! and version 2 (draft-ietf-sidrops-8210bis-31). A cache sends
//! Validated ROA Payloads — `(prefix, max-length, origin AS)` — as
//! [`Ipv4Prefix`] / [`Ipv6Prefix`] PDUs; the router uses them for BGP
//! origin validation (RFC 6811). A version 2 cache also sends, per
//! Customer AS, the Provider ASes it has authorised, as [`Aspa`] PDUs,
//! for the verification of the AS_PATH
//! (draft-ietf-sidrops-aspa-verification).
//!
//! Version 2 is an Internet-Draft, in IESG evaluation when this was
//! written. The revision implemented is in `rfc/bgp/`; what a later
//! revision or the RFC changes has to be taken over here.
//!
//! The unit is [`Packet`]: a protocol [`Version`] and one [`Pdu`]. Both
//! directions are implemented, so the crate serves a router (query out,
//! payload in) and a test cache (the reverse) alike.
//!
//! ```
//! use bytes::BytesMut;
//! use rtr_packet::{Packet, Pdu, Version};
//!
//! // Router side: ask for the whole database.
//! let mut out = BytesMut::new();
//! Packet::new(Version::V1, Pdu::ResetQuery).emit(&mut out);
//! assert_eq!(&out[..], &[1, 2, 0, 0, 0, 0, 0, 8]);
//!
//! // Receive side: take complete PDUs off a growing buffer.
//! let mut rx = BytesMut::from(&[1u8, 3, 0x12, 0x34, 0, 0, 0, 8][..]);
//! let packet = Packet::decode(&mut rx).unwrap().unwrap();
//! assert_eq!(packet.pdu, Pdu::CacheResponse { session_id: 0x1234 });
//! assert!(rx.is_empty());
//! ```
//!
//! Scope of this codec:
//!   * all PDU types of versions 0, 1 and 2, including Router Key (type
//!     9, BGPsec), which is decoded structurally and otherwise left to
//!     the caller;
//!   * a version above 2 is reported as
//!     [`ParseError::UnsupportedVersion`];
//!   * no I/O, no timers and no session state.
//!
//! What parsing checks, and what it leaves alone:
//!   * the version, the PDU type (per version) and the Length field are
//!     checked from the 8-octet header alone, so a bad header is reported
//!     before the rest of the PDU has arrived, and a PDU never makes the
//!     caller buffer more than [`MAX_PDU_LEN`] octets;
//!   * a prefix PDU must satisfy `prefix length <= max length <= 32`
//!     (128 for IPv6); an Error Report's two inner length fields must
//!     account for the PDU exactly;
//!   * an ASPA announcement must list at least one Provider AS, in
//!     increasing order, none twice, and AS 0 only by itself
//!     ([`AspaError`]); a withdrawal that lists providers, which the
//!     draft forbids a cache and RTRTR 0.3.3 sends, is read and its list
//!     passed on unused;
//!   * fields the RFC marks "zero", and the reserved flag bits, are
//!     ignored on receipt and written as zero (RFC 8210 §5);
//!   * every failure is a [`ParseError`] that carries the offending
//!     [`Header`] and maps to the Error Report code to answer with
//!     ([`ParseError::error_code`]); no input makes the parser panic.
//!
//! Stateful rules — Session ID and Serial Number tracking, the
//! Refresh / Retry / Expire timers, version negotiation, duplicate
//! announcements and withdrawals of unknown records, the order version 2
//! has a cache send its payload PDUs in — are the caller's
//! responsibility, the same split the other packet crates use.

mod error;
mod pdu;

pub use error::{AspaError, ErrorCode, ParseError};
pub use pdu::{
    Aspa, EndOfData, ErrorReport, HEADER_LEN, Header, Ipv4Prefix, Ipv6Prefix, MAX_ASPA_PROVIDERS,
    MAX_ERROR_TEXT_LEN, MAX_PDU_LEN, Packet, Pdu, PduType, RTR_PORT, RTR_TLS_PORT, RouterKey,
    SKI_LEN, Timers, Version,
};
