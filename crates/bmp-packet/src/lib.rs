//! BGP Monitoring Protocol (BMP) codec.
//!
//! BMP (RFC 7854) is how a router shows a monitoring station what its BGP
//! is doing: which sessions are up, what each peer sent, what survived
//! policy, what was selected. The router sends; the station only listens.
//! This crate encodes and decodes the messages of that one-way stream:
//!
//! | Type | Message | |
//! |---|---|---|
//! | 0 | Route Monitoring | [`RouteMonitoring`] |
//! | 1 | Statistics Report | [`StatisticsReport`] |
//! | 2 | Peer Down Notification | [`PeerDown`] |
//! | 3 | Peer Up Notification | [`PeerUp`] |
//! | 4 | Initiation | [`Initiation`] |
//! | 5 | Termination | [`Termination`] |
//!
//! with the per-peer header extensions for the Adj-RIB-Out (RFC 8671) and
//! the Loc-RIB (RFC 9069), and the Peer Up TLV namespace of RFC 9736.
//! Route Mirroring (type 6) and any type defined later decode as
//! [`BmpMessage::Unknown`], body kept, so a reader can step over them.
//!
//! [`BmpMessage::emit`] appends one message to a buffer.
//! [`BmpMessage::parse`] reads one off the front of a byte string and says
//! how long it was; [`BmpMessage::frame_len`] tells a reader of the TCP
//! stream how many octets to wait for first.
//!
//! The BGP messages BMP carries — the two OPENs of a Peer Up, the UPDATE of
//! a Route Monitoring, the NOTIFICATION of a Peer Down — are [`BgpPdu`]s:
//! checked to be one well-framed BGP message each, and otherwise opaque.
//! Building and decoding them is the job of a BGP codec, and decoding an
//! UPDATE takes the capabilities from the OPENs of the session's Peer Up.
//!
//! Parsing is structural: sizes, length fields, the BGP marker. It never
//! panics on input, whatever the input. What a message means for the state
//! a station keeps — a Peer Down drops the peer's routes, a Route
//! Monitoring for a peer that was never announced is a protocol error — is
//! the caller's to decide.

mod error;
mod message;
mod pdu;
mod peer;
mod stats;
mod tlv;

pub use error::ParseError;
pub use message::{
    BMP_VERSION, BmpMessage, COMMON_HEADER_LEN, Initiation, PeerDown, PeerDownReason, PeerUp,
    RouteMonitoring, StatisticsReport, TYPE_INITIATION, TYPE_PEER_DOWN, TYPE_PEER_UP,
    TYPE_ROUTE_MIRRORING, TYPE_ROUTE_MONITORING, TYPE_STATISTICS_REPORT, TYPE_TERMINATION,
    Termination,
};
pub use pdu::{BGP_HEADER_LEN, BgpPdu};
pub use peer::{PER_PEER_HEADER_LEN, PeerFlags, PeerType, PerPeerHeader};
pub use stats::Stat;
pub use tlv::{
    InitiationTlv, PeerDownTlv, PeerUpTlv, TLV_HEADER_LEN, TerminationReason, TerminationTlv,
};
