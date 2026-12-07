//! BMP messages (RFC 7854 §4) and their framing.

use std::net::IpAddr;

use bytes::{BufMut, BytesMut};

use crate::error::ParseError;
use crate::pdu::BgpPdu;
use crate::peer::{PerPeerHeader, emit_address};
use crate::stats::Stat;
use crate::tlv::{InitiationTlv, PeerDownTlv, PeerUpTlv, TerminationTlv, emit_list, parse_list};

/// The protocol version this codec speaks, and the only one it reads.
pub const BMP_VERSION: u8 = 3;

/// Size of the common header: Version (1), Message Length (4), Message
/// Type (1). The Message Length counts the header too.
pub const COMMON_HEADER_LEN: usize = 6;

/// Message Type numbers (RFC 7854 §4.1).
pub const TYPE_ROUTE_MONITORING: u8 = 0;
pub const TYPE_STATISTICS_REPORT: u8 = 1;
pub const TYPE_PEER_DOWN: u8 = 2;
pub const TYPE_PEER_UP: u8 = 3;
pub const TYPE_INITIATION: u8 = 4;
pub const TYPE_TERMINATION: u8 = 5;
pub const TYPE_ROUTE_MIRRORING: u8 = 6;

/// Route Monitoring (RFC 7854 §4.6): one BGP UPDATE that describes routes of
/// the RIB the per-peer header names — which peer, and through its flags
/// which view (Adj-RIB-In or -Out, before or after policy), or the Loc-RIB.
///
/// The UPDATE is one the router generated for the monitoring station, not a
/// copy of what the peer sent (RFC 7854 §5). An End-of-RIB marker for the
/// view is such an UPDATE too.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteMonitoring {
    pub peer: PerPeerHeader,
    pub update: BgpPdu,
}

/// Statistics Report (RFC 7854 §4.8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatisticsReport {
    pub peer: PerPeerHeader,
    pub stats: Vec<Stat>,
}

/// Why a monitored session ended (RFC 7854 §4.9, RFC 9069 §5.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerDownReason {
    /// 1 — the router closed the session. Carries the NOTIFICATION it sent.
    LocalNotification(BgpPdu),
    /// 2 — the router closed the session without a NOTIFICATION. Carries the
    /// number of the FSM event (RFC 4271 §8.1) that made it, or 0 when none
    /// applies.
    LocalNoNotification { fsm_event: u16 },
    /// 3 — the peer closed the session. Carries the NOTIFICATION it sent.
    RemoteNotification(BgpPdu),
    /// 4 — the peer closed the session without a NOTIFICATION, or the
    /// transport failed.
    RemoteNoNotification,
    /// 5 — the peer is still up but no longer monitored, by configuration.
    PeerDeconfigured,
    /// 6 — the router closed what the header names, with TLVs saying which.
    /// It is how a Loc-RIB instance goes away (RFC 9069 §5.3).
    LocalSystemClosed(Vec<PeerDownTlv>),
    /// A reason this codec has no name for, with the octets that followed.
    Unknown { reason: u8, data: Vec<u8> },
}

/// Peer Down Notification (RFC 7854 §4.9). It withdraws, by itself, every
/// route reported for the peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerDown {
    pub peer: PerPeerHeader,
    pub reason: PeerDownReason,
}

/// Peer Up Notification (RFC 7854 §4.10): a monitored session is
/// Established. Both OPENs are included because they are what tells a reader
/// how to decode the session's UPDATEs.
///
/// For the Loc-RIB instance (RFC 9069 §5.2) there is no session: the address
/// and ports are zero, and the same fabricated OPEN stands in both places.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerUp {
    pub peer: PerPeerHeader,
    /// The router's address on the session. On the wire it is read as the
    /// family the per-peer header's address has.
    pub local_address: IpAddr,
    pub local_port: u16,
    pub remote_port: u16,
    /// The OPEN the router sent.
    pub sent_open: BgpPdu,
    /// The OPEN the peer sent.
    pub received_open: BgpPdu,
    pub tlvs: Vec<PeerUpTlv>,
}

/// Initiation (RFC 7854 §4.3): the first message of a session, in which the
/// router says what it is.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Initiation {
    pub tlvs: Vec<InitiationTlv>,
}

/// Termination (RFC 7854 §4.5): the last message of a session the router
/// ends on purpose.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Termination {
    pub tlvs: Vec<TerminationTlv>,
}

/// One BMP message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BmpMessage {
    RouteMonitoring(RouteMonitoring),
    StatisticsReport(StatisticsReport),
    PeerDown(PeerDown),
    PeerUp(PeerUp),
    Initiation(Initiation),
    Termination(Termination),
    /// A message type this codec does not decode — Route Mirroring (6)
    /// included — with its body as received.
    Unknown {
        typ: u8,
        body: Vec<u8>,
    },
}

impl BmpMessage {
    /// The Message Type on the wire.
    pub fn typ(&self) -> u8 {
        match self {
            BmpMessage::RouteMonitoring(_) => TYPE_ROUTE_MONITORING,
            BmpMessage::StatisticsReport(_) => TYPE_STATISTICS_REPORT,
            BmpMessage::PeerDown(_) => TYPE_PEER_DOWN,
            BmpMessage::PeerUp(_) => TYPE_PEER_UP,
            BmpMessage::Initiation(_) => TYPE_INITIATION,
            BmpMessage::Termination(_) => TYPE_TERMINATION,
            BmpMessage::Unknown { typ, .. } => *typ,
        }
    }

    /// Append the message, common header included, to `buf`.
    pub fn emit(&self, buf: &mut BytesMut) {
        let start = buf.len();
        buf.put_u8(BMP_VERSION);
        buf.put_u32(0); // Message Length, fixed up below.
        buf.put_u8(self.typ());
        match self {
            BmpMessage::RouteMonitoring(m) => {
                m.peer.emit(buf);
                m.update.emit(buf);
            }
            BmpMessage::StatisticsReport(m) => {
                m.peer.emit(buf);
                Stat::emit_list(&m.stats, buf);
            }
            BmpMessage::PeerDown(m) => {
                m.peer.emit(buf);
                m.reason.emit(buf);
            }
            BmpMessage::PeerUp(m) => {
                m.peer.emit(buf);
                emit_address(buf, &m.local_address);
                buf.put_u16(m.local_port);
                buf.put_u16(m.remote_port);
                m.sent_open.emit(buf);
                m.received_open.emit(buf);
                emit_list(&m.tlvs, buf);
            }
            BmpMessage::Initiation(m) => emit_list(&m.tlvs, buf),
            BmpMessage::Termination(m) => emit_list(&m.tlvs, buf),
            BmpMessage::Unknown { body, .. } => buf.put_slice(body),
        }
        let len = (buf.len() - start) as u32;
        buf[start + 1..start + 5].copy_from_slice(&len.to_be_bytes());
    }

    /// How long the message at the front of `input` is, common header
    /// included, going by that header — or `None` while `input` is too short
    /// to hold one.
    ///
    /// This is what a reader of the TCP stream needs before it can call
    /// [`Self::parse`]: how many octets to wait for. The length comes off the
    /// wire as 32 bits, so a reader that buffers a whole message should bound
    /// it first.
    pub fn frame_len(input: &[u8]) -> Result<Option<usize>, ParseError> {
        if input.len() < COMMON_HEADER_LEN {
            return Ok(None);
        }
        if input[0] != BMP_VERSION {
            return Err(ParseError::BadVersion { version: input[0] });
        }
        let declared = u32::from_be_bytes(input[1..5].try_into().unwrap()) as usize;
        if declared < COMMON_HEADER_LEN {
            return Err(ParseError::BadMessageLength { declared });
        }
        Ok(Some(declared))
    }

    /// Parse the message at the front of `input`, returning it with the
    /// number of octets it took. What follows it in `input` is left alone, so
    /// a stream of messages is read by calling this again on the rest.
    ///
    /// [`ParseError::Incomplete`] means `input` ends inside the message.
    pub fn parse(input: &[u8]) -> Result<(Self, usize), ParseError> {
        let len = match Self::frame_len(input)? {
            Some(len) if len <= input.len() => len,
            Some(len) => {
                return Err(ParseError::Incomplete {
                    need: len,
                    got: input.len(),
                });
            }
            None => {
                return Err(ParseError::Incomplete {
                    need: COMMON_HEADER_LEN,
                    got: input.len(),
                });
            }
        };
        let typ = input[5];
        let body = &input[COMMON_HEADER_LEN..len];
        let message = match typ {
            TYPE_ROUTE_MONITORING => {
                let (peer, rest) = PerPeerHeader::parse(body)?;
                let update = BgpPdu::new(rest.to_vec())?;
                BmpMessage::RouteMonitoring(RouteMonitoring { peer, update })
            }
            TYPE_STATISTICS_REPORT => {
                let (peer, rest) = PerPeerHeader::parse(body)?;
                let stats = Stat::parse_list(rest)?;
                BmpMessage::StatisticsReport(StatisticsReport { peer, stats })
            }
            TYPE_PEER_DOWN => {
                let (peer, rest) = PerPeerHeader::parse(body)?;
                let reason = PeerDownReason::parse(rest)?;
                BmpMessage::PeerDown(PeerDown { peer, reason })
            }
            TYPE_PEER_UP => BmpMessage::PeerUp(PeerUp::parse(body)?),
            TYPE_INITIATION => BmpMessage::Initiation(Initiation {
                tlvs: parse_list(body)?,
            }),
            TYPE_TERMINATION => BmpMessage::Termination(Termination {
                tlvs: parse_list(body)?,
            }),
            typ => BmpMessage::Unknown {
                typ,
                body: body.to_vec(),
            },
        };
        Ok((message, len))
    }
}

impl PeerUp {
    /// Local Address (16), Local Port (2), Remote Port (2).
    const FIXED_LEN: usize = 20;

    fn parse(body: &[u8]) -> Result<Self, ParseError> {
        let (peer, rest) = PerPeerHeader::parse(body)?;
        if rest.len() < Self::FIXED_LEN {
            return Err(ParseError::Truncated {
                what: "Peer Up local address and ports",
                need: Self::FIXED_LEN,
                got: rest.len(),
            });
        }
        let (fixed, rest) = rest.split_at(Self::FIXED_LEN);
        let raw: [u8; 16] = fixed[..16].try_into().unwrap();
        let local_address = peer.parse_address(&raw);
        let local_port = u16::from_be_bytes([fixed[16], fixed[17]]);
        let remote_port = u16::from_be_bytes([fixed[18], fixed[19]]);
        let (sent_open, rest) = BgpPdu::take(rest)?;
        let (received_open, rest) = BgpPdu::take(rest)?;
        Ok(Self {
            peer,
            local_address,
            local_port,
            remote_port,
            sent_open,
            received_open,
            tlvs: parse_list(rest)?,
        })
    }
}

impl PeerDownReason {
    /// The Reason octet on the wire.
    pub fn code(&self) -> u8 {
        match self {
            PeerDownReason::LocalNotification(_) => 1,
            PeerDownReason::LocalNoNotification { .. } => 2,
            PeerDownReason::RemoteNotification(_) => 3,
            PeerDownReason::RemoteNoNotification => 4,
            PeerDownReason::PeerDeconfigured => 5,
            PeerDownReason::LocalSystemClosed(_) => 6,
            PeerDownReason::Unknown { reason, .. } => *reason,
        }
    }

    fn emit(&self, buf: &mut BytesMut) {
        buf.put_u8(self.code());
        match self {
            PeerDownReason::LocalNotification(pdu) | PeerDownReason::RemoteNotification(pdu) => {
                pdu.emit(buf)
            }
            PeerDownReason::LocalNoNotification { fsm_event } => buf.put_u16(*fsm_event),
            PeerDownReason::RemoteNoNotification | PeerDownReason::PeerDeconfigured => {}
            PeerDownReason::LocalSystemClosed(tlvs) => emit_list(tlvs, buf),
            PeerDownReason::Unknown { data, .. } => buf.put_slice(data),
        }
    }

    fn parse(input: &[u8]) -> Result<Self, ParseError> {
        let Some((&reason, data)) = input.split_first() else {
            return Err(ParseError::Truncated {
                what: "Peer Down reason",
                need: 1,
                got: 0,
            });
        };
        // Reasons that say all there is to say must not be followed by
        // anything: octets there mean the message is not what it claims.
        let nothing_more = |value: Self| match data.len() {
            0 => Ok(value),
            extra => Err(ParseError::TrailingBytes {
                what: "the Peer Down reason",
                extra,
            }),
        };
        match reason {
            1 => Ok(Self::LocalNotification(BgpPdu::new(data.to_vec())?)),
            2 => match <[u8; 2]>::try_from(data) {
                Ok(code) => Ok(Self::LocalNoNotification {
                    fsm_event: u16::from_be_bytes(code),
                }),
                Err(_) if data.len() < 2 => Err(ParseError::Truncated {
                    what: "Peer Down FSM event",
                    need: 2,
                    got: data.len(),
                }),
                Err(_) => Err(ParseError::TrailingBytes {
                    what: "the Peer Down FSM event",
                    extra: data.len() - 2,
                }),
            },
            3 => Ok(Self::RemoteNotification(BgpPdu::new(data.to_vec())?)),
            4 => nothing_more(Self::RemoteNoNotification),
            5 => nothing_more(Self::PeerDeconfigured),
            6 => Ok(Self::LocalSystemClosed(parse_list(data)?)),
            reason => Ok(Self::Unknown {
                reason,
                data: data.to_vec(),
            }),
        }
    }
}
