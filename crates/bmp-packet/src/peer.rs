//! The per-peer header (RFC 7854 §4.2) that most BMP messages start with.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::{BufMut, BytesMut};

use crate::error::ParseError;

/// Size of the per-peer header: Peer Type (1), Peer Flags (1), Peer
/// Distinguisher (8), Peer Address (16), Peer AS (4), Peer BGP ID (4),
/// Timestamp seconds (4) and microseconds (4).
pub const PER_PEER_HEADER_LEN: usize = 42;

/// What kind of peer a message is about (RFC 7854 §4.2, RFC 9069 §4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerType {
    /// 0 — a peer of the global instance. The distinguisher is zero.
    GlobalInstance,
    /// 1 — a peer of an instance that has a Route Distinguisher, which is
    /// the distinguisher.
    RdInstance,
    /// 2 — a peer of an instance without one. The distinguisher is a
    /// locally unique value.
    LocalInstance,
    /// 3 — not a peer: the router's own Loc-RIB (RFC 9069), reported as if a
    /// peer had sent it.
    LocRibInstance,
    /// A type this codec has no name for, kept as received.
    Unknown(u8),
}

impl From<u8> for PeerType {
    fn from(v: u8) -> Self {
        match v {
            0 => PeerType::GlobalInstance,
            1 => PeerType::RdInstance,
            2 => PeerType::LocalInstance,
            3 => PeerType::LocRibInstance,
            v => PeerType::Unknown(v),
        }
    }
}

impl From<PeerType> for u8 {
    fn from(t: PeerType) -> u8 {
        match t {
            PeerType::GlobalInstance => 0,
            PeerType::RdInstance => 1,
            PeerType::LocalInstance => 2,
            PeerType::LocRibInstance => 3,
            PeerType::Unknown(v) => v,
        }
    }
}

/// The Peer Flags octet.
///
/// The bits mean one thing for a real peer and another for the Loc-RIB
/// instance (RFC 9069 §4.2), where only [`Self::F`] is defined — at the bit
/// position [`Self::V`] has for every other peer type. Which reading applies
/// is the [`PeerType`]'s to say, so this type only holds the octet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PeerFlags(pub u8);

impl PeerFlags {
    /// The Peer Address is IPv6. This bit only exists on the wire: the
    /// address of a [`PerPeerHeader`] says which family it is, so
    /// [`PerPeerHeader::emit`] writes the bit from the address and parsing
    /// never leaves it set in [`PerPeerHeader::flags`].
    pub const V: u8 = 0x80;
    /// Post-policy: the route is shown after policy was applied. Clear for
    /// pre-policy.
    pub const L: u8 = 0x40;
    /// The UPDATE uses the legacy 2-octet AS_PATH format.
    pub const A: u8 = 0x20;
    /// Adj-RIB-Out (RFC 8671 §4). Clear for Adj-RIB-In.
    pub const O: u8 = 0x10;
    /// Loc-RIB instance only: the Loc-RIB is filtered (RFC 9069 §4.2).
    pub const F: u8 = 0x80;

    pub fn has(self, bit: u8) -> bool {
        self.0 & bit != 0
    }

    /// These flags with `bit` set or cleared.
    #[must_use]
    pub fn with(self, bit: u8, on: bool) -> Self {
        if on {
            Self(self.0 | bit)
        } else {
            Self(self.0 & !bit)
        }
    }

    pub fn post_policy(self) -> bool {
        self.has(Self::L)
    }

    pub fn legacy_as_path(self) -> bool {
        self.has(Self::A)
    }

    pub fn adj_rib_out(self) -> bool {
        self.has(Self::O)
    }
}

/// The per-peer header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PerPeerHeader {
    pub peer_type: PeerType,
    /// The flags, without [`PeerFlags::V`]: [`Self::address`] carries that.
    pub flags: PeerFlags,
    /// Tells apart peers of different instances whose addresses may overlap.
    /// Its content depends on [`Self::peer_type`]; for an RD it is the
    /// 8-octet Route Distinguisher as encoded in a VPN NLRI.
    pub distinguisher: [u8; 8],
    /// The peer's address on the BGP session. Zero for the Loc-RIB instance.
    pub address: IpAddr,
    /// The peer's AS; the router's own for the Loc-RIB instance.
    pub asn: u32,
    /// The peer's BGP Identifier; the instance's router-id for the Loc-RIB
    /// instance.
    pub bgp_id: Ipv4Addr,
    /// When the routes of the message were received, in seconds since the
    /// Unix epoch. Both words zero means the time is not known
    /// ([`Self::time`]).
    pub ts_sec: u32,
    pub ts_usec: u32,
}

impl PerPeerHeader {
    /// A header for a peer, with no flags, a zero distinguisher and no
    /// timestamp.
    pub fn new(peer_type: PeerType, address: IpAddr, asn: u32, bgp_id: Ipv4Addr) -> Self {
        Self {
            peer_type,
            flags: PeerFlags::default(),
            distinguisher: [0; 8],
            address,
            asn,
            bgp_id,
            ts_sec: 0,
            ts_usec: 0,
        }
    }

    /// A header for the Loc-RIB instance (RFC 9069 §5.1) of the router whose
    /// AS and router-id are given. `distinguisher` stays zero, which is right
    /// for the global instance; a VRF sets it.
    pub fn loc_rib(asn: u32, bgp_id: Ipv4Addr) -> Self {
        Self::new(
            PeerType::LocRibInstance,
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            asn,
            bgp_id,
        )
    }

    /// The timestamp, or `None` when the header says it is not known.
    pub fn time(&self) -> Option<SystemTime> {
        if self.ts_sec == 0 && self.ts_usec == 0 {
            return None;
        }
        Some(
            UNIX_EPOCH
                + Duration::from_secs(u64::from(self.ts_sec))
                + Duration::from_micros(u64::from(self.ts_usec)),
        )
    }

    /// Set the timestamp. A time before the epoch is recorded as not known,
    /// one past what 32 bits of seconds hold as the last second they do.
    pub fn set_time(&mut self, time: SystemTime) {
        let since = time.duration_since(UNIX_EPOCH).unwrap_or_default();
        self.ts_sec = u32::try_from(since.as_secs()).unwrap_or(u32::MAX);
        self.ts_usec = since.subsec_micros();
    }

    /// Read another 16-octet address field of a message under this header —
    /// the Local Address of a Peer Up. It has the family the V flag gave the
    /// peer address (RFC 7854 §4.10).
    pub(crate) fn parse_address(&self, raw: &[u8; 16]) -> IpAddr {
        let ipv6 = match self.peer_type {
            PeerType::LocRibInstance => loc_rib_field_is_ipv6(raw),
            _ => self.address.is_ipv6(),
        };
        parse_address(ipv6, raw)
    }

    pub fn emit(&self, buf: &mut BytesMut) {
        // The V flag and the address must agree, so the address decides. The
        // Loc-RIB instance has no V flag: its octet goes out as it is.
        let flags = match self.peer_type {
            PeerType::LocRibInstance => self.flags,
            _ => self.flags.with(PeerFlags::V, self.address.is_ipv6()),
        };
        buf.put_u8(self.peer_type.into());
        buf.put_u8(flags.0);
        buf.put_slice(&self.distinguisher);
        emit_address(buf, &self.address);
        buf.put_u32(self.asn);
        buf.put_slice(&self.bgp_id.octets());
        buf.put_u32(self.ts_sec);
        buf.put_u32(self.ts_usec);
    }

    /// Split the per-peer header off the front of a message body.
    pub(crate) fn parse(input: &[u8]) -> Result<(Self, &[u8]), ParseError> {
        if input.len() < PER_PEER_HEADER_LEN {
            return Err(ParseError::Truncated {
                what: "per-peer header",
                need: PER_PEER_HEADER_LEN,
                got: input.len(),
            });
        }
        let (h, rest) = input.split_at(PER_PEER_HEADER_LEN);
        let peer_type = PeerType::from(h[0]);
        let wire_flags = PeerFlags(h[1]);
        let raw: [u8; 16] = h[10..26].try_into().unwrap();
        // The V flag is folded into the address it describes. The Loc-RIB
        // instance has no V flag — the bit is its F flag — so its octet is
        // kept whole.
        let (flags, ipv6) = match peer_type {
            PeerType::LocRibInstance => (wire_flags, loc_rib_field_is_ipv6(&raw)),
            _ => (
                wire_flags.with(PeerFlags::V, false),
                wire_flags.has(PeerFlags::V),
            ),
        };
        let header = Self {
            peer_type,
            flags,
            distinguisher: h[2..10].try_into().unwrap(),
            address: parse_address(ipv6, &raw),
            asn: u32::from_be_bytes(h[26..30].try_into().unwrap()),
            bgp_id: Ipv4Addr::from(<[u8; 4]>::try_from(&h[30..34]).unwrap()),
            ts_sec: u32::from_be_bytes(h[34..38].try_into().unwrap()),
            ts_usec: u32::from_be_bytes(h[38..42].try_into().unwrap()),
        };
        Ok((header, rest))
    }
}

/// The address fields of the Loc-RIB instance are zero-filled (RFC 9069 §5.1,
/// §5.2) and it has no V flag to say how to read them: such a field is IPv4
/// unless its upper twelve octets are in use.
fn loc_rib_field_is_ipv6(raw: &[u8; 16]) -> bool {
    raw[..12].iter().any(|b| *b != 0)
}

/// A 16-octet address field: an IPv6 address, or an IPv4 address in the last
/// four octets behind twelve of zero.
fn parse_address(ipv6: bool, raw: &[u8; 16]) -> IpAddr {
    if ipv6 {
        IpAddr::V6(Ipv6Addr::from(*raw))
    } else {
        IpAddr::V4(Ipv4Addr::new(raw[12], raw[13], raw[14], raw[15]))
    }
}

pub(crate) fn emit_address(buf: &mut BytesMut, address: &IpAddr) {
    match address {
        IpAddr::V4(a) => {
            buf.put_bytes(0, 12);
            buf.put_slice(&a.octets());
        }
        IpAddr::V6(a) => buf.put_slice(&a.octets()),
    }
}
