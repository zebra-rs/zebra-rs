//! RTR PDUs (RFC 6810 §5 for version 0, RFC 8210 §5 for version 1,
//! draft-ietf-sidrops-8210bis-31 §5 for version 2).

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use bytes::{Buf, BufMut, BytesMut};
use ipnet::{Ipv4Net, Ipv6Net};

use crate::error::{AspaError, ErrorCode, ParseError};

/// IANA port `rpki-rtr` for RTR over plain TCP (RFC 6810 §12). Caches
/// commonly listen elsewhere, so a session's port is configuration.
pub const RTR_PORT: u16 = 323;

/// IANA port `rpki-rtr-tls` for RTR over TLS (RFC 6810 §12).
pub const RTR_TLS_PORT: u16 = 324;

/// Size of the header every PDU starts with: version, type, a 16-bit
/// field whose meaning depends on the type, and the 32-bit Length.
pub const HEADER_LEN: usize = 8;

/// Largest PDU this codec accepts. The Length field is 32 bits wide, but
/// every PDU of versions 0 and 1 is at most 32 octets except Router Key
/// and Error Report; the cap keeps a peer from making the receiver buffer
/// gigabytes on the strength of one header. Version 2 makes it the
/// protocol's own rule: "This length MUST NOT exceed 65,535 octets"
/// (8210bis §5.1).
pub const MAX_PDU_LEN: usize = 65_535;

/// The most Provider ASes one ASPA PDU has room for under
/// [`MAX_PDU_LEN`]: 16,380, the figure the ASPA profile gives
/// (draft-ietf-sidrops-aspa-profile-32 §5.5).
pub const MAX_ASPA_PROVIDERS: usize = (MAX_PDU_LEN - ASPA_MIN_LEN) / 4;

/// Longest diagnostic text [`ErrorReport::new`] keeps.
pub const MAX_ERROR_TEXT_LEN: usize = 1024;

/// Size of a Subject Key Identifier in a Router Key PDU.
pub const SKI_LEN: usize = 20;

const BARE_LEN: usize = HEADER_LEN;
const SERIAL_LEN: usize = HEADER_LEN + 4;
const IPV4_PREFIX_LEN: usize = 20;
const IPV6_PREFIX_LEN: usize = 32;
const END_OF_DATA_V0_LEN: usize = HEADER_LEN + 4;
const END_OF_DATA_V1_LEN: usize = HEADER_LEN + 16;
const ROUTER_KEY_MIN_LEN: usize = HEADER_LEN + SKI_LEN + 4;
const ERROR_REPORT_MIN_LEN: usize = HEADER_LEN + 4 + 4;
/// An ASPA PDU with no Provider AS: the header and the Customer AS. A
/// withdrawal is to be exactly this long.
const ASPA_MIN_LEN: usize = HEADER_LEN + 4;

/// Announce / withdraw bit of the Flags field (RFC 8210 §5.1).
const FLAG_ANNOUNCE: u8 = 0x01;

fn be32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// RTR protocol version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Version {
    /// RFC 6810.
    V0 = 0,
    /// RFC 8210: timers in End of Data, the Router Key PDU, error code 8.
    V1 = 1,
    /// draft-ietf-sidrops-8210bis: the ASPA PDU, error codes 9 to 13, a
    /// mandatory order of the payload PDUs. Every PDU of version 1 has
    /// the same form in version 2.
    V2 = 2,
}

impl Version {
    /// The highest version this codec implements. A router opens a
    /// session with the highest version it implements itself (8210bis
    /// §7), which is this one only once it takes every PDU of it.
    pub const LATEST: Version = Version::V2;

    /// The version for a wire value, or `None` if this codec does not
    /// implement it.
    pub fn from_u8(version: u8) -> Option<Self> {
        match version {
            0 => Some(Self::V0),
            1 => Some(Self::V1),
            2 => Some(Self::V2),
            _ => None,
        }
    }

    /// The wire value.
    pub fn as_u8(self) -> u8 {
        self as u8
    }

    /// The next version down, for a router falling back during version
    /// negotiation; `None` below version 0.
    pub fn lower(self) -> Option<Self> {
        match self {
            Self::V0 => None,
            Self::V1 => Some(Self::V0),
            Self::V2 => Some(Self::V1),
        }
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_u8())
    }
}

/// PDU type (IANA `rpki-rtr-pdu` registry, RFC 8210 §14, 8210bis §15).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum PduType {
    SerialNotify = 0,
    SerialQuery = 1,
    ResetQuery = 2,
    CacheResponse = 3,
    Ipv4Prefix = 4,
    Ipv6Prefix = 6,
    EndOfData = 7,
    CacheReset = 8,
    /// Versions 1 and 2; the value is reserved in version 0.
    RouterKey = 9,
    ErrorReport = 10,
    /// Version 2 only.
    Aspa = 11,
}

impl PduType {
    /// The type for a wire value, or `None` for an unassigned one.
    pub fn from_u8(typ: u8) -> Option<Self> {
        Some(match typ {
            0 => Self::SerialNotify,
            1 => Self::SerialQuery,
            2 => Self::ResetQuery,
            3 => Self::CacheResponse,
            4 => Self::Ipv4Prefix,
            6 => Self::Ipv6Prefix,
            7 => Self::EndOfData,
            8 => Self::CacheReset,
            9 => Self::RouterKey,
            10 => Self::ErrorReport,
            11 => Self::Aspa,
            _ => return None,
        })
    }

    /// The wire value.
    pub fn as_u8(self) -> u8 {
        self as u8
    }

    /// Whether the type exists in `version`.
    pub fn in_version(self, version: Version) -> bool {
        match self {
            Self::RouterKey => version >= Version::V1,
            Self::Aspa => version >= Version::V2,
            _ => true,
        }
    }

    /// The name the RFCs give the PDU.
    pub fn name(self) -> &'static str {
        match self {
            Self::SerialNotify => "Serial Notify",
            Self::SerialQuery => "Serial Query",
            Self::ResetQuery => "Reset Query",
            Self::CacheResponse => "Cache Response",
            Self::Ipv4Prefix => "IPv4 Prefix",
            Self::Ipv6Prefix => "IPv6 Prefix",
            Self::EndOfData => "End of Data",
            Self::CacheReset => "Cache Reset",
            Self::RouterKey => "Router Key",
            Self::ErrorReport => "Error Report",
            Self::Aspa => "ASPA",
        }
    }

    /// Smallest and largest Length the type allows in `version`; equal
    /// for a fixed-length type.
    fn length_bounds(self, version: Version) -> (usize, usize) {
        let fixed = |len| (len, len);
        match self {
            Self::SerialNotify | Self::SerialQuery => fixed(SERIAL_LEN),
            Self::ResetQuery | Self::CacheResponse | Self::CacheReset => fixed(BARE_LEN),
            Self::Ipv4Prefix => fixed(IPV4_PREFIX_LEN),
            Self::Ipv6Prefix => fixed(IPV6_PREFIX_LEN),
            Self::EndOfData => match version {
                Version::V0 => fixed(END_OF_DATA_V0_LEN),
                Version::V1 | Version::V2 => fixed(END_OF_DATA_V1_LEN),
            },
            Self::RouterKey => (ROUTER_KEY_MIN_LEN, MAX_PDU_LEN),
            Self::ErrorReport => (ERROR_REPORT_MIN_LEN, MAX_PDU_LEN),
            Self::Aspa => (ASPA_MIN_LEN, MAX_PDU_LEN),
        }
    }
}

impl fmt::Display for PduType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The 8-octet PDU header exactly as it is on the wire, before any of it
/// is interpreted.
///
/// ```text
/// 0          8          16         24        31
/// .-------------------------------------------.
/// | Protocol |   PDU    |                     |
/// | Version  |   Type   |       session       |
/// +-------------------------------------------+
/// |                  Length                   |
/// `-------------------------------------------'
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Header {
    pub version: u8,
    pub pdu_type: u8,
    /// The third and fourth octets: the Session ID (Serial Notify, Serial
    /// Query, Cache Response, End of Data), the Error Code (Error
    /// Report), Flags and a zero octet (Router Key, ASPA), or zero.
    pub session: u16,
    /// Octets in the whole PDU, header included.
    pub length: u32,
}

impl Header {
    /// The header at the front of `input`, or `None` if fewer than
    /// [`HEADER_LEN`] octets are there. Nothing is validated.
    pub fn parse(input: &[u8]) -> Option<Self> {
        if input.len() < HEADER_LEN {
            return None;
        }
        Some(Self {
            version: input[0],
            pdu_type: input[1],
            session: u16::from_be_bytes([input[2], input[3]]),
            length: be32(input, 4),
        })
    }

    /// Whether the PDU Type is Error Report, whatever the version.
    pub fn is_error_report(&self) -> bool {
        self.pdu_type == PduType::ErrorReport.as_u8()
    }

    /// Check the version, then the type for that version, then the
    /// Length for that type.
    fn check(&self) -> Result<(Version, PduType, usize), ParseError> {
        let header = *self;
        let version =
            Version::from_u8(self.version).ok_or(ParseError::UnsupportedVersion { header })?;
        let typ = PduType::from_u8(self.pdu_type)
            .filter(|typ| typ.in_version(version))
            .ok_or(ParseError::UnsupportedPduType { header })?;
        let (min, max) = typ.length_bounds(version);
        let len = usize::try_from(self.length).unwrap_or(usize::MAX);
        if len < min || len > max {
            return Err(ParseError::BadLength { header, min, max });
        }
        Ok((version, typ, len))
    }
}

impl fmt::Display for Header {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "version {} type {} length {}",
            self.version, self.pdu_type, self.length
        )
    }
}

/// The three intervals a cache of version 1 or 2 sends in End of Data
/// (RFC 8210 §6, 8210bis §6: the same ranges and defaults), in seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Timers {
    /// How long to wait between polls of the cache.
    pub refresh: u32,
    /// How long to wait before retrying a failed query.
    pub retry: u32,
    /// How long data stays usable without a successful query.
    pub expire: u32,
}

impl Timers {
    pub const REFRESH_MIN: u32 = 1;
    pub const REFRESH_MAX: u32 = 86_400;
    pub const REFRESH_DEFAULT: u32 = 3_600;
    pub const RETRY_MIN: u32 = 1;
    pub const RETRY_MAX: u32 = 7_200;
    pub const RETRY_DEFAULT: u32 = 600;
    pub const EXPIRE_MIN: u32 = 600;
    pub const EXPIRE_MAX: u32 = 172_800;
    pub const EXPIRE_DEFAULT: u32 = 7_200;

    /// The recommended defaults: what a router uses with a version 0
    /// cache, which sends no intervals, and before its first successful
    /// query.
    pub const DEFAULT: Timers = Timers {
        refresh: Self::REFRESH_DEFAULT,
        retry: Self::RETRY_DEFAULT,
        expire: Self::EXPIRE_DEFAULT,
    };

    /// Whether each interval is inside its allowed range and Expire is
    /// larger than both Refresh and Retry, as RFC 8210 §6 requires of a
    /// cache.
    pub fn is_valid(&self) -> bool {
        (Self::REFRESH_MIN..=Self::REFRESH_MAX).contains(&self.refresh)
            && (Self::RETRY_MIN..=Self::RETRY_MAX).contains(&self.retry)
            && (Self::EXPIRE_MIN..=Self::EXPIRE_MAX).contains(&self.expire)
            && self.expire > self.refresh
            && self.expire > self.retry
    }

    /// Each interval moved into its allowed range. Parsing accepts any
    /// value; this is for a router that would rather run with the nearest
    /// legal interval than drop a cache over it.
    pub fn clamped(self) -> Self {
        Self {
            refresh: self.refresh.clamp(Self::REFRESH_MIN, Self::REFRESH_MAX),
            retry: self.retry.clamp(Self::RETRY_MIN, Self::RETRY_MAX),
            expire: self.expire.clamp(Self::EXPIRE_MIN, Self::EXPIRE_MAX),
        }
    }
}

impl Default for Timers {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// IPv4 Prefix PDU (RFC 8210 §5.6): one Validated ROA Payload, announced
/// or withdrawn.
///
/// ```text
/// 0          8          16         24        31
/// .-------------------------------------------.
/// | Protocol |   PDU    |                     |
/// | Version  |   Type   |         zero        |
/// |          |    4     |                     |
/// +-------------------------------------------+
/// |                 Length=20                 |
/// +-------------------------------------------+
/// |          |  Prefix  |   Max    |          |
/// |  Flags   |  Length  |  Length  |   zero   |
/// |          |   0..32  |   0..32  |          |
/// +-------------------------------------------+
/// |                IPv4 Prefix                |
/// +-------------------------------------------+
/// |         Autonomous System Number          |
/// `-------------------------------------------'
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ipv4Prefix {
    /// Flags bit 0: `true` announces the payload, `false` withdraws it.
    pub announce: bool,
    /// The prefix address as sent. A withdrawal names a payload by the
    /// same four values an announcement carried, so the address is kept
    /// verbatim; see [`Self::net`] for the network.
    pub addr: Ipv4Addr,
    /// Shortest prefix the payload authorises.
    pub prefix_len: u8,
    /// Longest prefix the payload authorises; at least `prefix_len`.
    pub max_len: u8,
    /// Origin AS allowed to announce the prefix. AS 0 authorises nobody
    /// (RFC 6811 §2).
    pub asn: u32,
}

impl Ipv4Prefix {
    /// The payload's prefix as a network, any host bits beyond
    /// `prefix_len` cleared.
    pub fn net(&self) -> Ipv4Net {
        Ipv4Net::new(self.addr, self.prefix_len.min(32))
            .expect("prefix length is at most 32")
            .trunc()
    }
}

/// IPv6 Prefix PDU (RFC 8210 §5.7): the IPv4 Prefix PDU with a 128-bit
/// address; Length is 32.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ipv6Prefix {
    /// Flags bit 0: `true` announces the payload, `false` withdraws it.
    pub announce: bool,
    /// The prefix address as sent; see [`Self::net`] for the network.
    pub addr: Ipv6Addr,
    /// Shortest prefix the payload authorises.
    pub prefix_len: u8,
    /// Longest prefix the payload authorises; at least `prefix_len`.
    pub max_len: u8,
    /// Origin AS allowed to announce the prefix.
    pub asn: u32,
}

impl Ipv6Prefix {
    /// The payload's prefix as a network, any host bits beyond
    /// `prefix_len` cleared.
    pub fn net(&self) -> Ipv6Net {
        Ipv6Net::new(self.addr, self.prefix_len.min(128))
            .expect("prefix length is at most 128")
            .trunc()
    }
}

/// End of Data PDU (RFC 6810 §5.8, RFC 8210 §5.8): closes the run of
/// payload PDUs a Cache Response opened, and names the Serial Number the
/// router now holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EndOfData {
    pub session_id: u16,
    pub serial: u32,
    /// The cache's timing parameters. Versions 1 and 2 always carry
    /// them (Length 24); version 0 never does (Length 12), so a parsed
    /// version 0 PDU has `None`. Emitting version 1 or 2 with `None`
    /// writes [`Timers::DEFAULT`]; emitting version 0 ignores the field.
    pub timers: Option<Timers>,
}

/// Router Key PDU (RFC 8210 §5.10, not in version 0): a BGPsec router key.
/// Decoded structurally; the key itself is opaque here.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RouterKey {
    /// Flags bit 0: `true` announces the key, `false` withdraws it.
    pub announce: bool,
    /// Subject Key Identifier.
    pub ski: [u8; SKI_LEN],
    /// AS the key belongs to.
    pub asn: u32,
    /// DER-encoded subjectPublicKeyInfo.
    pub spki: Vec<u8>,
}

/// ASPA PDU (8210bis §5.12, version 2 only): the Provider ASes one
/// Customer AS has authorised, as one cache has them, or the removal of
/// that record.
///
/// ```text
/// 0          8          16         24        31
/// .-------------------------------------------.
/// | Protocol |   PDU    |          |          |
/// | Version  |   Type   |   Flags  |   zero   |
/// |    2     |    11    |          |          |
/// +-------------------------------------------+
/// |                  Length                   |
/// +-------------------------------------------+
/// |     Customer Autonomous System Number     |
/// +-------------------------------------------+
/// ~     Provider Autonomous System Numbers    ~
/// `-------------------------------------------'
/// ```
///
/// A cache has one record for a Customer AS. An announcement carries all
/// of it and replaces the one the router has from that cache; it is not
/// added to it. A withdrawal names the Customer AS, and the router
/// removes "the entire ASPA record from that cache for that Customer
/// AS".
///
/// What [`Packet::parse`] enforces of an announcement's list is in
/// [`AspaError`]. A Customer AS that is also among its own providers,
/// which the ASPA profile forbids in the signed object, is not a rule of
/// the PDU and is passed on as sent.
///
/// A withdrawal is to carry no list: "there MUST be no provider list,
/// and the PDU Length MUST be 12". One that carries a list is read all
/// the same, and the list is kept as it was sent and means nothing: the
/// draft names no error for it, the record goes whole either way, and
/// RTRTR 0.3.3 sends the withdrawn record's providers (recorded
/// 2026-12-08, `tests/real_caches.rs`). To drop the session on it would
/// be to drop it at every ASPA that leaves that cache.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Aspa {
    /// Flags bit 0: `true` announces the record or its replacement,
    /// `false` withdraws it.
    pub announce: bool,
    /// The Customer AS: the one that authorises.
    pub customer: u32,
    /// The Provider ASes. In an announcement: in increasing order and
    /// each once; AS 0 by itself says the customer has no provider at
    /// all. In a withdrawal: empty, or what the cache sent there against
    /// the rule, which is not looked at.
    pub providers: Vec<u32>,
}

impl Aspa {
    /// What is wrong with the provider list of an ASPA PDU, if anything
    /// (8210bis §5.12). An announcement has at least one Provider AS, in
    /// increasing order, none twice, and AS 0 only by itself. The list
    /// of a withdrawal is held to no rule: it is not used.
    pub fn list_error(announce: bool, providers: &[u32]) -> Option<AspaError> {
        if !announce {
            return None;
        }
        if providers.is_empty() {
            return Some(AspaError::NoProvider);
        }
        for pair in providers.windows(2) {
            if pair[0] == pair[1] {
                return Some(AspaError::Duplicate { asn: pair[1] });
            }
            if pair[0] > pair[1] {
                return Some(AspaError::Unordered { asn: pair[1] });
            }
        }
        // In increasing order AS 0 can only be the first.
        (providers[0] == 0 && providers.len() > 1).then_some(AspaError::AsZeroAmongOthers)
    }

    /// `b` is the whole PDU; its length is already known to be within
    /// the ASPA bounds.
    fn parse(header: Header, b: &[u8]) -> Result<Self, ParseError> {
        let bad = |error| ParseError::BadAspa { header, error };
        let (list, rest) = b[ASPA_MIN_LEN..].as_chunks::<4>();
        if !rest.is_empty() {
            return Err(bad(AspaError::RaggedLength));
        }
        // Flags is the header's third octet, as in a Router Key.
        let announce = b[2] & FLAG_ANNOUNCE != 0;
        let providers: Vec<u32> = list.iter().map(|asn| u32::from_be_bytes(*asn)).collect();
        if let Some(error) = Self::list_error(announce, &providers) {
            return Err(bad(error));
        }
        Ok(Self {
            announce,
            customer: be32(b, HEADER_LEN),
            providers,
        })
    }
}

/// Error Report PDU (RFC 8210 §5.11).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ErrorReport {
    /// The Error Code as sent; [`Self::error_code`] names it. Kept as a
    /// number so a code assigned after this codec was written survives.
    pub code: u16,
    /// The PDU the report is about, possibly truncated by the sender;
    /// empty for an error not tied to one PDU.
    pub pdu: Vec<u8>,
    /// Diagnostic text; empty if the sender gave none. Octets that are
    /// not UTF-8 are replaced, never rejected.
    pub text: String,
}

impl ErrorReport {
    /// A report of `code` about `erroneous` (pass an empty slice for an
    /// error not tied to one PDU). The text is cut to
    /// [`MAX_ERROR_TEXT_LEN`] octets at a character boundary, and the
    /// copy of the erroneous PDU is truncated so that the report itself
    /// fits [`MAX_PDU_LEN`].
    pub fn new(code: ErrorCode, erroneous: &[u8], text: &str) -> Self {
        let mut end = text.len().min(MAX_ERROR_TEXT_LEN);
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        let text = &text[..end];
        let room = MAX_PDU_LEN - ERROR_REPORT_MIN_LEN - text.len();
        Self {
            code: code.as_u16(),
            pdu: erroneous[..erroneous.len().min(room)].to_vec(),
            text: text.to_string(),
        }
    }

    /// The code by name, or `None` for a value this codec does not know.
    pub fn error_code(&self) -> Option<ErrorCode> {
        ErrorCode::from_u16(self.code)
    }

    /// The text as it can be put in a log line or on a terminal.
    ///
    /// The text is the peer's and nothing in it is to be trusted: a line
    /// feed would start a log line of the peer's making, an escape
    /// sequence would be obeyed by the terminal of whoever reads it. So
    /// every control character is replaced (U+FFFD) and the text is cut
    /// to [`MAX_ERROR_TEXT_LEN`] characters. NULs at its end are dropped
    /// first: caches written in C or Go send the text as a C string.
    pub fn printable_text(&self) -> String {
        self.text
            .trim_end_matches('\0')
            .chars()
            .take(MAX_ERROR_TEXT_LEN)
            .map(|c| {
                if c.is_control() {
                    char::REPLACEMENT_CHARACTER
                } else {
                    c
                }
            })
            .collect()
    }

    /// `b` is the whole PDU; its length is already known to be within
    /// the Error Report bounds.
    fn parse(header: Header, b: &[u8]) -> Result<Self, ParseError> {
        let bad = ParseError::BadErrorReport { header };
        // After the Length of Encapsulated PDU field come that many
        // octets and then the four octets of Length of Error Text.
        let after = b.len() - (HEADER_LEN + 4);
        let pdu_len = usize::try_from(be32(b, HEADER_LEN)).unwrap_or(usize::MAX);
        if pdu_len > after - 4 {
            return Err(bad);
        }
        let text_len_at = HEADER_LEN + 4 + pdu_len;
        let text_at = text_len_at + 4;
        let text_len = usize::try_from(be32(b, text_len_at)).unwrap_or(usize::MAX);
        if text_len != b.len() - text_at {
            return Err(bad);
        }
        Ok(Self {
            code: header.session,
            pdu: b[HEADER_LEN + 4..text_len_at].to_vec(),
            text: String::from_utf8_lossy(&b[text_at..]).into_owned(),
        })
    }
}

/// One RTR PDU, without its protocol version.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Pdu {
    /// Cache → router: the cache's data has changed and `serial` is its
    /// latest Serial Number. The only PDU a cache sends unprompted.
    SerialNotify {
        session_id: u16,
        serial: u32,
    },
    /// Router → cache: send what changed since `serial`.
    SerialQuery {
        session_id: u16,
        serial: u32,
    },
    /// Router → cache: send the whole database.
    ResetQuery,
    /// Cache → router: payload PDUs follow, closed by End of Data.
    CacheResponse {
        session_id: u16,
    },
    Ipv4Prefix(Ipv4Prefix),
    Ipv6Prefix(Ipv6Prefix),
    EndOfData(EndOfData),
    /// Cache → router, in answer to a Serial Query: no incremental update
    /// is possible; send a Reset Query.
    CacheReset,
    RouterKey(RouterKey),
    ErrorReport(ErrorReport),
    Aspa(Aspa),
}

impl Pdu {
    /// The PDU's type.
    pub fn pdu_type(&self) -> PduType {
        match self {
            Self::SerialNotify { .. } => PduType::SerialNotify,
            Self::SerialQuery { .. } => PduType::SerialQuery,
            Self::ResetQuery => PduType::ResetQuery,
            Self::CacheResponse { .. } => PduType::CacheResponse,
            Self::Ipv4Prefix(_) => PduType::Ipv4Prefix,
            Self::Ipv6Prefix(_) => PduType::Ipv6Prefix,
            Self::EndOfData(_) => PduType::EndOfData,
            Self::CacheReset => PduType::CacheReset,
            Self::RouterKey(_) => PduType::RouterKey,
            Self::ErrorReport(_) => PduType::ErrorReport,
            Self::Aspa(_) => PduType::Aspa,
        }
    }

    /// The value of the header's third and fourth octets.
    fn session_field(&self) -> u16 {
        match self {
            Self::SerialNotify { session_id, .. }
            | Self::SerialQuery { session_id, .. }
            | Self::CacheResponse { session_id } => *session_id,
            Self::EndOfData(eod) => eod.session_id,
            Self::RouterKey(key) => u16::from(flags(key.announce)) << 8,
            Self::Aspa(aspa) => u16::from(flags(aspa.announce)) << 8,
            Self::ErrorReport(report) => report.code,
            Self::ResetQuery | Self::Ipv4Prefix(_) | Self::Ipv6Prefix(_) | Self::CacheReset => 0,
        }
    }
}

fn flags(announce: bool) -> u8 {
    if announce { FLAG_ANNOUNCE } else { 0 }
}

fn verb(announce: bool) -> &'static str {
    if announce { "announce" } else { "withdraw" }
}

impl fmt::Display for Pdu {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = self.pdu_type().name();
        match self {
            Self::SerialNotify { session_id, serial }
            | Self::SerialQuery { session_id, serial } => {
                write!(f, "{name} session {session_id} serial {serial}")
            }
            Self::ResetQuery | Self::CacheReset => f.write_str(name),
            Self::CacheResponse { session_id } => write!(f, "{name} session {session_id}"),
            Self::Ipv4Prefix(p) => write!(
                f,
                "{name} {} {}/{} max {} AS{}",
                verb(p.announce),
                p.addr,
                p.prefix_len,
                p.max_len,
                p.asn
            ),
            Self::Ipv6Prefix(p) => write!(
                f,
                "{name} {} {}/{} max {} AS{}",
                verb(p.announce),
                p.addr,
                p.prefix_len,
                p.max_len,
                p.asn
            ),
            Self::EndOfData(eod) => {
                write!(f, "{name} session {} serial {}", eod.session_id, eod.serial)?;
                if let Some(t) = eod.timers {
                    write!(
                        f,
                        " refresh {} retry {} expire {}",
                        t.refresh, t.retry, t.expire
                    )?;
                }
                Ok(())
            }
            Self::RouterKey(key) => write!(
                f,
                "{name} {} AS{} key of {} octets",
                verb(key.announce),
                key.asn,
                key.spki.len()
            ),
            Self::ErrorReport(report) => {
                match report.error_code() {
                    Some(code) => write!(f, "{name} {} ({code})", report.code)?,
                    None => write!(f, "{name} {}", report.code)?,
                }
                let text = report.printable_text();
                if !text.is_empty() {
                    write!(f, ": {text}")?;
                }
                Ok(())
            }
            Self::Aspa(aspa) => {
                write!(f, "{name} {} AS{}", verb(aspa.announce), aspa.customer)?;
                if aspa.providers.is_empty() {
                    return Ok(());
                }
                // One line of a log, whatever the list holds.
                f.write_str(" providers")?;
                for asn in aspa.providers.iter().take(ASPA_SHOWN) {
                    write!(f, " {asn}")?;
                }
                if aspa.providers.len() > ASPA_SHOWN {
                    write!(f, " … ({} in all)", aspa.providers.len())?;
                }
                Ok(())
            }
        }
    }
}

/// How many Provider ASes of an ASPA PDU its one-line form names.
const ASPA_SHOWN: usize = 8;

/// One PDU with the protocol version it is sent in.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Packet {
    pub version: Version,
    pub pdu: Pdu,
}

impl Packet {
    pub fn new(version: Version, pdu: Pdu) -> Self {
        Self { version, pdu }
    }

    /// Parse `input` as exactly one PDU.
    ///
    /// For a byte stream, where PDUs arrive in pieces and back to back,
    /// use [`Self::decode`].
    pub fn parse(input: &[u8]) -> Result<Self, ParseError> {
        let truncated = |need| ParseError::Truncated {
            need,
            got: input.len(),
        };
        let header = Header::parse(input).ok_or(truncated(HEADER_LEN))?;
        let (version, typ, len) = header.check()?;
        if input.len() < len {
            return Err(truncated(len));
        }
        if input.len() > len {
            return Err(ParseError::TrailingBytes {
                header,
                extra: input.len() - len,
            });
        }
        Self::parse_body(header, version, typ, input)
    }

    /// Take one PDU off the front of a receive buffer.
    ///
    /// Returns `Ok(None)` while the PDU is incomplete: read more and call
    /// again. The header is checked as soon as its eight octets are
    /// there, so a bad version, type or Length is an error at once, not
    /// after the Length it claims has been buffered. On `Ok(Some(_))` the
    /// PDU's octets are consumed; on `Err(_)` the buffer is untouched, so
    /// the caller can still copy the offending PDU into an Error Report.
    pub fn decode(buf: &mut BytesMut) -> Result<Option<Self>, ParseError> {
        let Some(header) = Header::parse(buf) else {
            return Ok(None);
        };
        let (version, typ, len) = header.check()?;
        if buf.len() < len {
            return Ok(None);
        }
        let packet = Self::parse_body(header, version, typ, &buf[..len])?;
        buf.advance(len);
        Ok(Some(packet))
    }

    /// `b` is the whole PDU, of the length the header's checks allowed.
    fn parse_body(
        header: Header,
        version: Version,
        typ: PduType,
        b: &[u8],
    ) -> Result<Self, ParseError> {
        let session_id = header.session;
        let pdu = match typ {
            PduType::SerialNotify => Pdu::SerialNotify {
                session_id,
                serial: be32(b, HEADER_LEN),
            },
            PduType::SerialQuery => Pdu::SerialQuery {
                session_id,
                serial: be32(b, HEADER_LEN),
            },
            PduType::ResetQuery => Pdu::ResetQuery,
            PduType::CacheResponse => Pdu::CacheResponse { session_id },
            PduType::Ipv4Prefix => {
                let (prefix_len, max_len) = prefix_lengths(header, b, 32)?;
                Pdu::Ipv4Prefix(Ipv4Prefix {
                    announce: b[8] & FLAG_ANNOUNCE != 0,
                    addr: Ipv4Addr::new(b[12], b[13], b[14], b[15]),
                    prefix_len,
                    max_len,
                    asn: be32(b, 16),
                })
            }
            PduType::Ipv6Prefix => {
                let (prefix_len, max_len) = prefix_lengths(header, b, 128)?;
                let mut addr = [0u8; 16];
                addr.copy_from_slice(&b[12..28]);
                Pdu::Ipv6Prefix(Ipv6Prefix {
                    announce: b[8] & FLAG_ANNOUNCE != 0,
                    addr: Ipv6Addr::from(addr),
                    prefix_len,
                    max_len,
                    asn: be32(b, 28),
                })
            }
            PduType::EndOfData => Pdu::EndOfData(EndOfData {
                session_id,
                serial: be32(b, HEADER_LEN),
                timers: match version {
                    Version::V0 => None,
                    Version::V1 | Version::V2 => Some(Timers {
                        refresh: be32(b, 12),
                        retry: be32(b, 16),
                        expire: be32(b, 20),
                    }),
                },
            }),
            PduType::CacheReset => Pdu::CacheReset,
            PduType::RouterKey => {
                let mut ski = [0u8; SKI_LEN];
                ski.copy_from_slice(&b[HEADER_LEN..HEADER_LEN + SKI_LEN]);
                Pdu::RouterKey(RouterKey {
                    // Flags is the header's third octet here.
                    announce: b[2] & FLAG_ANNOUNCE != 0,
                    ski,
                    asn: be32(b, HEADER_LEN + SKI_LEN),
                    spki: b[ROUTER_KEY_MIN_LEN..].to_vec(),
                })
            }
            PduType::ErrorReport => Pdu::ErrorReport(ErrorReport::parse(header, b)?),
            PduType::Aspa => Pdu::Aspa(Aspa::parse(header, b)?),
        };
        Ok(Self { version, pdu })
    }

    /// Octets [`Self::emit`] writes for this packet.
    pub fn wire_len(&self) -> usize {
        match &self.pdu {
            Pdu::SerialNotify { .. } | Pdu::SerialQuery { .. } => SERIAL_LEN,
            Pdu::ResetQuery | Pdu::CacheResponse { .. } | Pdu::CacheReset => BARE_LEN,
            Pdu::Ipv4Prefix(_) => IPV4_PREFIX_LEN,
            Pdu::Ipv6Prefix(_) => IPV6_PREFIX_LEN,
            Pdu::EndOfData(_) => match self.version {
                Version::V0 => END_OF_DATA_V0_LEN,
                Version::V1 | Version::V2 => END_OF_DATA_V1_LEN,
            },
            Pdu::RouterKey(key) => ROUTER_KEY_MIN_LEN + key.spki.len(),
            Pdu::Aspa(aspa) => ASPA_MIN_LEN + 4 * aspa.providers.len(),
            Pdu::ErrorReport(report) => ERROR_REPORT_MIN_LEN + report.pdu.len() + report.text.len(),
        }
    }

    /// Append the packet's wire form to `buf`.
    ///
    /// Emitting does not validate: it writes a Router Key in version 0, a
    /// prefix whose max length is below its prefix length, an ASPA whose
    /// providers are out of order, or a PDU longer than [`MAX_PDU_LEN`]
    /// as told, which is what a test needs to send a receiver something
    /// wrong. [`Self::parse`] is where the rules are enforced.
    pub fn emit(&self, buf: &mut BytesMut) {
        let len = self.wire_len();
        buf.reserve(len);
        buf.put_u8(self.version.as_u8());
        buf.put_u8(self.pdu.pdu_type().as_u8());
        buf.put_u16(self.pdu.session_field());
        buf.put_u32(len as u32);
        match &self.pdu {
            Pdu::SerialNotify { serial, .. } | Pdu::SerialQuery { serial, .. } => {
                buf.put_u32(*serial);
            }
            Pdu::ResetQuery | Pdu::CacheResponse { .. } | Pdu::CacheReset => {}
            Pdu::Ipv4Prefix(p) => {
                buf.put_slice(&[flags(p.announce), p.prefix_len, p.max_len, 0]);
                buf.put_slice(&p.addr.octets());
                buf.put_u32(p.asn);
            }
            Pdu::Ipv6Prefix(p) => {
                buf.put_slice(&[flags(p.announce), p.prefix_len, p.max_len, 0]);
                buf.put_slice(&p.addr.octets());
                buf.put_u32(p.asn);
            }
            Pdu::EndOfData(eod) => {
                buf.put_u32(eod.serial);
                if self.version >= Version::V1 {
                    let timers = eod.timers.unwrap_or_default();
                    buf.put_u32(timers.refresh);
                    buf.put_u32(timers.retry);
                    buf.put_u32(timers.expire);
                }
            }
            Pdu::RouterKey(key) => {
                buf.put_slice(&key.ski);
                buf.put_u32(key.asn);
                buf.put_slice(&key.spki);
            }
            Pdu::ErrorReport(report) => {
                buf.put_u32(report.pdu.len() as u32);
                buf.put_slice(&report.pdu);
                buf.put_u32(report.text.len() as u32);
                buf.put_slice(report.text.as_bytes());
            }
            Pdu::Aspa(aspa) => {
                buf.put_u32(aspa.customer);
                for asn in &aspa.providers {
                    buf.put_u32(*asn);
                }
            }
        }
    }
}

impl fmt::Display for Packet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "v{} {}", self.version, self.pdu)
    }
}

/// The Prefix Length and Max Length octets of a prefix PDU, checked
/// against `prefix length <= max length <= bits`.
fn prefix_lengths(header: Header, b: &[u8], bits: u8) -> Result<(u8, u8), ParseError> {
    let (prefix_len, max_len) = (b[9], b[10]);
    if prefix_len > max_len || max_len > bits {
        return Err(ParseError::BadPrefixLength {
            header,
            prefix_len,
            max_len,
            bits,
        });
    }
    Ok((prefix_len, max_len))
}
