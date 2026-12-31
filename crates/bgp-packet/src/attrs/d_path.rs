//! RFC 10039 §4 Domain Path (D-PATH) path attribute (type code 36).
//!
//! Optional transitive: the domains a VPN or EVPN route has crossed, the
//! last one first. A gateway PE that takes a route from one domain to
//! another puts the domain it came from in front, and finds a route that
//! comes back by a domain of its own in the list. This module is only the
//! codec; which routes may carry the attribute is checked where the whole
//! UPDATE is known (`UpdatePacket::parse_packet`).

use std::fmt;

use bytes::{BufMut, BytesMut};
use nom::error::{ErrorKind, make_error};

use crate::{AttrEmitter, AttrFlags, AttrType, ParseBe};

/// Octets of one domain: DOMAIN-ID (4 + 2) and ISF_SAFI_TYPE (1).
const DOMAIN_LEN: usize = 7;

/// One domain, `<DOMAIN-ID:ISF_SAFI_TYPE>`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DPathDomain {
    /// Global Administrator of the DOMAIN-ID.
    pub global: u32,
    /// Local Administrator of the DOMAIN-ID.
    pub local: u16,
    /// The SAFI the gateway received the route with; 0 for a route of its
    /// own. It informs, and any value is accepted.
    pub safi_type: u8,
}

/// `6500:1:EVPN`, the RFC's own notation.
impl fmt::Display for DPathDomain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}:", self.global, self.local)?;
        match self.safi_type {
            0 => write!(f, "LOCAL"),
            70 => write!(f, "EVPN"),
            128 => write!(f, "IPVPN"),
            other => write!(f, "{other}"),
        }
    }
}

/// The segments of 1 to 255 domains, as received: a route that is relayed
/// keeps them.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DPath {
    segments: Vec<Vec<DPathDomain>>,
}

impl DPath {
    /// The D-PATH of a route that crossed `domain` alone.
    pub fn new(domain: DPathDomain) -> Self {
        Self {
            segments: vec![vec![domain]],
        }
    }

    /// Put `domain` in front, in a segment of its own when the first one has
    /// no room (its length is one octet).
    pub fn prepend(&mut self, domain: DPathDomain) {
        match self.segments.first_mut() {
            Some(first) if first.len() < usize::from(u8::MAX) => first.insert(0, domain),
            _ => self.segments.insert(0, vec![domain]),
        }
    }

    /// Every domain, the last one the route crossed first.
    pub fn domains(&self) -> impl Iterator<Item = &DPathDomain> {
        self.segments.iter().flatten()
    }
}

impl ParseBe<DPath> for DPath {
    /// §4, point 7: an attribute without a segment, a segment without a
    /// domain, and one that ends past the attribute are malformed. The
    /// caller maps the error to treat-as-withdraw
    /// (`attr_malformation_is_withdraw`).
    fn parse_be(input: &[u8]) -> nom::IResult<&[u8], DPath> {
        let malformed = || nom::Err::Error(make_error(input, ErrorKind::LengthValue));
        let mut segments = Vec::new();
        let mut rest = input;
        while let Some((&count, after)) = rest.split_first() {
            if count == 0 {
                return Err(malformed());
            }
            let (domains, after) = after
                .split_at_checked(usize::from(count) * DOMAIN_LEN)
                .ok_or_else(malformed)?;
            segments.push(
                domains
                    .as_chunks::<DOMAIN_LEN>()
                    .0
                    .iter()
                    .map(|d| DPathDomain {
                        global: u32::from_be_bytes([d[0], d[1], d[2], d[3]]),
                        local: u16::from_be_bytes([d[4], d[5]]),
                        safi_type: d[6],
                    })
                    .collect(),
            );
            rest = after;
        }
        if segments.is_empty() {
            return Err(malformed());
        }
        Ok((rest, DPath { segments }))
    }
}

impl AttrEmitter for DPath {
    fn attr_flags(&self) -> AttrFlags {
        AttrFlags::new().with_optional(true).with_transitive(true)
    }

    fn attr_type(&self) -> AttrType {
        AttrType::DPath
    }

    fn len(&self) -> Option<usize> {
        Some(self.segments.iter().map(|s| 1 + s.len() * DOMAIN_LEN).sum())
    }

    fn emit(&self, buf: &mut BytesMut) {
        for segment in &self.segments {
            buf.put_u8(segment.len() as u8);
            for domain in segment {
                buf.put_u32(domain.global);
                buf.put_u16(domain.local);
                buf.put_u8(domain.safi_type);
            }
        }
    }
}

impl fmt::Display for DPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, domain) in self.domains().enumerate() {
            if i > 0 {
                write!(f, " ")?;
            }
            write!(f, "{domain}")?;
        }
        Ok(())
    }
}
