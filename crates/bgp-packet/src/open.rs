use std::fmt;
use std::net::Ipv4Addr;

use bytes::{BufMut, BytesMut};
use nom::IResult;
use nom::error::{ErrorKind, make_error};
use nom_derive::*;

use crate::{BgpCap, BgpHeader, BgpParseError, CapabilityPacket, many0_complete};

pub const BGP_VERSION: u8 = 4;

#[derive(Debug, PartialEq, NomBE)]
pub struct OpenPacket {
    pub header: BgpHeader,
    pub version: u8,
    pub asn: u16,
    pub hold_time: u16,
    pub bgp_id: [u8; 4],
    pub opt_param_len: u8,
    #[nom(Ignore)]
    pub bgp_cap: BgpCap,
}

#[derive(Debug, PartialEq, NomBE)]
pub struct OpenExtended {
    pub non_ext_op_type: u8,
    pub ext_opt_parm_len: u16,
}

impl OpenPacket {
    pub fn new(
        header: BgpHeader,
        asn: u16,
        hold_time: u16,
        router_id: &Ipv4Addr,
        bgp_cap: BgpCap,
    ) -> OpenPacket {
        OpenPacket {
            header,
            version: BGP_VERSION,
            asn,
            hold_time,
            bgp_id: router_id.octets(),
            opt_param_len: 0,
            bgp_cap,
        }
    }

    pub fn parse_packet(input: &[u8]) -> IResult<&[u8], OpenPacket> {
        Self::parse_wire(input)
            .map_err(|_| nom::Err::Error(make_error(input, ErrorKind::LengthValue)))
    }

    // Preserve unsupported parameter types for the session's NOTIFICATION.
    pub(crate) fn parse_wire(input: &[u8]) -> Result<(&[u8], Self), BgpParseError> {
        let (input, mut packet) = OpenPacket::parse_be(input)?;
        // RFC 9072 §2: the first parameter type selects the encoding.
        // A classic length of 255 is valid, as is a shorter extended OPEN.
        let extended = packet.opt_param_len != 0 && input.first() == Some(&255);
        let (input, len) = if extended {
            let (input, ext) = OpenExtended::parse_be(input)?;
            (input, ext.ext_opt_parm_len)
        } else {
            (input, u16::from(packet.opt_param_len))
        };
        if input.len() != usize::from(len) {
            return Err(nom::Err::Error(make_error(input, ErrorKind::LengthValue)).into());
        }
        let mut params = input;
        let mut groups = Vec::new();
        while !params.is_empty() {
            let (rest, typ) = u8::parse_be(params)?;
            if typ != 2 {
                return Err(BgpParseError::UnsupportedOpenParameter(typ));
            }
            let (rest, len) = if extended {
                u16::parse_be(rest)?
            } else {
                let (rest, len) = u8::parse_be(rest)?;
                (rest, u16::from(len))
            };
            let (next, value) = packet_utils::safe_split_at(rest, usize::from(len))?;
            let (remaining, caps) = many0_complete(CapabilityPacket::parse_cap).parse(value)?;
            if !remaining.is_empty() {
                return Err(nom::Err::Error(make_error(remaining, ErrorKind::LengthValue)).into());
            }
            groups.push(caps);
            params = next;
        }
        packet.bgp_cap = BgpCap::from(groups);
        Ok((params, packet))
    }
}

impl From<OpenPacket> for BytesMut {
    fn from(open: OpenPacket) -> Self {
        let mut buf = BytesMut::new();
        let header: BytesMut = open.header.into();
        buf.put(&header[..]);
        buf.put_u8(open.version);
        buf.put_u16(open.asn);
        buf.put_u16(open.hold_time);
        buf.put(&open.bgp_id[..]);

        // Opt param buffer.
        let mut opt_buf = BytesMut::new();
        open.bgp_cap.emit(&mut opt_buf);

        if opt_buf.len() < 255 {
            buf.put_u8(opt_buf.len() as u8);
        } else {
            // Keep the classic form when grouping capabilities (RFC 5492
            // §4) saves enough space. Older zebra-rs decoders treat even
            // 255 as an extended marker, so favor lengths below that.
            opt_buf.clear();
            open.bgp_cap.emit_grouped(&mut opt_buf);
            if opt_buf.len() + 2 <= 255 {
                buf.put_u8((opt_buf.len() + 2) as u8);
                buf.put_u8(2);
                buf.put_u8(opt_buf.len() as u8);
            } else {
                // RFC 9072 §2 widens parameter lengths, never capability lengths.
                buf.put_u8(255);
                buf.put_u8(255);
                buf.put_u16((3 + opt_buf.len()) as u16);
                buf.put_u8(2);
                buf.put_u16(opt_buf.len() as u16);
            }
        }
        buf.put(&opt_buf[..]);

        const LENGTH_POS: std::ops::Range<usize> = 16..18;
        let length: u16 = buf.len() as u16;
        buf[LENGTH_POS].copy_from_slice(&length.to_be_bytes());

        buf
    }
}

impl fmt::Display for OpenPacket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "Open Message:")?;
        write!(f, "{}", self.bgp_cap)?;
        Ok(())
    }
}
