//! RFC 2741 framing. Masters can use either byte order. We send network order.
use bytes::{Buf, BufMut};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, ErrorKind::InvalidData};
use std::ops::Bound::{Excluded, Included, Unbounded};
use tokio::io::{AsyncRead, AsyncReadExt};

pub type Oid = Vec<u32>;
#[derive(Debug, PartialEq)]
pub enum Value {
    Integer(i32),
    Octets(Vec<u8>),
    Address([u8; 4]),
    Counter(u32),
    Gauge(u32),
    Object(Oid),
    NoObject,
    NoInstance,
    End,
}

#[derive(Default)]
pub struct Mib {
    pub objects: BTreeSet<Oid>,
    pub entries: BTreeMap<Oid, Value>,
}

pub const OPEN: u8 = 1;
pub const CLOSE: u8 = 2;
pub const REGISTER: u8 = 3;
pub const UNREGISTER: u8 = 4;
const GET: u8 = 5;
const NEXT: u8 = 6;
const BULK: u8 = 7;
const TEST_SET: u8 = 8;
const CLEANUP_SET: u8 = 11;
pub const NOTIFY: u8 = 12;
const PING: u8 = 13;
pub const RESPONSE: u8 = 18;
const LIMIT: usize = 65536;
const NAMED: u8 = 8;
const NETWORK: u8 = 16;

pub struct Frame {
    pub kind: u8,
    pub session: u32,
    pub transaction: u32,
    pub packet: u32,
    pub payload: Vec<u8>,
    flags: u8,
}

impl Frame {
    pub fn new(kind: u8, session: u32, packet: u32) -> Self {
        Self {
            kind,
            session,
            transaction: 0,
            packet,
            payload: vec![],
            flags: NETWORK,
        }
    }
    // RFC 2741 section 6.1.1. The context precedes the rest of the payload.
    pub fn set_context(&mut self, context: &str) {
        if !context.is_empty() {
            self.flags |= NAMED;
            octets(&mut self.payload, context.as_bytes());
        }
    }

    // A session serves one context. Leave the flag set on mismatches so
    // answer() returns unsupportedContext without reading another VRF's MIB.
    pub fn check_context(&mut self, context: &str) -> io::Result<()> {
        if self.flags & NAMED == 0 {
            if !context.is_empty() && !matches!(self.kind, PING | CLOSE | RESPONSE) {
                self.flags |= NAMED;
            }
            return Ok(());
        }
        let length = self.input().word()? as usize;
        let end = 4usize.checked_add(length).ok_or(InvalidData)?;
        let value = self.payload.get(4..end).ok_or(InvalidData)?;
        if !context.is_empty() && value == context.as_bytes() {
            self.payload.drain(..end.next_multiple_of(4));
            self.flags &= !NAMED;
        }
        Ok(())
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut data = vec![1, self.kind, NETWORK | (self.flags & NAMED), 0];
        for n in [
            self.session,
            self.transaction,
            self.packet,
            self.payload.len() as u32,
        ] {
            data.put_u32(n);
        }
        data.extend_from_slice(&self.payload);
        data
    }
    pub async fn read(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<Self> {
        let mut header = [0; 20];
        reader.read_exact(&mut header).await?;
        let [version, kind, flags, ..] = header;
        let mut input = Input {
            bytes: &header[4..],
            network: flags & NETWORK != 0,
        };
        let session = input.word()?;
        let transaction = input.word()?;
        let packet = input.word()?;
        let len = input.word()? as usize;
        if version != 1 || len > LIMIT || !len.is_multiple_of(4) {
            return Err(InvalidData.into());
        }
        let mut payload = vec![0; len];
        reader.read_exact(&mut payload).await?;
        Ok(Self {
            kind,
            session,
            transaction,
            packet,
            payload,
            flags,
        })
    }
    pub fn check(&self, packet: u32) -> io::Result<()> {
        if self.kind != RESPONSE || self.packet != packet || self.payload.len() < 8 {
            return Err(InvalidData.into());
        }
        let mut input = self.input();
        input.word()?;
        let error = input.short()?;
        if error != 0 {
            return Err(io::Error::other(format!("AgentX error {error}")));
        }
        Ok(())
    }
    fn input(&self) -> Input<'_> {
        Input {
            bytes: &self.payload,
            network: self.flags & NETWORK != 0,
        }
    }
    pub fn answer(&self, mib: Option<&Mib>) -> io::Result<Option<Self>> {
        if self.kind == CLEANUP_SET {
            return Ok(None);
        }
        let mut reply = Self::new(RESPONSE, self.session, self.packet);
        reply.transaction = self.transaction;
        reply.payload.resize(8, 0);
        let (error, index): (u16, u16) = if self.flags & NAMED != 0 {
            (262, 0)
        } else {
            match self.kind {
                PING | CLOSE => (0, 0),
                TEST_SET => (17, 1), // notWritable
                GET | NEXT | BULK => match mib {
                    None => (5, 0), // genErr
                    Some(mib) if self.query(mib, &mut reply.payload)? => (0, 0),
                    Some(_) => {
                        reply.payload.truncate(8);
                        (1, 0)
                    } // tooBig
                },
                _ => (267, 0),
            }
        };
        reply.payload[4..6].copy_from_slice(&error.to_be_bytes());
        reply.payload[6..8].copy_from_slice(&index.to_be_bytes());
        Ok(Some(reply))
    }
    fn query(&self, mib: &Mib, out: &mut Vec<u8>) -> io::Result<bool> {
        let mut input = self.input();
        let (single, repeat) = if self.kind == BULK {
            (input.short()? as usize, input.short()?)
        } else {
            (usize::MAX, 0)
        };
        let mut ranges = vec![];
        while !input.bytes.is_empty() {
            let (start, inclusive) = input.oid()?;
            let (end, _) = input.oid()?;
            ranges.push((start, inclusive, end));
            if ranges.len() > 1024 {
                return Ok(false);
            }
        }
        let split = single.min(ranges.len());
        for (start, inclusive, end) in &ranges[..split] {
            if self.kind == GET {
                let missing = if mib.objects.iter().any(|object| start.starts_with(object)) {
                    Value::NoInstance
                } else {
                    Value::NoObject
                };
                bind(out, start, mib.entries.get(start).unwrap_or(&missing));
            } else {
                mib.next(out, start, *inclusive, end);
            }
            if out.len() > LIMIT {
                return Ok(false);
            }
        }
        for _ in 0..repeat {
            let mut exhausted = true;
            for (start, inclusive, end) in &mut ranges[split..] {
                if let Some(next) = mib.next(out, start, *inclusive, end) {
                    start.clone_from(next);
                    *inclusive = false;
                    exhausted = false;
                }
                if out.len() > LIMIT {
                    return Ok(false);
                }
            }
            if exhausted {
                break;
            }
        }
        Ok(true)
    }
}
impl Mib {
    fn next(&self, out: &mut Vec<u8>, start: &Oid, inclusive: bool, end: &Oid) -> Option<&Oid> {
        let bound = if inclusive {
            Included(start)
        } else {
            Excluded(start)
        };
        if let Some((oid, value)) = self.entries.range::<Oid, _>((bound, Unbounded)).next()
            && (end.is_empty() || oid < end)
        {
            bind(out, oid, value);
            return Some(oid);
        }
        bind(out, start, &Value::End);
        None
    }
}
struct Input<'a> {
    bytes: &'a [u8],
    network: bool,
}
impl Input<'_> {
    fn short(&mut self) -> io::Result<u16> {
        if self.bytes.len() < 2 {
            return Err(InvalidData.into());
        }
        Ok(if self.network {
            self.bytes.get_u16()
        } else {
            self.bytes.get_u16_le()
        })
    }
    fn word(&mut self) -> io::Result<u32> {
        if self.bytes.len() < 4 {
            return Err(InvalidData.into());
        }
        Ok(if self.network {
            self.bytes.get_u32()
        } else {
            self.bytes.get_u32_le()
        })
    }
    fn oid(&mut self) -> io::Result<(Oid, bool)> {
        let &[length, prefix, include, _, ref rest @ ..] = self.bytes else {
            return Err(InvalidData.into());
        };
        self.bytes = rest;
        let mut oid = if prefix == 0 {
            vec![]
        } else {
            vec![1, 3, 6, 1, prefix as u32]
        };
        if oid.len() + length as usize > 128 {
            return Err(InvalidData.into());
        }
        for _ in 0..length {
            oid.push(self.word()?);
        }
        Ok((oid, include != 0))
    }
}

pub fn oid(out: &mut Vec<u8>, name: &[u32]) {
    out.extend_from_slice(&[name.len() as u8, 0, 0, 0]);
    for &n in name {
        out.put_u32(n);
    }
}
pub fn octets(out: &mut Vec<u8>, value: &[u8]) {
    out.put_u32(value.len() as u32);
    out.extend_from_slice(value);
    out.resize(out.len().next_multiple_of(4), 0);
}
pub fn bind(out: &mut Vec<u8>, name: &[u32], value: &Value) {
    use Value::*;
    out.put_u16(match value {
        Integer(_) => 2,
        Octets(_) => 4,
        Object(_) => 6,
        Address(_) => 64,
        Counter(_) => 65,
        Gauge(_) => 66,
        NoObject => 128,
        NoInstance => 129,
        End => 130,
    });
    out.put_u16(0);
    oid(out, name);
    match value {
        Integer(n) => out.put_i32(*n),
        Counter(n) | Gauge(n) => out.put_u32(*n),
        Octets(b) => octets(out, b),
        Address(b) => octets(out, b),
        Object(o) => oid(out, o),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(request: &Frame, mib: &Mib) -> Vec<u8> {
        request.answer(Some(mib)).unwrap().unwrap().payload
    }

    #[test]
    fn bulk_numeric_order_inclusive_and_exclusive_bounds() {
        let mut mib = Mib::default();
        for n in [10, 9, 11] {
            mib.entries.insert(vec![2, n], Value::Counter(n));
        }
        let mut request = Frame::new(BULK, 1, 1);
        request.payload.extend([0, 1, 0, 10]);
        oid(&mut request.payload, &[2]);
        oid(&mut request.payload, &[]);
        let offset = request.payload.len();
        oid(&mut request.payload, &[2, 9]);
        request.payload[offset + 2] = 1;
        oid(&mut request.payload, &[2, 11]);
        let mut expected = vec![0; 8];
        for n in [9, 9, 10] {
            bind(&mut expected, &[2, n], &Value::Counter(n));
        }
        bind(&mut expected, &[2, 10], &Value::End);
        assert_eq!(response(&request, &mib), expected);
    }

    #[tokio::test]
    async fn named_context_is_required_and_must_match() {
        let mut mib = Mib::default();
        mib.entries.insert(vec![1], Value::Integer(42));
        for (sent, expected) in [
            ("blue1", "blue1"),
            ("blue1", "blue2"),
            ("", "blue1"),
            ("blue1", ""),
        ] {
            let mut request = Frame::new(GET, 7, 1);
            request.set_context(sent);
            oid(&mut request.payload, &[1]);
            oid(&mut request.payload, &[]);
            let mut request = Frame::read(&mut request.encode().as_slice()).await.unwrap();
            request.check_context(expected).unwrap();
            let answer = response(&request, &mib);
            if sent == expected {
                let mut ok = vec![0; 8];
                bind(&mut ok, &[1], &Value::Integer(42));
                assert_eq!(answer, ok);
            } else {
                assert_eq!(answer, [0, 0, 0, 0, 1, 6, 0, 0]); // unsupportedContext (262)
            }
        }
        let mut bad = Frame::new(GET, 7, 1);
        bad.set_context("blue");
        bad.payload.truncate(6);
        assert!(bad.check_context("blue").is_err());
    }

    #[test]
    fn sparse_get_stale_data_and_read_only_set() {
        let mut mib = Mib::default();
        mib.objects.insert(vec![2]);
        let mut request = Frame::new(GET, 1, 1);
        oid(&mut request.payload, &[2, 0]);
        oid(&mut request.payload, &[]);
        oid(&mut request.payload, &[3, 0]);
        oid(&mut request.payload, &[]);
        let mut expected = vec![0; 8];
        bind(&mut expected, &[2, 0], &Value::NoInstance);
        bind(&mut expected, &[3, 0], &Value::NoObject);
        assert_eq!(response(&request, &mib), expected);
        assert_eq!(request.answer(None).unwrap().unwrap().payload[5], 5);
        request.kind = TEST_SET;
        assert_eq!(&response(&request, &mib)[4..], &[0, 17, 0, 1]);
        request.kind = CLEANUP_SET;
        assert!(request.answer(None).unwrap().is_none());
    }

    #[tokio::test]
    async fn little_endian_prefix_and_bad_frames() {
        let mut bytes = vec![1, NEXT, 0, 0];
        for n in [99, 100, 101, 12] {
            bytes.put_u32_le(n);
        }
        bytes.extend([1, 2, 0, 0, 15, 0, 0, 0, 0, 0, 0, 0]);
        let mut request = Frame::read(&mut bytes.as_slice()).await.unwrap();
        assert_eq!(request.session, 99);
        assert_eq!(request.input().oid().unwrap().0, [1, 3, 6, 1, 2, 15]);
        request.payload.truncate(4);
        assert!(request.answer(Some(&Mib::default())).is_err());
        bytes[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(Frame::read(&mut bytes.as_slice()).await.is_err());
    }
}
