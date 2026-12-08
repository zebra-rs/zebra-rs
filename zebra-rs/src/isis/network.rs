use std::io::{ErrorKind, IoSlice, IoSliceMut};
use std::os::fd::AsRawFd;
use std::sync::Arc;

use bytes::BytesMut;
use nix::sys::socket::{self, LinkAddr};
use socket2::Socket;
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};

use netlink_packet_route::link::LinkFlags;

use isis_packet::IsisType;

use crate::isis_info;
use crate::log_limit::{LOG_INTERVAL, LogLimit, ifname};
use crate::rib::MacAddr;

use super::lsp::{Packet, PacketMessage};
use super::socket::{link_is_gone, send_frame};
use super::{Level, Message};

fn hexdump(data: &[u8]) {
    for (i, chunk) in data.chunks(16).enumerate() {
        // offset
        print!("{:08X}: ", i * 16);

        // hex bytes
        for byte in chunk {
            print!("{:02X} ", byte);
        }
        // pad last line if short
        for _ in 0..(16 - chunk.len()) {
            print!("   ");
        }

        // ASCII representation
        let ascii: String = chunk
            .iter()
            .map(|b| {
                if b.is_ascii_graphic() {
                    *b as char
                } else {
                    '.'
                }
            })
            .collect();
        println!("|{ascii}|");
    }
}

/// The IS-IS PDU of a frame the socket filter has let through.
///
/// The filter (`ISIS_BPF_FILTER`) has two arms, and they pass two
/// shapes of frame:
///
/// - on an Ethernet-like link the PDU follows the three octets of the
///   802.2 LLC header, `FE FE 03`;
/// - on a GRE tunnel OSI is carried under protocol type 0x00FE with no
///   LLC header at all (RFC 1701): the frame *is* the PDU, and begins
///   with the IS-IS discriminator 0x83.
///
/// A bare PDU cannot begin with `FE FE`, so the first two octets tell
/// the two apart, as they do in the filter. Taking three octets off
/// every frame misread every PDU of the second shape, and panicked on a
/// frame of two octets, of which the filter asks no more than a first
/// octet of 0x83: one such frame ended the link's read task. The kernel
/// delivers one on a tunnel whose GRE header is twelve octets or more
/// (a key and a checksum, say); with a shorter header its GRE demux
/// wants more payload than that.
fn pdu(frame: &[u8]) -> &[u8] {
    if frame.len() >= LLC_HDR.len() && frame[..2] == LLC_HDR[..2] {
        &frame[LLC_HDR.len()..]
    } else {
        frame
    }
}

/// Whether a PDU that has parsed passes the check of the LSP checksum.
/// `input` is the PDU as it was received.
///
/// Only an LSP has that checksum, and only an LSP with Remaining
/// Lifetime left is checked. A purge is the header of the LSP it purges,
/// with no lifetime. In ISO 10589 it keeps the checksum of that LSP,
/// which was computed over the whole of it and does not check over the
/// header alone, and the standard has the check succeed for it
/// (7.3.16.4). A purge may also arrive with a zero checksum, or with one
/// computed over the header, which is what FRR and zebra-rs send. All
/// three are purges, and the lifetime that makes them one is outside
/// the checksum in any case.
///
/// Every LSP used to be checked. A purge was taken only with a checksum
/// computed over what was left of it, and dropped otherwise, without a
/// word: the LSP it purged stayed until its own lifetime ran out.
///
/// An LSP with lifetime left must check, and zero is not a checksum: the
/// arithmetic never yields one. ISO 10589 7.3.14.2 i has such an LSP
/// read as a purge; RFC 3719 7 found that disruptive and has it
/// discarded as a checksum error, which is what is done here. The test
/// is spelled out because octets of zero and of 255 count the same in
/// the sum: an LSP whose checksum would be FFFF checks with 0000 in
/// its place.
fn lsp_checksum_passes(packet: &isis_packet::IsisPacket, input: &[u8]) -> bool {
    use isis_packet::IsisPdu;

    let (IsisPdu::L1Lsp(lsp) | IsisPdu::L2Lsp(lsp)) = &packet.pdu else {
        return true;
    };
    if lsp.hold_time == 0 {
        return true;
    }
    lsp.checksum != 0 && isis_packet::is_valid_checksum(input)
}

pub async fn read_packet(sock: Arc<AsyncFd<Socket>>, tx: UnboundedSender<Message>) {
    let mut buf = [0u8; 1024 * 16];
    let mut iov = [IoSliceMut::new(&mut buf)];

    loop {
        let _ = sock
            .async_io(Interest::READABLE, |sock| {
                let msg = socket::recvmsg::<LinkAddr>(
                    sock.as_raw_fd(),
                    &mut iov,
                    None,
                    socket::MsgFlags::empty(),
                )?;

                let Some(addr) = msg.address else {
                    return Err(ErrorKind::UnexpectedEof.into());
                };

                let Some(input) = msg.iovs().next() else {
                    return Err(ErrorKind::UnexpectedEof.into());
                };
                let input = pdu(input);
                let Ok(mut packet) = isis_packet::parse(input) else {
                    isis_info!(
                        "Error Packet parse on {} len {}",
                        addr.ifindex(),
                        input.len(),
                    );
                    hexdump(input);
                    return Err(ErrorKind::UnexpectedEof.into());
                };

                if !lsp_checksum_passes(&packet.1, input) {
                    return Err(ErrorKind::UnexpectedEof.into());
                }
                // Always preserve the raw PDU bytes — the auth-verify
                // path reads them to recompute HMAC against the exact
                // byte sequence the peer signed, and the existing LSP
                // install path needs them too.
                packet.1.bytes = input.to_vec();

                let mac = addr.addr().map(MacAddr::from);

                let _ = tx.send(Message::Recv(packet.1, addr.ifindex() as u32, mac));
                Ok(())
            })
            .await;
    }
}

pub const LLC_HDR: [u8; 3] = [0xFE, 0xFE, 0x03];
pub const L1_ISS: [u8; 6] = [0x01, 0x80, 0xC2, 0x00, 0x00, 0x14];
pub const L2_ISS: [u8; 6] = [0x01, 0x80, 0xC2, 0x00, 0x00, 0x15];
pub const P2P_ISS: [u8; 6] = [0x09, 0x00, 0x2B, 0x00, 0x00, 0x05];

/// Largest value the IEEE 802.3 length/type field can carry as a
/// *length*. A receiver reads anything above this as an EtherType, so a
/// longer LLC frame cannot state its length there at all.
const ETHER_MAX_LEN: usize = 1500;

/// The "jumbo LLC" EtherType: an 802.2 LLC frame whose payload is too
/// long for the 802.3 length field. Introduced for exactly this case —
/// IS-IS Hellos padded to an MTU above 1500 and extended-size LSPs — and
/// retroactively standardised by IEEE 802.1AC-2016/Cor 1-2018.
pub const ETH_P_JUMBO_LLC: u16 = 0x8870;

/// The Ethernet length/type field for an LLC frame whose payload (LLC
/// header + IS-IS PDU) is `payload_len` bytes.
///
/// Up to 1500 bytes this is the payload length, the plain 802.3 form
/// every IS-IS implementation emits for unpadded PDUs. Above 1500 the
/// length no longer fits the field — a receiver classifies any value
/// from 1536 up as an EtherType — so the frame must be marked with the
/// jumbo LLC EtherType instead and its real length taken from the PDU
/// length field.
///
/// Sending the raw length regardless (what zebra-rs did before, and what
/// FRR still does) produces frames stamped with a nonsense EtherType
/// such as 0x0FEE. Linux delivers them anyway — `AF_PACKET` plus a BPF
/// filter that matches the LLC bytes never looks at the field — so
/// zebra-rs↔zebra-rs and zebra-rs↔FRR adjacencies came up on jumbo
/// links and hid the bug. Peers that classify ingress frames by
/// EtherType (Cisco, Juniper, and other ASIC-style pipelines) drop them,
/// which shows up as an adjacency stuck in Init/Down on a jumbo-MTU
/// link while ordinary traffic and small PDUs pass.
fn llc_length_type(payload_len: usize) -> u16 {
    if payload_len > ETHER_MAX_LEN {
        ETH_P_JUMBO_LLC
    } else {
        payload_len as u16
    }
}

/// The GRE protocol type of OSI (RFC 1701): what a tunnel carries an
/// IS-IS PDU under, and what the socket filter's second arm asks for.
pub const GRE_PROTO_OSI: u16 = 0x00FE;

/// How a link carries an IS-IS PDU: what goes before it in the frame,
/// and what the frame says it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Framing {
    /// An IEEE 802 link: the PDU follows an 802.2 LLC header, the frame
    /// goes to one of the IS-IS group addresses, and its length/type
    /// field is its length (or the jumbo-LLC EtherType).
    Llc,
    /// A point-to-point link with no Ethernet header, a GRE tunnel
    /// above all: the frame is the PDU, under protocol type 0x00FE.
    /// There is no LLC header and no address to send to.
    Bare,
}

impl Framing {
    /// The framing of a link with these interface flags, which is the
    /// rule FRR's `open_packet_socket` has: a broadcast link is LLC, a
    /// point-to-point link that is not one is bare. Anything else (the
    /// loopback) sends nothing, and stays LLC.
    ///
    /// Sending LLC on a tunnel put `FE FE 03` after the GRE header and
    /// the frame's length where the GRE protocol type goes. Another
    /// zebra-rs read it (the socket filter looks for the LLC octets
    /// first), and no other router did: to FRR it is a "protocol
    /// mismatch", dropped before the PDU is looked at.
    pub fn of(flags: LinkFlags) -> Self {
        if flags.contains(LinkFlags::Pointopoint) && !flags.contains(LinkFlags::Broadcast) {
            Self::Bare
        } else {
            Self::Llc
        }
    }

    /// What precedes the PDU in the frame.
    pub fn header(self) -> &'static [u8] {
        match self {
            Self::Llc => &LLC_HDR,
            Self::Bare => &[],
        }
    }

    /// What to give the Hello padder for the padded PDU to fill a
    /// payload of `payload` octets. The padder leaves room for an LLC
    /// header whatever the link, so on a link that sends none the three
    /// octets are given back: the PDU is the whole of the payload
    /// there, and a Hello padded to a tunnel's MTU is that long.
    pub fn pad_target(self, payload: usize) -> usize {
        payload + LLC_HDR.len() - self.header().len()
    }

    /// The protocol field of the frame that carries a PDU of `pdu_len`
    /// octets.
    fn protocol(self, pdu_len: usize) -> u16 {
        match self {
            Self::Llc => llc_length_type(LLC_HDR.len() + pdu_len),
            Self::Bare => GRE_PROTO_OSI,
        }
    }

    /// The link-layer address the frame goes to: the group the caller
    /// names, else the level's. A bare link has none.
    fn dest(self, level: Level, dest: Option<MacAddr>) -> Option<[u8; 6]> {
        match self {
            Self::Llc => Some(match (dest, level) {
                (Some(dest), _) => dest.octets(),
                (None, Level::L1) => L1_ISS,
                (None, Level::L2) => L2_ISS,
            }),
            Self::Bare => None,
        }
    }
}

/// What a failed send says of the link when the failure is one to
/// expect, and `None` when it is one to report.
///
/// The kernel looks the device up by the index in the address a frame
/// is sent to, and refuses the frame before it looks at it (`packet_snd`)
/// when
///
/// - the device is not up: `ENETDOWN`. IS-IS hears of a link that went
///   down a moment after the kernel has it down, and what it sends in
///   between is refused;
/// - no device has that index in this network namespace any more:
///   `ENXIO`. The link was deleted, or moved to another namespace, and
///   its record here goes when the kernel's word of that arrives.
///
/// Neither is news: the state of the link is in `show interface`.
fn expected_send_failure(err: &std::io::Error) -> Option<&'static str> {
    match err.raw_os_error() {
        Some(libc::ENETDOWN) => Some("is down"),
        Some(libc::ENXIO) => Some("is gone"),
        _ if link_is_gone(err) => Some("is gone"),
        _ => None,
    }
}

/// The type of an emitted PDU, for a log line: the fifth octet of the
/// header, as the parser reads it.
fn pdu_type(pdu: &[u8]) -> IsisType {
    pdu.get(4)
        .copied()
        .map_or(IsisType::Unknown(0), IsisType::from)
}

/// The log lines of a writer task for the sends that fail, each kind at
/// most once per [`LOG_INTERVAL`]: a link sends a Hello every few
/// seconds at the least, and a failure that persists would be a line
/// for each.
struct SendFailures {
    /// Failures to report, as warnings.
    reported: LogLimit,
    /// Failures to expect ([`expected_send_failure`]), at debug. Apart,
    /// so that a link that is down for a while holds back no warning.
    expected: LogLimit,
}

impl SendFailures {
    fn new() -> Self {
        Self {
            reported: LogLimit::new(LOG_INTERVAL),
            expected: LogLimit::new(LOG_INTERVAL),
        }
    }

    /// Log the failed send of `pdu` out of `ifindex`. `bytes` is the
    /// length of what was handed to the kernel, the LLC header with the
    /// PDU where the link has one: the length the link's MTU is a limit
    /// on.
    fn log(&mut self, err: &std::io::Error, ifindex: u32, bytes: usize, pdu: &[u8]) {
        if let Some(why) = expected_send_failure(err) {
            if let Some(held) = self.expected.pass() {
                tracing::debug!(
                    proto = "isis",
                    interface = %ifname(ifindex),
                    pdu = %pdu_type(pdu),
                    error = %err,
                    suppressed = held,
                    "isis: a PDU was not sent, the interface {why}"
                );
            }
        } else if let Some(held) = self.reported.pass() {
            tracing::warn!(
                proto = "isis",
                interface = %ifname(ifindex),
                pdu = %pdu_type(pdu),
                bytes,
                error = %err,
                suppressed = held,
                "isis: failed to send a PDU"
            );
        }
    }
}

pub async fn write_packet(
    sock: Arc<AsyncFd<Socket>>,
    mut rx: UnboundedReceiver<PacketMessage>,
    framing: Framing,
) {
    let mut failures = SendFailures::new();

    // Exits the loop when the event loop drops the sender on
    // instance teardown — same pattern as `ospf::network` and
    // `ospf::network_v6`.
    while let Some(PacketMessage::Send(packet, ifindex, level, dest)) = rx.recv().await {
        let buf = match packet {
            Packet::Packet(packet) => {
                let mut buf = BytesMut::new();
                packet.emit(&mut buf);
                buf
            }
            Packet::Bytes(buf) => buf,
        };

        // An empty first slice on a bare link: the frame is the PDU.
        let iov = [IoSlice::new(framing.header()), IoSlice::new(&buf)];

        let protocol = framing.protocol(buf.len());
        let dest = framing.dest(level, dest);

        let sent = sock
            .async_io(Interest::WRITABLE, |sock| {
                send_frame(sock.as_raw_fd(), &iov, protocol, ifindex, dest)
            })
            .await;
        // The PDU is lost and nothing above this task learns of it: the
        // Hello, the LSP or the sequence numbers PDU counts as sent.
        // The result was dropped here, so that a link no PDU left on
        // looked like one whose neighbour did not answer.
        if let Err(err) = sent {
            failures.log(&err, ifindex, framing.header().len() + buf.len(), &buf);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A P2P Hello's first octets: the discriminator, the length of the
    /// fixed header, the version, the ID length and the PDU type.
    const HELLO: [u8; 5] = [0x83, 20, 1, 0, 17];

    /// On an Ethernet-like link the frame is the LLC header and the
    /// PDU, and the PDU is what follows the three octets.
    #[test]
    fn the_pdu_of_an_llc_frame_follows_the_llc_header() {
        let frame = [&LLC_HDR[..], &HELLO[..]].concat();
        assert_eq!(pdu(&frame), &HELLO[..]);
        // The LLC header and nothing after it is an empty PDU.
        assert_eq!(pdu(&LLC_HDR), &[] as &[u8]);
    }

    /// On a GRE tunnel there is no LLC header: the frame is the PDU,
    /// first octet 0x83. Three octets off it left the parser an ID
    /// length where the discriminator is, and no PDU ever parsed.
    #[test]
    fn a_frame_with_no_llc_header_is_the_pdu() {
        assert_eq!(pdu(&HELLO), &HELLO[..]);
    }

    /// The filter's GRE arm asks for a first octet of 0x83 and no more,
    /// so a frame can be shorter than an LLC header. It is taken as it
    /// is, for the parser to refuse: `&frame[3..]` of two octets was a
    /// panic in the read task.
    #[test]
    fn a_frame_shorter_than_an_llc_header_is_taken_whole() {
        for frame in [&[0x83, 0x1b][..], &[0x83], &[], &[0xFE, 0xFE], &[0xFE]] {
            assert_eq!(pdu(frame), frame, "{frame:02x?}");
            assert!(isis_packet::parse(pdu(frame)).is_err(), "{frame:02x?}");
        }
    }

    /// The interface flags say how a link frames a PDU, by the rule FRR
    /// has: LLC on a broadcast link, the bare PDU on a point-to-point
    /// link that is not one. A GRE tunnel is the second kind, and LLC
    /// on it is what no other router reads.
    #[test]
    fn the_interface_flags_say_how_a_link_frames() {
        let up = LinkFlags::Up | LinkFlags::LowerUp;
        let ethernet = up | LinkFlags::Broadcast | LinkFlags::Multicast;
        let tunnel = up | LinkFlags::Pointopoint | LinkFlags::Noarp;
        assert_eq!(Framing::of(ethernet), Framing::Llc);
        assert_eq!(Framing::of(tunnel), Framing::Bare);
        // A link that says both is an Ethernet with one neighbour.
        assert_eq!(Framing::of(ethernet | LinkFlags::Pointopoint), Framing::Llc);
        // The loopback, and a link that says nothing, send as before.
        assert_eq!(Framing::of(up | LinkFlags::Loopback), Framing::Llc);
        assert_eq!(Framing::of(LinkFlags::empty()), Framing::Llc);
    }

    /// An LLC frame: the header, the length of header and PDU as the
    /// type, and the group address the caller names or the level's.
    #[test]
    fn an_llc_frame_has_the_header_its_length_and_a_group_address() {
        let llc = Framing::Llc;
        assert_eq!(llc.header(), &LLC_HDR[..]);
        assert_eq!(llc.protocol(50), 53);
        assert_eq!(llc.protocol(1497), 1500);
        assert_eq!(llc.protocol(1498), ETH_P_JUMBO_LLC);
        assert_eq!(llc.dest(Level::L1, None), Some(L1_ISS));
        assert_eq!(llc.dest(Level::L2, None), Some(L2_ISS));
        let all = Some(MacAddr::from(P2P_ISS));
        assert_eq!(llc.dest(Level::L1, all), Some(P2P_ISS));
        assert_eq!(llc.dest(Level::L2, all), Some(P2P_ISS));
    }

    /// A bare frame: nothing before the PDU, protocol type 0x00FE
    /// whatever the length, and no address. It was an LLC frame with
    /// its length for a protocol type, 0x05C4 for a padded Hello, which
    /// FRR drops as a "protocol mismatch".
    #[test]
    fn a_bare_frame_is_the_pdu_under_the_osi_protocol_type() {
        let bare = Framing::Bare;
        assert_eq!(GRE_PROTO_OSI, 0x00FE);
        assert!(bare.header().is_empty());
        for pdu_len in [42, 1473, 1476, 1497, 4096] {
            assert_eq!(bare.protocol(pdu_len), GRE_PROTO_OSI, "{pdu_len}");
        }
        for level in [Level::L1, Level::L2] {
            assert_eq!(bare.dest(level, None), None);
            assert_eq!(bare.dest(level, Some(MacAddr::from(P2P_ISS))), None);
        }
    }

    /// What either framing sends, the reader reads back as the PDU.
    #[test]
    fn the_reader_takes_the_pdu_out_of_either_framing() {
        for framing in [Framing::Llc, Framing::Bare] {
            let frame = [framing.header(), &HELLO[..]].concat();
            assert_eq!(pdu(&frame), &HELLO[..], "{framing:?}");
        }
    }

    /// A Hello is padded to the link's payload: with an LLC header the
    /// PDU is three octets short of it, and without one the PDU is all
    /// of it. On a tunnel of MTU 1476 the padded Hello is 1476 octets,
    /// as FRR's is, and was 1473.
    #[test]
    fn a_hello_is_padded_to_the_payload_the_framing_leaves() {
        use isis_packet::{IsLevel, IsisP2pHello};

        let padded = |framing: Framing, mtu: usize| {
            let mut hello = IsisP2pHello {
                circuit_type: IsLevel::L2,
                source_id: "0000.0000.0001".parse().unwrap(),
                hold_time: 30,
                pdu_len: 0,
                circuit_id: 1,
                tlvs: Vec::new(),
            };
            hello.padding(framing.pad_target(mtu));
            let packet = isis_packet::IsisPacket::from(
                isis_packet::IsisType::P2pHello,
                isis_packet::IsisPdu::P2pHello(hello),
            );
            let mut buf = BytesMut::new();
            packet.emit(&mut buf);
            framing.header().len() + buf.len()
        };
        for mtu in [1476, 1448, 1500] {
            assert_eq!(padded(Framing::Bare, mtu), mtu, "bare, MTU {mtu}");
            assert_eq!(padded(Framing::Llc, mtu), mtu, "LLC, MTU {mtu}");
        }
        assert_eq!(Framing::Llc.pad_target(1500), 1500);
        assert_eq!(Framing::Bare.pad_target(1476), 1479);
    }

    /// Frames up to the 802.3 maximum state their own payload length —
    /// the unpadded PDUs and every Hello on a standard 1500-byte link.
    #[test]
    fn plain_frames_carry_the_802_3_length() {
        // A bare P2P Hello, and the 1500-byte boundary itself.
        assert_eq!(llc_length_type(53), 53);
        assert_eq!(llc_length_type(1497), 1497);
        assert_eq!(llc_length_type(ETHER_MAX_LEN), 1500);
    }

    /// One byte past the boundary the length stops fitting, so the frame
    /// is stamped with the jumbo LLC EtherType instead. These are the
    /// payloads that occur in practice: 1600 is the BDD feature's MTU,
    /// 4096 a jumbo MTU, 4078 the payload of `padding-size 4092` against
    /// a media-MTU-4096 peer. All three used to leave as bogus
    /// EtherTypes (0x0640, 0x1000, 0x0FEE) that EtherType-classifying
    /// peers drop.
    #[test]
    fn jumbo_frames_carry_the_jumbo_llc_ethertype() {
        for payload_len in [ETHER_MAX_LEN + 1, 1600, 4078, 4096, 9000] {
            assert_eq!(
                llc_length_type(payload_len),
                ETH_P_JUMBO_LLC,
                "payload {} must use the jumbo LLC EtherType",
                payload_len
            );
        }
    }

    /// Pin the wire value: 0x8870 is what IEEE 802.1AC standardised and
    /// what peers match on. A typo here is invisible in tests that only
    /// compare against the constant.
    #[test]
    fn jumbo_llc_ethertype_value_is_pinned() {
        assert_eq!(ETH_P_JUMBO_LLC, 0x8870);
        // And it is itself above the 802.3 length range, so no plain
        // frame can ever collide with it.
        assert!(ETH_P_JUMBO_LLC as usize > ETHER_MAX_LEN);
    }

    // -- The checksum of an LSP that arrives.

    const L1_LSP: u8 = 18;
    const L2_LSP: u8 = 20;
    /// Where an LSP has its checksum.
    const CHECKSUM: std::ops::Range<usize> = 24..26;
    /// An Area Addresses TLV with the area 49.0001, and a Dynamic
    /// Hostname TLV.
    const TLVS: [u8; 10] = [1, 4, 3, 0x49, 0x00, 0x01, 137, 2, b'r', b'9'];

    /// An LSP of the given type and lifetime, with the checksum its
    /// source computes. With no lifetime it is a purge, and with no
    /// TLVs a header and nothing else.
    fn lsp(pdu_type: u8, lifetime: u16, tlvs: &[u8]) -> Vec<u8> {
        let mut pdu = vec![0x83, 27, 1, 0, pdu_type, 1, 0, 0];
        pdu.extend((27 + tlvs.len() as u16).to_be_bytes());
        pdu.extend(lifetime.to_be_bytes());
        pdu.extend([0, 0, 0, 0, 0, 9, 0, 0]);
        pdu.extend(5u32.to_be_bytes());
        pdu.extend([0, 0]);
        pdu.push(0x03);
        pdu.extend(tlvs);
        let checksum = isis_packet::checksum_calc(&pdu[12..]);
        pdu[CHECKSUM].copy_from_slice(&checksum);
        pdu
    }

    fn with_checksum(mut pdu: Vec<u8>, checksum: [u8; 2]) -> Vec<u8> {
        pdu[CHECKSUM].copy_from_slice(&checksum);
        pdu
    }

    /// What the read task decides for a PDU.
    fn passes(pdu: &[u8]) -> bool {
        let (_, packet) = isis_packet::parse(pdu).expect("the PDU parses");
        lsp_checksum_passes(&packet, pdu)
    }

    /// The checksum of an LSP with lifetime left is checked: the one
    /// its source computed passes, and another one, or a changed octet
    /// in what it covers, does not.
    #[test]
    fn an_lsp_with_a_lifetime_passes_with_its_checksum_and_no_other() {
        for pdu_type in [L1_LSP, L2_LSP] {
            let pdu = lsp(pdu_type, 1200, &TLVS);
            assert!(passes(&pdu), "type {pdu_type}");

            let mut other = pdu.clone();
            other[CHECKSUM.start] ^= 0x01;
            assert!(!passes(&other), "type {pdu_type}, another checksum");

            let mut changed = pdu.clone();
            *changed.last_mut().unwrap() ^= 0x01;
            assert!(!passes(&changed), "type {pdu_type}, a changed octet");
        }
    }

    /// A purge passes whatever its checksum is: the one computed over
    /// its header, zero, or the checksum of the LSP it purges, which
    /// does not check over the header alone. It was dropped unless it
    /// had the first.
    #[test]
    fn a_purge_passes_whatever_its_checksum() {
        for pdu_type in [L1_LSP, L2_LSP] {
            let computed = lsp(pdu_type, 0, &[]);
            assert!(passes(&computed), "type {pdu_type}, computed");

            let zero = with_checksum(computed.clone(), [0, 0]);
            assert!(!isis_packet::is_valid_checksum(&zero));
            assert!(passes(&zero), "type {pdu_type}, zero");

            let purged = lsp(pdu_type, 1200, &TLVS);
            let kept = with_checksum(computed, [purged[24], purged[25]]);
            assert!(!isis_packet::is_valid_checksum(&kept));
            assert!(passes(&kept), "type {pdu_type}, that of the LSP it purges");
        }
    }

    /// A purge may carry TLVs, the system that purges for one. It is
    /// the lifetime that makes it a purge.
    #[test]
    fn a_purge_with_tlvs_passes_whatever_its_checksum() {
        let purge = with_checksum(lsp(L2_LSP, 0, &TLVS), [0, 0]);
        assert!(!isis_packet::is_valid_checksum(&purge));
        assert!(passes(&purge));
    }

    /// An LSP with lifetime left and a zero checksum is dropped, as a
    /// checksum error (RFC 3719 7). It is not read as a purge.
    #[test]
    fn an_lsp_with_a_lifetime_and_a_zero_checksum_is_dropped() {
        for pdu_type in [L1_LSP, L2_LSP] {
            let pdu = with_checksum(lsp(pdu_type, 1200, &TLVS), [0, 0]);
            assert!(!passes(&pdu), "type {pdu_type}");
            // One second of lifetime is lifetime.
            let pdu = with_checksum(lsp(pdu_type, 1, &TLVS), [0, 0]);
            assert!(!passes(&pdu), "type {pdu_type}, one second left");
        }
    }

    /// Zero is not a checksum even where it checks. Octets of zero and
    /// of 255 count the same in the sum, so an LSP whose checksum is
    /// FFFF checks with 0000 in its place. Such an LSP is found here by
    /// trying every value of two octets of its area address.
    #[test]
    fn a_zero_checksum_that_checks_is_still_dropped() {
        let area = 4..6;
        let mut found = None;
        'search: for first in 0..=255u8 {
            for second in 0..=255u8 {
                let mut tlvs = TLVS;
                tlvs[area.clone()].copy_from_slice(&[first, second]);
                let pdu = with_checksum(lsp(L2_LSP, 1200, &tlvs), [0, 0]);
                if isis_packet::is_valid_checksum(&pdu) {
                    found = Some(pdu);
                    break 'search;
                }
            }
        }
        let pdu = found.expect("two octets can make any LSP check with a zero checksum");
        assert!(!passes(&pdu));
        // With the checksum its source computes it is an LSP like any.
        assert!(passes(&with_checksum(pdu, [0xFF, 0xFF])));
    }

    /// A PDU that is not an LSP has no such checksum, and passes.
    #[test]
    fn a_pdu_that_is_not_an_lsp_passes() {
        // A level-2 CSNP for every LSP ID, with no entry.
        let mut csnp = vec![0x83, 33, 1, 0, 25, 1, 0, 0, 0, 33];
        csnp.extend([0, 0, 0, 0, 0, 2, 0]);
        csnp.extend([0; 8]);
        csnp.extend([0xFF; 8]);
        assert!(passes(&csnp));
    }

    /// A socket no frame can be sent on. The packet socket takes
    /// `CAP_NET_RAW`; a UDP socket takes none, and answers the
    /// `sockaddr_ll` a frame is addressed with by `EAFNOSUPPORT`.
    fn udp() -> Arc<AsyncFd<Socket>> {
        let sock = Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None).unwrap();
        sock.set_nonblocking(true).unwrap();
        Arc::new(crate::async_fd::register(sock).unwrap())
    }

    /// One thread, so that what the writer task logs is logged on the
    /// thread that captures it.
    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    /// A send that fails is a warning that names the interface, the PDU
    /// and the error, once per interval, and the writer goes on to the
    /// next PDU. The result of the send was dropped: no PDU leaving a
    /// link left no line anywhere.
    #[test]
    fn the_writer_reports_a_send_that_fails() {
        let logged = crate::test_log::warnings(|| {
            runtime().block_on(async {
                let (ptx, prx) = tokio::sync::mpsc::unbounded_channel();
                let writer = tokio::spawn(write_packet(udp(), prx, Framing::Llc));

                let lo = nix::net::if_::if_nametoindex("lo").unwrap();
                for _ in 0..3 {
                    let pdu = Packet::Bytes(BytesMut::from(&HELLO[..]));
                    assert!(
                        ptx.send(PacketMessage::Send(pdu, lo, Level::L2, None))
                            .is_ok()
                    );
                }
                drop(ptx);

                tokio::time::timeout(std::time::Duration::from_secs(5), writer)
                    .await
                    .expect("the writer drains its queue and ends")
                    .unwrap();
            })
        });

        assert_eq!(logged.lines().count(), 1, "{logged}");
        assert!(
            logged.contains("isis: failed to send a PDU")
                && logged.contains("interface=lo")
                && logged.contains("pdu=P2P LAN Hello")
                // The LLC header and the five octets of the PDU.
                && logged.contains("bytes=8")
                && logged.contains("error=")
                && logged.contains("suppressed=0"),
            "{logged}"
        );
    }

    /// On a link that frames no LLC header the length reported is the
    /// PDU's: it is what was handed to the kernel that the MTU limits.
    #[test]
    fn the_length_reported_is_that_of_the_frame() {
        let logged = crate::test_log::warnings(|| {
            runtime().block_on(async {
                let (ptx, prx) = tokio::sync::mpsc::unbounded_channel();
                let writer = tokio::spawn(write_packet(udp(), prx, Framing::Bare));
                let pdu = Packet::Bytes(BytesMut::from(&HELLO[..]));
                assert!(
                    ptx.send(PacketMessage::Send(pdu, 1, Level::L2, None))
                        .is_ok()
                );
                drop(ptx);
                writer.await.unwrap();
            })
        });
        assert!(logged.contains("bytes=5"), "{logged}");
    }

    /// The kernel refuses a frame for a device that is down, and for an
    /// index no device has any more. IS-IS learns of either a moment
    /// after the kernel, and what it sends in between is no failure to
    /// report: the state of the link is no news.
    #[test]
    fn the_send_failures_to_expect_are_a_link_down_and_a_link_gone() {
        let err = std::io::Error::from_raw_os_error;
        assert_eq!(expected_send_failure(&err(libc::ENETDOWN)), Some("is down"));
        assert_eq!(expected_send_failure(&err(libc::ENXIO)), Some("is gone"));
        assert_eq!(expected_send_failure(&err(libc::ENODEV)), Some("is gone"));
        // A PDU longer than the MTU, a queue that is full, an address
        // the device does not take, a capability that is missing.
        for errno in [
            libc::EMSGSIZE,
            libc::ENOBUFS,
            libc::EINVAL,
            libc::EPERM,
            libc::EAFNOSUPPORT,
            libc::ENOMEM,
        ] {
            assert_eq!(expected_send_failure(&err(errno)), None, "errno {errno}");
        }
        let other = std::io::Error::other("no errno");
        assert_eq!(expected_send_failure(&other), None);
    }

    /// A failure to expect is a debug line, once per interval, and no
    /// warning.
    #[test]
    fn a_send_refused_because_the_link_is_down_is_no_warning() {
        let err = std::io::Error::from_raw_os_error;
        let logged = crate::test_log::logs(|| {
            let mut failures = SendFailures::new();
            for _ in 0..3 {
                failures.log(&err(libc::ENETDOWN), 1, 8, &HELLO);
            }
        });
        assert_eq!(logged.lines().count(), 1, "{logged}");
        assert!(
            logged.starts_with("DEBUG isis: a PDU was not sent, the interface is down")
                && logged.contains("pdu=P2P LAN Hello"),
            "{logged}"
        );
    }

    /// The two kinds have a limit each: a link that has been down, and
    /// said so, holds back no warning of a failure that follows.
    #[test]
    fn a_failure_to_expect_holds_back_no_warning() {
        let err = std::io::Error::from_raw_os_error;
        let logged = crate::test_log::logs(|| {
            let mut failures = SendFailures::new();
            failures.log(&err(libc::ENETDOWN), 1, 8, &HELLO);
            failures.log(&err(libc::EMSGSIZE), 1, 1503, &HELLO);
            failures.log(&err(libc::ENXIO), 1, 8, &HELLO);
            failures.log(&err(libc::ENOBUFS), 1, 8, &HELLO);
        });
        let lines: Vec<&str> = logged.lines().collect();
        assert_eq!(lines.len(), 2, "{logged}");
        assert!(lines[0].starts_with("DEBUG "), "{logged}");
        assert!(
            lines[1].starts_with("WARN isis: failed to send a PDU")
                && lines[1].contains("bytes=1503")
                && lines[1].contains("Message too long"),
            "{logged}"
        );
    }

    /// The PDU type of a log line is the fifth octet of what was
    /// emitted, and a buffer shorter than that has none.
    #[test]
    fn the_pdu_type_is_read_from_the_emitted_header() {
        assert_eq!(pdu_type(&HELLO), IsisType::P2pHello);
        assert_eq!(pdu_type(&[0x83, 27, 1, 0, 20]), IsisType::L2Lsp);
        assert_eq!(pdu_type(&[0x83, 33, 1, 0, 24]), IsisType::L1Csnp);
        assert_eq!(pdu_type(&HELLO[..4]), IsisType::Unknown(0));
        assert_eq!(pdu_type(&[]), IsisType::Unknown(0));
    }
}
