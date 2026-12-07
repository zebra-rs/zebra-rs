//! The Loc-RIB of the default instance as a monitoring station sees it
//! (RFC 9069): the path selected for each prefix, reported as if a peer
//! had sent it.
//!
//! * **The peer.** There is none, so one is made up: a Peer Up with a zero
//!   address and zero ports, the router's own AS and BGP Identifier, an
//!   OPEN nobody sent standing in both places, and the table's name.
//! * **The changes.** The Loc-RIB tables note the prefixes whose selected
//!   path changed ([`BestJournal`](crate::bgp::route::BestJournal)); once
//!   per turn of the BGP task's loop each is looked up and reported as it
//!   is then.
//! * **The dump.** A session starts with every route the tables hold. A
//!   [`DumpCursor`] walks them a chunk at a time between other work,
//!   remembering only the last prefix it sent, and stops while the
//!   session's queue is half full. Changes are not held back meanwhile:
//!   they share the queue with the dump, in the order the BGP task saw
//!   them, so a station ends up with the table as it is. A prefix the
//!   cursor has yet to reach may be reported twice, and a withdraw may
//!   name a prefix the station was never told of.

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::SystemTime;

use bgp_packet::caps::{CapAs4, CapExtendedNextHop, CapMultiProtocol, ExtendedNextHopValue};
use bgp_packet::{AS_TRANS, Afi, BGP_HEADER_LEN, BgpCap, BgpHeader, BgpType, OpenPacket, Safi};
use bmp_packet::{BgpPdu, PeerDown, PeerDownReason, PeerDownTlv, PeerUpTlv, PerPeerHeader};
use bytes::BytesMut;
use ipnet::IpNet;
use prefix_trie::{Prefix, PrefixMap};

use crate::bgp::route::{BgpRib, LocalRibTable};

use super::config::BmpFamily;
use super::event::BmpPeerUp;

/// RFC 9069 §5.2.1: the name of the default instance's Loc-RIB.
pub const TABLE_NAME: &str = "global";

/// Rows of the initial dump walked in one go, before other work gets its
/// turn.
pub const DUMP_CHUNK: usize = 1000;

/// Who the Loc-RIB's peer says it is: the router's AS and BGP Identifier.
/// When either changes, the peer is announced again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocRibIdentity {
    pub asn: u32,
    pub router_id: Ipv4Addr,
}

impl LocRibIdentity {
    /// Whether there is anybody to announce. A router that has no AS or
    /// no BGP Identifier yet — the identifier may come from the RIB,
    /// after the first session to a station is open — announces no
    /// Loc-RIB until it has both.
    pub fn is_known(&self) -> bool {
        self.asn != 0 && !self.router_id.is_unspecified()
    }
}

/// The OPEN of a session that does not exist (RFC 9069 §5.2). A station
/// reads from it how the Loc-RIB's UPDATEs are encoded: 4-octet AS
/// numbers, the families monitored, and that an IPv4 route may have an
/// IPv6 next hop (RFC 8950), as routes learned from neighbors on an
/// interface do. No ADD-PATH: one path per prefix is reported.
fn fabricated_open(identity: LocRibIdentity, families: &[BmpFamily]) -> Option<BgpPdu> {
    let mut cap = BgpCap {
        as4: Some(CapAs4::new(identity.asn)),
        ..Default::default()
    };
    for family in families {
        let afi_safi = family.afi_safi();
        cap.mp.insert(
            afi_safi,
            CapMultiProtocol::new(&afi_safi.afi, &afi_safi.safi),
        );
    }
    if families.contains(&BmpFamily::Ipv4) {
        cap.extended_nexthop = Some(CapExtendedNextHop::new(vec![ExtendedNextHopValue::new(
            Afi::Ip,
            Safi::Unicast,
            Afi::Ip6,
        )]));
    }
    let header = BgpHeader::new(BgpType::Open, BGP_HEADER_LEN + 10);
    let my_as = u16::try_from(identity.asn).unwrap_or(AS_TRANS);
    // Hold time 0: nothing keeps this session alive.
    let open = OpenPacket::new(header, my_as, 0, &identity.router_id, cap);
    let bytes: BytesMut = open.into();
    BgpPdu::new(bytes.freeze()).ok()
}

/// The Peer Up that announces the Loc-RIB with `families` monitored.
pub fn peer_up(identity: LocRibIdentity, families: &[BmpFamily]) -> Option<bmp_packet::PeerUp> {
    let open = fabricated_open(identity, families)?;
    let mut header = PerPeerHeader::loc_rib(identity.asn, identity.router_id);
    header.set_time(SystemTime::now());
    Some(bmp_packet::PeerUp {
        peer: header,
        local_address: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        local_port: 0,
        remote_port: 0,
        sent_open: open.clone(),
        received_open: open,
        tlvs: vec![PeerUpTlv::VrfTableName(TABLE_NAME.to_string())],
    })
}

/// The Peer Down that takes back the Loc-RIB `up` announced (RFC 9069
/// §5.3): reason 6, with the table's name.
pub fn peer_down(up: &bmp_packet::PeerUp) -> PeerDown {
    let mut peer = up.peer.clone();
    peer.set_time(SystemTime::now());
    PeerDown {
        peer,
        reason: PeerDownReason::LocalSystemClosed(vec![PeerDownTlv::VrfTableName(
            TABLE_NAME.to_string(),
        )]),
    }
}

/// Where the initial dump of one session is.
#[derive(Debug)]
pub struct DumpCursor {
    /// The families not yet walked to their end. The first is the one
    /// being walked.
    families: VecDeque<BmpFamily>,
    /// The last prefix sent of that family; `None` before its first.
    after: Option<IpNet>,
    /// Rows sent so far.
    pub rows: u64,
    /// The last tick found no room in the queue.
    pub parked: bool,
}

impl DumpCursor {
    pub fn new(families: &[BmpFamily]) -> Self {
        DumpCursor {
            families: families.iter().copied().collect(),
            after: None,
            rows: 0,
            parked: false,
        }
    }

    /// The family being walked, and the prefix to go on after.
    pub fn position(&self) -> Option<(BmpFamily, Option<IpNet>)> {
        self.families.front().map(|family| (*family, self.after))
    }

    /// `rows` rows were sent, the last being `last`.
    pub fn advance(&mut self, rows: usize, last: Option<IpNet>) {
        self.rows += rows as u64;
        if last.is_some() {
            self.after = last;
        }
    }

    /// The family being walked has no more rows. Says whether the dump
    /// is over.
    pub fn family_done(&mut self) -> bool {
        self.families.pop_front();
        self.after = None;
        self.families.is_empty()
    }
}

/// The Loc-RIB as one session is fed it.
#[derive(Debug)]
pub struct LocRibFeed {
    /// The Peer Up it was announced with; its epoch is the one the routes
    /// go under.
    pub up: Arc<BmpPeerUp>,
    pub identity: LocRibIdentity,
    /// The families monitored, IPv4 first.
    pub families: Vec<BmpFamily>,
    /// The initial dump, until it is complete.
    pub dump: Option<DumpCursor>,
    /// Rows the dump sent, kept for `show` after it is complete.
    pub dumped: u64,
}

/// Up to `max` selected rows of `table` that follow `after` in the
/// table's order, and whether the table ends with them.
///
/// The position is a prefix, not an iterator: the table changes between
/// two calls. A prefix inserted behind the position is not seen again — it
/// was reported as a change — and one removed, `after` itself included,
/// is simply not there.
pub fn rows_after<P>(
    table: &LocalRibTable<P>,
    after: Option<P>,
    max: usize,
) -> (Vec<(P, &BgpRib)>, bool)
where
    P: Prefix + Copy,
{
    entries_after(&table.1, after, max)
}

/// [`rows_after`] for the candidate paths of `table`: up to `max`
/// prefixes that follow `after`, each with every path it has, whoever
/// each is from.
pub fn candidates_after<P>(
    table: &LocalRibTable<P>,
    after: Option<P>,
    max: usize,
) -> (Vec<(P, &Vec<BgpRib>)>, bool)
where
    P: Prefix + Copy,
{
    entries_after(&table.0, after, max)
}

fn entries_after<P, T>(map: &PrefixMap<P, T>, after: Option<P>, max: usize) -> (Vec<(P, &T)>, bool)
where
    P: Prefix + Copy,
{
    let mut iter = match after {
        Some(after) => map.iter_from(&after, false),
        None => map.iter(),
    };
    let rows: Vec<(P, &T)> = iter.by_ref().take(max).collect();
    let done = rows.len() < max || iter.next().is_none();
    (rows, done)
}

#[cfg(test)]
mod tests {
    use bgp_packet::{AfiSafi, BgpAttr};
    use ipnet::Ipv4Net;

    use crate::bgp::route::BgpRibType;

    use super::*;

    fn identity() -> LocRibIdentity {
        LocRibIdentity {
            asn: 65001,
            router_id: Ipv4Addr::new(1, 1, 1, 1),
        }
    }

    fn parse_open(pdu: &BgpPdu) -> OpenPacket {
        let (rest, open) = OpenPacket::parse_packet(pdu.as_bytes()).expect("the OPEN parses");
        assert!(rest.is_empty());
        open
    }

    /// RFC 9069 §5.1, §5.2: zero address and ports, the router's own AS
    /// and identifier, the same OPEN twice, the table's name.
    #[test]
    fn the_peer_up_is_that_of_a_peer_that_does_not_exist() {
        let up = peer_up(identity(), &[BmpFamily::Ipv4, BmpFamily::Ipv6]).unwrap();
        assert_eq!(up.peer.peer_type, bmp_packet::PeerType::LocRibInstance);
        assert_eq!(up.peer.address, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        assert_eq!(up.peer.distinguisher, [0; 8]);
        assert_eq!(up.peer.asn, 65001);
        assert_eq!(up.peer.bgp_id, Ipv4Addr::new(1, 1, 1, 1));
        assert_eq!(up.peer.flags.0, 0, "not filtered");
        assert_eq!(up.local_address, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        assert_eq!((up.local_port, up.remote_port), (0, 0));
        assert_eq!(up.sent_open, up.received_open);
        assert_eq!(up.tlvs, [PeerUpTlv::VrfTableName("global".to_string())]);
    }

    #[test]
    fn the_open_names_what_is_monitored() {
        let v4 = AfiSafi::new(Afi::Ip, Safi::Unicast);
        let v6 = AfiSafi::new(Afi::Ip6, Safi::Unicast);

        let both = peer_up(identity(), &[BmpFamily::Ipv4, BmpFamily::Ipv6]).unwrap();
        let open = parse_open(&both.sent_open);
        assert_eq!(open.asn, 65001);
        assert_eq!(open.bgp_id, [1, 1, 1, 1]);
        assert_eq!(open.bgp_cap.as4.as_ref().map(|c| c.asn), Some(65001));
        assert!(open.bgp_cap.mp.contains_key(&v4) && open.bgp_cap.mp.contains_key(&v6));
        assert!(open.bgp_cap.extended_nexthop.is_some());
        assert!(open.bgp_cap.addpath.is_empty());

        let only_v6 = peer_up(identity(), &[BmpFamily::Ipv6]).unwrap();
        let open = parse_open(&only_v6.sent_open);
        assert!(!open.bgp_cap.mp.contains_key(&v4) && open.bgp_cap.mp.contains_key(&v6));
        assert!(open.bgp_cap.extended_nexthop.is_none());
    }

    /// An AS that does not fit the OPEN's two octets is AS_TRANS there and
    /// itself in the capability (RFC 6793 §4.1).
    #[test]
    fn a_four_octet_as_is_as_trans_in_the_open() {
        let identity = LocRibIdentity {
            asn: 4_200_000_001,
            router_id: Ipv4Addr::new(1, 1, 1, 1),
        };
        let up = peer_up(identity, &[BmpFamily::Ipv4]).unwrap();
        assert_eq!(up.peer.asn, 4_200_000_001);
        let open = parse_open(&up.sent_open);
        assert_eq!(open.asn, AS_TRANS);
        assert_eq!(open.bgp_cap.as4.map(|c| c.asn), Some(4_200_000_001));
    }

    #[test]
    fn an_identity_needs_an_as_and_an_identifier() {
        assert!(identity().is_known());
        let no_as = LocRibIdentity {
            asn: 0,
            ..identity()
        };
        let no_id = LocRibIdentity {
            router_id: Ipv4Addr::UNSPECIFIED,
            ..identity()
        };
        assert!(!no_as.is_known() && !no_id.is_known());
    }

    #[test]
    fn the_peer_down_is_reason_6_with_the_table_name() {
        let up = peer_up(identity(), &[BmpFamily::Ipv4]).unwrap();
        let down = peer_down(&up);
        assert_eq!(down.peer.peer_type, bmp_packet::PeerType::LocRibInstance);
        assert_eq!(down.peer.bgp_id, up.peer.bgp_id);
        assert_eq!(
            down.reason,
            PeerDownReason::LocalSystemClosed(vec![PeerDownTlv::VrfTableName(
                "global".to_string()
            )])
        );
    }

    fn table(prefixes: &[&str]) -> LocalRibTable<Ipv4Net> {
        let mut table = LocalRibTable::default();
        for prefix in prefixes {
            let rib = BgpRib::new(
                1,
                Ipv4Addr::new(10, 0, 0, 1),
                BgpRibType::EBGP,
                0,
                0,
                &BgpAttr::default(),
                None,
                None,
                false,
            );
            table.update(prefix.parse().unwrap(), rib);
        }
        table
    }

    fn walk(table: &LocalRibTable<Ipv4Net>, chunk: usize) -> Vec<String> {
        let mut seen = Vec::new();
        let mut after = None;
        loop {
            let (rows, done) = rows_after(table, after, chunk);
            seen.extend(rows.iter().map(|(prefix, _)| prefix.to_string()));
            after = rows.last().map(|(prefix, _)| *prefix).or(after);
            if done {
                return seen;
            }
            // A walk that does not move on would never be done.
            assert!(seen.len() <= 100, "the walk goes round in circles");
        }
    }

    const PREFIXES: [&str; 6] = [
        "10.0.0.0/8",
        "10.1.0.0/16",
        "10.2.0.0/16",
        "10.2.0.0/24",
        "10.3.0.0/16",
        "192.0.2.0/24",
    ];

    /// Whatever the chunk, every row is seen once: a prefix and the more
    /// specific ones under it included.
    #[test]
    fn a_walk_in_chunks_sees_every_row_once() {
        let table = table(&PREFIXES);
        let whole = walk(&table, 100);
        assert_eq!(whole.len(), PREFIXES.len());
        for chunk in 1..=PREFIXES.len() + 1 {
            assert_eq!(walk(&table, chunk), whole, "chunk {chunk}");
        }
    }

    #[test]
    fn an_empty_table_ends_at_once() {
        let table = table(&[]);
        let (rows, done) = rows_after(&table, None, 10);
        assert!(rows.is_empty() && done);
    }

    /// The walk goes on from where it was when the row it stopped at is
    /// gone, and does not see again what it passed.
    #[test]
    fn a_walk_survives_the_loss_of_the_row_it_stopped_at() {
        let mut table = table(&PREFIXES);
        let (first, done) = rows_after(&table, None, 3);
        assert!(!done);
        let seen: Vec<Ipv4Net> = first.iter().map(|(prefix, _)| *prefix).collect();
        let stopped_at = seen[2];

        table.remove(stopped_at, 0, 1);
        table.select_best_path(stopped_at);

        let (rest, done) = rows_after(&table, Some(stopped_at), 100);
        assert!(done);
        let rest: Vec<Ipv4Net> = rest.iter().map(|(prefix, _)| *prefix).collect();
        assert_eq!(seen.len() + rest.len(), PREFIXES.len());
        assert!(rest.iter().all(|prefix| !seen.contains(prefix)));
    }

    #[test]
    fn the_cursor_walks_the_families_in_turn() {
        let mut cursor = DumpCursor::new(&[BmpFamily::Ipv4, BmpFamily::Ipv6]);
        assert_eq!(cursor.position(), Some((BmpFamily::Ipv4, None)));
        let last: IpNet = "10.0.0.0/8".parse().unwrap();
        cursor.advance(2, Some(last));
        assert_eq!(cursor.position(), Some((BmpFamily::Ipv4, Some(last))));
        // A chunk that held nothing leaves the position where it was.
        cursor.advance(0, None);
        assert_eq!(cursor.position(), Some((BmpFamily::Ipv4, Some(last))));
        assert!(!cursor.family_done());
        assert_eq!(cursor.position(), Some((BmpFamily::Ipv6, None)));
        assert!(cursor.family_done());
        assert_eq!(cursor.position(), None);
        assert_eq!(cursor.rows, 2);
    }
}
