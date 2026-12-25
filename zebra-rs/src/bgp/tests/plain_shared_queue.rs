//! IPv4 and IPv6 unicast queue an advertisement once for the whole update
//! group. A neighbor without ADD-PATH that may not have the new best path of
//! a prefix, as it is LLGR-stale (RFC 9494) or the neighbor's own, is sent a
//! withdrawal and must leave the queue to the others: what is queued may be
//! the new path.
//!
//! It may also be the path from before, if no other neighbor of the group
//! took the new one. That used to stay queued: the neighbor was sent the
//! withdrawal, then the old path, and kept it.
//!
//! What counts here is what goes on the wire, so each test runs the group's
//! flush and reads the UPDATEs of every neighbor.
use super::addpath_nht_review_tests::{Rx, add_peer, fresh_bgp, resolve, split};
use super::*;
use crate::bgp::route::route_from_peer;
use crate::bgp::update_group::{build_flush_job_ipv4, build_flush_job_ipv6};
use bgp_packet::{
    Afi, AfiSafi, As4Path, BgpAttr, BgpNexthop, BgpPacket, CommunityValue, Ipv4Nlri, Ipv6Nlri,
    LlgrValue, MpReachAttr, MpUnreachAttr, Origin, Safi, UpdatePacket,
};
use std::str::FromStr;

const V4U: AfiSafi = AfiSafi {
    afi: Afi::Ip,
    safi: Safi::Unicast,
};
const V6U: AfiSafi = AfiSafi {
    afi: Afi::Ip6,
    safi: Safi::Unicast,
};
const FAMILIES: [AfiSafi; 2] = [V4U, V6U];

/// The AS paths of a path and of a better one.
const LONG: &str = "65002 65010 65011";
const SHORT: &str = "65003";

/// What a neighbor is told of the one prefix there is.
#[derive(Debug, PartialEq)]
enum Told {
    /// The path with this community.
    Path(u32),
    Withdrawn,
}
use Told::*;

/// A source of AS 65002 and neighbors that share an update group. They are
/// served in their order.
struct Lab {
    bgp: Bgp,
    fam: AfiSafi,
    source: usize,
    neighbors: Vec<(usize, Rx)>,
}

impl Lab {
    /// One neighbor of AS `remote_as` for each of `llgr`, which says whether
    /// it sent the LLGR capability.
    fn new(fam: AfiSafi, remote_as: u32, llgr: &[bool]) -> Self {
        let mut bgp = fresh_bgp();
        let (source, rx) = add_peer(&mut bgp, "10.0.0.2", 65002, &[fam], &[]);
        Box::leak(Box::new(rx));
        let mut neighbors = Vec::new();
        for (n, llgr) in llgr.iter().enumerate() {
            let addr = format!("10.0.0.{}", 4 + n);
            let (id, rx) = add_peer(&mut bgp, &addr, remote_as, &[fam], &[]);
            if *llgr {
                let peer = bgp.peers.get_mut_by_idx(id).unwrap();
                let cap = LlgrValue::new(fam.afi, fam.safi, 300);
                peer.cap_recv.llgr.insert(fam, cap);
            }
            neighbors.push((id, rx));
        }
        let group = |id: usize| &bgp.peers.get_by_idx(id).unwrap().update_group_id[&fam];
        assert!(
            neighbors
                .iter()
                .all(|n| group(n.0) == group(neighbors[0].0)),
            "they share a queue"
        );
        Self {
            bgp,
            fam,
            source,
            neighbors,
        }
    }

    /// `from` sends the path marked with the community `mark`.
    fn announce(&mut self, from: usize, mark: u32, path: &str, stale: bool) {
        let mut communities = vec![mark];
        if stale {
            communities.push(CommunityValue::LLGR_STALE.value());
        }
        let mut packet = UpdatePacket::new();
        let mut attr = BgpAttr {
            origin: Some(Origin::Igp),
            aspath: Some(As4Path::from_str(path).unwrap()),
            com: Some(communities.into_iter().collect()),
            ..Default::default()
        };
        let nexthop = if self.fam == V4U {
            attr.nexthop = Some(BgpNexthop::Ipv4("10.0.0.2".parse().unwrap()));
            packet.ipv4_update.push(Ipv4Nlri {
                id: 0,
                prefix: "10.72.1.0/24".parse().unwrap(),
            });
            "10.0.0.2"
        } else {
            packet.mp_update = Some(MpReachAttr::Ipv6 {
                snpa: 0,
                nhop: "2001:db8::2".parse().unwrap(),
                updates: vec![Ipv6Nlri {
                    id: 0,
                    prefix: "2001:db8:72::/64".parse().unwrap(),
                }],
            });
            "2001:db8::2"
        };
        packet.bgp_attr = Some(attr);
        let (mut top, peers) = split(&mut self.bgp);
        route_from_peer(from, packet, &mut top, peers, None);
        resolve(&mut self.bgp, nexthop, true);
    }

    /// The advertisement interval ends: send what is queued.
    fn flush(&mut self) {
        let Bgp {
            update_groups,
            peers,
            interface_addrs,
            ..
        } = &mut self.bgp;
        let groups = &mut update_groups.get_mut(&self.fam).unwrap().groups;
        for group in groups.values_mut() {
            if self.fam == V4U {
                build_flush_job_ipv4(group, peers, interface_addrs).map(|job| job.run());
            } else {
                build_flush_job_ipv6(group, peers).map(|job| job.run());
            }
        }
    }

    /// What each neighbor was told since the last call, in order.
    fn told(&mut self) -> Vec<Vec<Told>> {
        let read = |rx: &mut Rx| {
            let mut told = Vec::new();
            while let Ok(bytes) = rx.try_recv() {
                let (_, packet) =
                    BgpPacket::parse_packet(&bytes, false, None).expect("a well-formed UPDATE");
                let BgpPacket::Update(update) = packet else {
                    panic!("not an UPDATE");
                };
                let mut announced = update.ipv4_update.len();
                let mut withdrawn = update.ipv4_withdraw.len();
                if let Some(MpReachAttr::Ipv6 { updates, .. }) = &update.mp_update {
                    announced += updates.len();
                }
                if let Some(MpUnreachAttr::Ipv6Nlri(nlris)) = &update.mp_withdraw {
                    withdrawn += nlris.len();
                }
                told.extend((0..withdrawn).map(|_| Withdrawn));
                if announced > 0 {
                    let com = update.bgp_attr.and_then(|attr| attr.com).unwrap();
                    let mark = com.0.iter().copied().find(|c| [1, 2].contains(c)).unwrap();
                    told.extend((0..announced).map(|_| Path(mark)));
                }
            }
            told
        };
        self.neighbors.iter_mut().map(|(_, rx)| read(rx)).collect()
    }

    /// Whether each neighbor's Adj-RIB-Out has the prefix.
    fn held(&self) -> Vec<bool> {
        let held = |id: usize| {
            let out = &self.bgp.peers.get_by_idx(id).unwrap().adj_out;
            if self.fam == V4U {
                !out.v4.0.is_empty()
            } else {
                !out.v6.0.is_empty()
            }
        };
        self.neighbors.iter().map(|(id, _)| held(*id)).collect()
    }
}

/// The path turns stale: the LLGR neighbors are sent the stale one, the
/// others the withdrawal and nothing after it, with the first advertisement
/// sent or still queued.
#[tokio::test]
async fn a_queued_path_that_turned_stale_is_not_sent_after_the_withdrawal() {
    for fam in FAMILIES {
        for llgr in [
            &[false][..],
            &[false, false],
            &[true, false],
            &[false, true],
        ] {
            for sent in [false, true] {
                let what = format!("{fam:?} {llgr:?} sent={sent}");
                let mut lab = Lab::new(fam, 65001, llgr);
                lab.announce(lab.source, 1, LONG, false);
                if sent {
                    lab.flush();
                    assert!(lab.told().iter().all(|t| *t == [Path(1)]), "{what}");
                }
                lab.announce(lab.source, 2, LONG, true);
                lab.flush();
                let expected: Vec<_> = llgr
                    .iter()
                    .map(|llgr| if *llgr { [Path(2)] } else { [Withdrawn] })
                    .collect();
                assert_eq!(lab.told(), expected, "{what}");
                assert_eq!(lab.held(), llgr, "{what}");
            }
        }
    }
}

/// A stale path that is queued for the LLGR neighbor gives way to another
/// stale one: the refused neighbor leaves it alone.
#[tokio::test]
async fn a_refused_neighbor_leaves_a_stale_path_queued_for_the_others() {
    for fam in FAMILIES {
        for llgr in [[true, false], [false, true]] {
            let mut lab = Lab::new(fam, 65001, &llgr);
            lab.announce(lab.source, 1, LONG, true);
            lab.announce(lab.source, 2, LONG, true);
            lab.flush();
            let expected = llgr.map(|llgr| if llgr { vec![Path(2)] } else { vec![] });
            assert_eq!(lab.told(), expected, "{fam:?} {llgr:?}");
        }
    }
}

/// The only neighbor of the group, an iBGP one, announces a better path
/// itself while the first one is still queued for it.
#[tokio::test]
async fn a_queued_path_is_not_sent_to_a_neighbor_that_has_the_best_one() {
    for fam in FAMILIES {
        for sent in [false, true] {
            let what = format!("{fam:?} sent={sent}");
            let mut lab = Lab::new(fam, 65001, &[false]);
            lab.announce(lab.source, 1, LONG, false);
            if sent {
                lab.flush();
                assert_eq!(lab.told(), [[Path(1)]], "{what}");
            }
            lab.announce(lab.neighbors[0].0, 2, SHORT, false);
            lab.flush();
            assert_eq!(lab.told(), [[Withdrawn]], "{what}");
            assert_eq!(lab.held(), [false], "{what}");
        }
    }
}

/// The same with two eBGP neighbors, either of which has the better path:
/// the other one is sent that.
#[tokio::test]
async fn the_best_path_of_a_neighbor_stays_queued_for_the_others() {
    for fam in FAMILIES {
        for from in [0, 1] {
            let mut lab = Lab::new(fam, 65003, &[false, false]);
            lab.announce(lab.source, 1, LONG, false);
            lab.announce(lab.neighbors[from].0, 2, SHORT, false);
            lab.flush();
            let mut expected = [[Path(2)], [Path(2)]];
            expected[from] = [Withdrawn];
            assert_eq!(lab.told(), expected, "{fam:?} from={from}");
        }
    }
}
