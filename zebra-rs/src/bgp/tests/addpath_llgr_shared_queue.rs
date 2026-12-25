//! A path that turns stale (long-lived graceful restart, RFC 9494) goes to
//! the neighbors that sent the LLGR capability only. IPv4 and IPv6 unicast
//! queue an advertisement once for the whole update group, and the
//! capability is not part of what makes a group: a neighbor that is refused
//! the stale path shares the queue with one that is to get it.
//!
//! The refused ADD-PATH neighbor used to take the path out of that queue. An
//! LLGR neighbor served before it was never sent the stale path, while its
//! Adj-RIB-Out said it was.
//!
//! Which neighbors may have a queued path is not to be read off its
//! LLGR_STALE community: an outbound policy may have taken that away.
//!
//! What counts here is what goes on the wire, so each test runs the group's
//! flush and reads the UPDATEs of both neighbors.
use super::addpath_nht_review_tests::{Rx, add_peer, fresh_bgp, resolve, split};
use super::*;
use crate::bgp::route::{attr_has_llgr_stale, route_from_peer};
use crate::bgp::update_group::{build_flush_job_ipv4, build_flush_job_ipv6, regroup_if_stale};
use crate::policy::{
    CommunityMatcher, CommunitySet, PolicyAction, PolicyList, SetCommunityConfig, StandardMatcher,
};
use bgp_packet::{
    Afi, AfiSafi, As4Path, BgpAttr, BgpNexthop, BgpPacket, CommunityValue, Ipv4Nlri, Ipv6Nlri,
    LlgrValue, Med, MpReachAttr, MpUnreachAttr, Origin, ParseOption, Safi, UpdatePacket,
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

const STALE: CommunityValue = CommunityValue::LLGR_STALE;
const NO_ADVERTISE: CommunityValue = CommunityValue::NO_ADVERTISE;

/// The MED the source sends its path with, before and after it turns stale.
const FRESH_MED: u32 = 1;
const STALE_MED: u32 = 2;

/// What a neighbor is told of the one path there is.
#[derive(Debug, PartialEq)]
enum Told {
    Fresh,
    Stale,
    Withdrawn,
}
use Told::*;

/// The source of the path, another one, and two ADD-PATH neighbors of one update group.
struct Topology {
    bgp: Bgp,
    fam: AfiSafi,
    source: usize,
    other_source: usize,
    /// How many of the two sources a test uses.
    sources: usize,
    neighbors: [(usize, Rx); 2],
    /// The outbound policy takes the LLGR_STALE community away.
    strips: bool,
}

impl Topology {
    /// `llgr`: which of the two neighbors sent the LLGR capability. They are
    /// served in this order.
    fn new(fam: AfiSafi, llgr: [bool; 2]) -> Self {
        Self::with_policy(fam, llgr, None)
    }

    /// [`Self::new`] with the outbound policy `policy` for both neighbors.
    fn with_policy(fam: AfiSafi, llgr: [bool; 2], policy: Option<PolicyList>) -> Self {
        let mut bgp = fresh_bgp();
        let (source, rx) = add_peer(&mut bgp, "10.0.0.2", 65002, &[fam], &[]);
        Box::leak(Box::new(rx));
        let (other_source, rx) = add_peer(&mut bgp, "10.0.0.3", 65002, &[fam], &[]);
        Box::leak(Box::new(rx));
        let neighbors = [("10.0.0.4", llgr[0]), ("10.0.0.5", llgr[1])].map(|(addr, llgr)| {
            let (id, rx) = add_peer(&mut bgp, addr, 65001, &[fam], &[fam]);
            if llgr {
                let peer = bgp.peers.get_mut_by_idx(id).unwrap();
                let cap = LlgrValue::new(fam.afi, fam.safi, 300);
                peer.cap_recv.llgr.insert(fam, cap);
            }
            (id, rx)
        });
        let strips = policy.is_some();
        if let Some(policy) = policy {
            for (id, _) in &neighbors {
                let peer = bgp.peers.get_mut_by_idx(*id).unwrap();
                let slot = peer.policy_list_slot(fam, InOut::Output);
                slot.name = Some("OUT".into());
                slot.policy_list = Some(policy.clone());
                peer.rebuild_out_policy();
                let router_id = bgp.router_id;
                regroup_if_stale(
                    &mut bgp.update_groups,
                    &mut bgp.peers,
                    *id,
                    router_id,
                    false,
                );
            }
        }
        let group = |id: usize| &bgp.peers.get_by_idx(id).unwrap().update_group_id[&fam];
        assert_eq!(
            group(neighbors[0].0),
            group(neighbors[1].0),
            "the two share a queue"
        );
        assert_eq!(
            bgp.peers.established_addpath_idents(fam.afi, fam.safi),
            neighbors.each_ref().map(|n| n.0),
            "served in this order"
        );
        Self {
            bgp,
            fam,
            source,
            other_source,
            sources: 1,
            neighbors,
            strips,
        }
    }

    /// The source sends its path with `communities`, and with the MED that
    /// tells a stale path from the one before.
    fn announce(&mut self, communities: &[CommunityValue]) {
        let stale = communities.contains(&STALE);
        self.announce_med(communities, if stale { STALE_MED } else { FRESH_MED });
    }

    fn announce_med(&mut self, communities: &[CommunityValue], med: u32) {
        let mut packet = UpdatePacket::new();
        let mut attr = BgpAttr {
            origin: Some(Origin::Igp),
            aspath: Some(As4Path::from_str("65002").unwrap()),
            med: Some(Med { med }),
            com: (!communities.is_empty())
                .then(|| communities.iter().map(CommunityValue::value).collect()),
            ..Default::default()
        };
        let nexthop = if self.fam == V4U {
            attr.nexthop = Some(BgpNexthop::Ipv4("10.0.0.2".parse().unwrap()));
            packet.ipv4_update.push(Ipv4Nlri {
                id: 0,
                prefix: "10.71.1.0/24".parse().unwrap(),
            });
            "10.0.0.2"
        } else {
            packet.mp_update = Some(MpReachAttr::Ipv6 {
                snpa: 0,
                nhop: "2001:db8::2".parse().unwrap(),
                updates: vec![Ipv6Nlri {
                    id: 0,
                    prefix: "2001:db8:71::/64".parse().unwrap(),
                }],
            });
            "2001:db8::2"
        };
        packet.bgp_attr = Some(attr);
        self.receive(packet);
        resolve(&mut self.bgp, nexthop, true);
    }

    /// The source withdraws its path.
    fn withdraw(&mut self) {
        let mut packet = UpdatePacket::new();
        if self.fam == V4U {
            packet.ipv4_withdraw.push(Ipv4Nlri {
                id: 0,
                prefix: "10.71.1.0/24".parse().unwrap(),
            });
        } else {
            packet.mp_withdraw = Some(MpUnreachAttr::Ipv6Nlri(vec![Ipv6Nlri {
                id: 0,
                prefix: "2001:db8:71::/64".parse().unwrap(),
            }]));
        }
        self.receive(packet);
    }

    fn receive(&mut self, packet: UpdatePacket) {
        let (mut top, peers) = split(&mut self.bgp);
        route_from_peer(self.source, packet, &mut top, peers, None);
    }

    /// The advertisement interval ends: send what is queued.
    fn flush(&mut self) {
        let Bgp {
            update_groups,
            peers,
            interface_addrs,
            ..
        } = &mut self.bgp;
        for group in update_groups
            .get_mut(&self.fam)
            .unwrap()
            .groups
            .values_mut()
        {
            if self.fam == V4U {
                build_flush_job_ipv4(group, peers, interface_addrs).map(|job| job.run());
            } else {
                build_flush_job_ipv6(group, peers).map(|job| job.run());
            }
        }
    }

    /// What each neighbor was told since the last call, in order. A path
    /// keeps its identifier all the time.
    fn told(&mut self) -> [Vec<Told>; 2] {
        let mut opt = ParseOption::default();
        opt.add_path.entry(self.fam).or_default().recv = true;
        let mut ids = BTreeSet::new();
        let told = self.neighbors.each_mut().map(|(_, rx)| {
            let mut told = Vec::new();
            while let Ok(bytes) = rx.try_recv() {
                let (_, packet) = BgpPacket::parse_packet(&bytes, false, Some(opt.clone()))
                    .expect("a well-formed UPDATE");
                let BgpPacket::Update(update) = packet else {
                    panic!("not an UPDATE");
                };
                let mut announced: Vec<u32> = update.ipv4_update.iter().map(|n| n.id).collect();
                let mut withdrawn: Vec<u32> = update.ipv4_withdraw.iter().map(|n| n.id).collect();
                if let Some(MpReachAttr::Ipv6 { updates, .. }) = &update.mp_update {
                    announced.extend(updates.iter().map(|n| n.id));
                }
                if let Some(MpUnreachAttr::Ipv6Nlri(nlris)) = &update.mp_withdraw {
                    withdrawn.extend(nlris.iter().map(|n| n.id));
                }
                ids.extend(announced.iter().chain(&withdrawn).copied());
                let attr = update.bgp_attr.as_ref();
                let stale = attr.and_then(|a| a.med.as_ref()).map(|m| m.med) == Some(STALE_MED);
                if !announced.is_empty() {
                    assert_eq!(
                        attr.is_some_and(attr_has_llgr_stale),
                        stale && !self.strips,
                        "the community, unless the policy takes it away"
                    );
                }
                told.extend(withdrawn.iter().map(|_| Withdrawn));
                told.extend(announced.iter().map(|_| if stale { Stale } else { Fresh }));
            }
            told
        });
        assert!(ids.len() <= self.sources, "one for each source: {ids:?}");
        assert!(!ids.contains(&0), "an ADD-PATH identifier");
        told
    }

    /// Whether each neighbor's Adj-RIB-Out has the path.
    fn held(&self) -> [bool; 2] {
        self.neighbors.each_ref().map(|(id, _)| {
            let out = &self.bgp.peers.get_by_idx(*id).unwrap().adj_out;
            if self.fam == V4U {
                !out.v4.0.is_empty()
            } else {
                !out.v6.0.is_empty()
            }
        })
    }
}

/// The path both neighbors hold turns stale: the LLGR neighbor is sent the
/// stale path, the other one the withdrawal, whichever is served first.
#[tokio::test]
async fn the_llgr_neighbor_is_sent_the_stale_path_the_other_is_refused() {
    for fam in FAMILIES {
        for llgr in [[true, false], [false, true]] {
            let mut t = Topology::new(fam, llgr);
            t.announce(&[]);
            t.flush();
            assert_eq!(t.told(), [[Fresh], [Fresh]], "{fam:?} {llgr:?}");

            t.announce(&[STALE]);
            t.flush();
            let expected = llgr.map(|llgr| if llgr { [Stale] } else { [Withdrawn] });
            assert_eq!(t.told(), expected, "{fam:?} {llgr:?}");
            assert_eq!(t.held(), llgr, "{fam:?}: the Adj-RIB-Out says the same");
        }
    }
}

/// The same with the path's first advertisement still queued when it turns
/// stale: that one goes to nobody any more.
#[tokio::test]
async fn the_stale_path_takes_the_place_of_the_queued_one() {
    for fam in FAMILIES {
        for llgr in [[true, false], [false, true]] {
            let mut t = Topology::new(fam, llgr);
            t.announce(&[]);
            t.announce(&[STALE]);
            t.flush();
            let expected = llgr.map(|llgr| if llgr { [Stale] } else { [Withdrawn] });
            assert_eq!(t.told(), expected, "{fam:?} {llgr:?}");
            assert_eq!(t.held(), llgr, "{fam:?}");
        }
    }
}

/// No neighbor of the group may have the stale path. The queued
/// advertisement from before must go: sent after the withdrawal, it would
/// stay with the neighbors for good.
#[tokio::test]
async fn a_queued_path_nobody_may_have_any_more_is_not_sent() {
    for fam in FAMILIES {
        let mut t = Topology::new(fam, [false, false]);
        t.announce(&[]);
        t.announce(&[STALE]);
        t.flush();
        assert_eq!(t.told(), [[Withdrawn], [Withdrawn]], "{fam:?}");
        assert_eq!(t.held(), [false, false], "{fam:?}");
    }
}

/// The stale path is queued for the LLGR neighbor and then changes to one
/// nobody may be sent, or goes: the queued one must not be sent.
#[tokio::test]
async fn a_queued_stale_path_that_ends_is_not_sent() {
    for fam in FAMILIES {
        for llgr in [[true, false], [false, true], [true, true]] {
            for refused in [true, false] {
                let mut t = Topology::new(fam, llgr);
                t.announce(&[STALE]);
                assert_eq!(t.held(), llgr, "{fam:?}: queued");
                if refused {
                    t.announce(&[STALE, NO_ADVERTISE]);
                } else {
                    t.withdraw();
                }
                t.flush();
                let what = format!("{fam:?} {llgr:?} refused={refused}");
                for told in t.told() {
                    assert!(told.iter().all(|t| *t == Withdrawn), "{what}: {told:?}");
                }
                assert_eq!(t.held(), [false, false], "{what}");
            }
        }
    }
}

/// An outbound policy that takes the LLGR_STALE community off every route.
fn take_llgr_stale_away() -> PolicyList {
    let mut set = CommunitySet::default();
    set.vals
        .insert(CommunityMatcher::Standard(StandardMatcher::Exact(STALE)));
    let mut policy = PolicyList::default();
    let entry = policy.entry(10);
    entry.action = PolicyAction::Permit;
    entry.set_community = Some(SetCommunityConfig {
        name: "LLGR".into(),
        mode: crate::policy::SetCommunityMode::Delete,
        resolved: Some(set),
    });
    policy
}

/// The outbound policy takes the community away, so the queued stale path
/// does not show what it is. The LLGR neighbor is sent it all the same and
/// the other one is not, with the first advertisement sent or still queued.
#[tokio::test]
async fn a_policy_that_takes_the_community_away_changes_nothing() {
    for fam in FAMILIES {
        for llgr in [[true, false], [false, true]] {
            for flushed in [true, false] {
                let mut t = Topology::with_policy(fam, llgr, Some(take_llgr_stale_away()));
                let what = format!("{fam:?} {llgr:?} flushed={flushed}");
                t.announce(&[]);
                if flushed {
                    t.flush();
                    assert_eq!(t.told(), [[Fresh], [Fresh]], "{what}");
                }
                t.announce(&[STALE]);
                t.flush();
                let expected = llgr.map(|llgr| if llgr { [Stale] } else { [Withdrawn] });
                assert_eq!(t.told(), expected, "{what}");
                assert_eq!(t.held(), llgr, "{what}");
            }
        }
    }
}

/// The same, and the community is all that changed: what is queued looks the
/// same before and after the path turns stale.
#[tokio::test]
async fn a_stale_path_with_unchanged_attributes_goes_to_the_llgr_neighbor_alone() {
    for fam in FAMILIES {
        for llgr in [[true, false], [false, true], [false, false]] {
            let mut t = Topology::with_policy(fam, llgr, Some(take_llgr_stale_away()));
            t.announce_med(&[], FRESH_MED);
            t.announce_med(&[STALE], FRESH_MED);
            t.flush();
            let expected = llgr.map(|llgr| if llgr { [Fresh] } else { [Withdrawn] });
            assert_eq!(t.told(), expected, "{fam:?} {llgr:?}");
            assert_eq!(t.held(), llgr, "{fam:?} {llgr:?}");
        }
    }
}

/// The LLGR neighbor has two paths, one sent and a stale one still queued,
/// and the first goes. It is sent the stale one before the withdrawal, not to
/// be without a route until the queue is flushed. That goes through the
/// group too, and the other neighbor must not be sent it.
#[tokio::test]
async fn a_stale_path_sent_ahead_of_a_withdrawal_goes_to_the_llgr_neighbor_alone() {
    for fam in FAMILIES {
        for llgr in [[true, false], [false, true]] {
            for policy in [None, Some(take_llgr_stale_away())] {
                let mut t = Topology::with_policy(fam, llgr, policy);
                let what = format!("{fam:?} {llgr:?} strips={}", t.strips);
                t.announce(&[]);
                t.flush();
                assert_eq!(t.told(), [[Fresh], [Fresh]], "{what}");

                t.sources = 2;
                std::mem::swap(&mut t.source, &mut t.other_source);
                t.announce(&[STALE]);
                std::mem::swap(&mut t.source, &mut t.other_source);
                assert_eq!(t.told(), [[], []], "{what}: queued");

                t.withdraw();
                let expected = llgr.map(|llgr| {
                    if llgr {
                        vec![Stale, Withdrawn]
                    } else {
                        vec![Withdrawn]
                    }
                });
                assert_eq!(t.told(), expected, "{what}");
                t.flush();
                assert_eq!(t.told(), [[], []], "{what}: nothing is left");
                assert_eq!(t.held(), llgr, "{what}");
            }
        }
    }
}

/// The neighbor without LLGR lost its only path and was sent the queued one
/// early; the LLGR neighbor has another, stale one, and waits. The queued path
/// turns stale and fresh again, and its attributes stay the same: the first
/// neighbor, told of the withdrawal, needs the path again.
#[tokio::test]
async fn a_path_sent_early_and_refused_is_sent_again_when_it_is_fresh() {
    for fam in FAMILIES {
        for llgr in [[true, false], [false, true]] {
            let mut t = Topology::with_policy(fam, llgr, Some(take_llgr_stale_away()));
            let what = format!("{fam:?} {llgr:?}");
            t.sources = 3;
            let (first, queued) = (t.source, t.other_source);
            let (stale, rx) = add_peer(&mut t.bgp, "10.0.0.6", 65002, &[fam], &[]);
            Box::leak(Box::new(rx));
            t.announce(&[]);
            t.source = stale;
            t.announce(&[STALE]);
            t.flush();
            t.told();

            t.source = queued;
            t.announce_med(&[], FRESH_MED);
            t.source = first;
            t.withdraw();
            let expected = llgr.map(|llgr| {
                if llgr {
                    vec![Withdrawn]
                } else {
                    vec![Fresh, Withdrawn]
                }
            });
            assert_eq!(t.told(), expected, "{what}: early to one of them");

            t.source = queued;
            t.announce_med(&[STALE], FRESH_MED);
            let expected = llgr.map(|llgr| if llgr { vec![] } else { vec![Withdrawn] });
            assert_eq!(t.told(), expected, "{what}: stale");
            t.announce_med(&[], FRESH_MED);
            t.flush();
            assert_eq!(t.told(), [[Fresh], [Fresh]], "{what}: fresh again");
            assert_eq!(t.held(), [true, true], "{what}");
        }
    }
}
