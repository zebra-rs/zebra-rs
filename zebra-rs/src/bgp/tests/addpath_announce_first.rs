//! A path that goes and the one that takes over are two paths to an ADD-PATH
//! neighbor: a withdrawal of one identifier, an announcement of another. The
//! announcement waits for the advertisement interval, the withdrawal does
//! not. The neighbor had no route to the prefix until the interval ended.
//!
//! So what the neighbor has left for the prefix goes out before the
//! withdrawal, if all of it is still queued.
use super::addpath_nht_review_tests::{Rx, add_peer, fresh_bgp, resolve, split};
use super::*;
use crate::bgp::peer::PeerType;
use crate::bgp::route::{BgpRib, EnheNextHop, route_from_peer, route_soft_out_peer};
use crate::bgp::shard::ShardOut;
use crate::bgp::shard::pool::{ShardPool, ShardResult};
use crate::bgp::update_group::resend_ipv4_enhe;
use crate::bgp::update_group::{UpdateGroup, UpdateGroupCounters, attach, build_flush_job_ipv4};
use crate::bgp::update_group::{build_flush_job_ipv6, detach, flush_done_ipv4, flush_done_ipv6};
use bgp_packet::*;
use std::net::IpAddr;
use std::str::FromStr;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Fam {
    V4,
    V6,
    Vpnv4,
    Vpnv6,
    Evpn,
}
use Fam::*;

const FAMS: [Fam; 5] = [V4, V6, Vpnv4, Vpnv6, Evpn];

/// What a neighbor was sent, in order: an announcement or a withdrawal of
/// prefix `n` under a path identifier.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Sent {
    Add(u8, u32),
    Del(u8, u32),
}
use Sent::*;

impl Fam {
    fn afi_safi(self) -> AfiSafi {
        match self {
            V4 => AfiSafi::new(Afi::Ip, Safi::Unicast),
            V6 => AfiSafi::new(Afi::Ip6, Safi::Unicast),
            Vpnv4 => AfiSafi::new(Afi::Ip, Safi::MplsVpn),
            Vpnv6 => AfiSafi::new(Afi::Ip6, Safi::MplsVpn),
            Evpn => AfiSafi::new(Afi::L2vpn, Safi::Evpn),
        }
    }

    fn nexthop(self, n: u8) -> String {
        match self {
            V6 | Vpnv6 => format!("2001:db8::{n}"),
            _ => format!("10.0.0.{n}"),
        }
    }

    /// An UPDATE of neighbor `from` about prefix `n`: an announcement with
    /// its own next hop, or that of neighbor `via`, or a withdrawal.
    fn packet(self, from: u8, n: u8, via: Option<u8>) -> UpdatePacket {
        let rd = RouteDistinguisher::from_str("65002:1").unwrap();
        let label = Label::new(100 + from as u32, 0, true);
        let v4 = Ipv4Nlri {
            id: 0,
            prefix: format!("10.61.{n}.0/24").parse().unwrap(),
        };
        let v6 = Ipv6Nlri {
            id: 0,
            prefix: format!("2001:db8:61:{n}::/64").parse().unwrap(),
        };
        let vpnv4 = Vpnv4Nlri {
            label,
            rd,
            nlri: v4.clone(),
        };
        let vpnv6 = Vpnv6Nlri {
            label,
            rd,
            nlri: v6.clone(),
        };
        let mac = EvpnRoute::Mac(EvpnMac {
            label2: None,
            ip: None,
            id: 0,
            rd,
            esi: [0; 10],
            ether_tag: 0,
            mac: [2, 0, 0, 0, 0, n],
            vni: 100,
        });
        let mut packet = UpdatePacket::new();
        let Some(via) = via else {
            match self {
                V4 => packet.ipv4_withdraw.push(v4),
                V6 => packet.mp_withdraw = Some(MpUnreachAttr::Ipv6Nlri(vec![v6])),
                Vpnv4 => packet.mp_withdraw = Some(MpUnreachAttr::Vpnv4(vec![vpnv4])),
                Vpnv6 => packet.mp_withdraw = Some(MpUnreachAttr::Vpnv6(vec![vpnv6])),
                Evpn => packet.mp_withdraw = Some(MpUnreachAttr::Evpn(vec![mac])),
            }
            return packet;
        };
        let nhop: IpAddr = self.nexthop(via).parse().unwrap();
        let nexthop = match (self, nhop) {
            (V4, IpAddr::V4(a)) => {
                packet.ipv4_update.push(v4);
                BgpNexthop::Ipv4(a)
            }
            (V6, IpAddr::V6(a)) => {
                let updates = vec![v6];
                packet.mp_update = Some(MpReachAttr::Ipv6 {
                    snpa: 0,
                    nhop,
                    updates,
                });
                BgpNexthop::Ipv6(a)
            }
            (Vpnv4, _) => {
                let nhop = Vpnv4Nexthop { rd, nhop };
                packet.mp_update = Some(MpReachAttr::Vpnv4(Vpnv4Reach {
                    snpa: 0,
                    nhop: nhop.clone(),
                    updates: vec![vpnv4],
                }));
                BgpNexthop::Vpnv4(nhop)
            }
            (Vpnv6, IpAddr::V6(nhop)) => {
                let nhop = Vpnv6Nexthop { rd, nhop };
                packet.mp_update = Some(MpReachAttr::Vpnv6(Vpnv6Reach {
                    snpa: 0,
                    nhop: nhop.clone(),
                    updates: vec![vpnv6],
                }));
                BgpNexthop::Vpnv6(nhop)
            }
            (Evpn, _) => {
                let updates = vec![mac];
                packet.mp_update = Some(MpReachAttr::Evpn {
                    snpa: 0,
                    nhop,
                    updates,
                });
                BgpNexthop::Evpn(nhop)
            }
            _ => unreachable!(),
        };
        packet.bgp_attr = Some(BgpAttr {
            origin: Some(Origin::Igp),
            aspath: Some(As4Path::from_str(&format!("6500{from}")).unwrap()),
            nexthop: Some(nexthop),
            ..Default::default()
        });
        packet
    }

    /// What `rx` got since the last call.
    fn sent(self, rx: &mut Rx) -> Vec<Sent> {
        let mut opt = ParseOption::default();
        opt.add_path.entry(self.afi_safi()).or_default().recv = true;
        let n4 = |n: &Ipv4Nlri| (n.prefix.network().octets()[2], n.id);
        let n6 = |n: &Ipv6Nlri| (n.prefix.network().segments()[3] as u8, n.id);
        let mac = |r: &EvpnRoute| match r {
            EvpnRoute::Mac(m) => (m.mac[5], m.id),
            other => panic!("{other:?}"),
        };
        let mut out = Vec::new();
        while let Ok(bytes) = rx.try_recv() {
            let (_, packet) = BgpPacket::parse_packet(&bytes, true, Some(opt.clone())).unwrap();
            let BgpPacket::Update(update) = packet else {
                panic!("not an UPDATE");
            };
            let mut add: Vec<_> = update.ipv4_update.iter().map(n4).collect();
            match &update.mp_update {
                None => {}
                Some(MpReachAttr::Ipv6 { updates, .. }) => add.extend(updates.iter().map(n6)),
                Some(MpReachAttr::Vpnv4(r)) => add.extend(r.updates.iter().map(|n| n4(&n.nlri))),
                Some(MpReachAttr::Vpnv6(r)) => add.extend(r.updates.iter().map(|n| n6(&n.nlri))),
                Some(MpReachAttr::Evpn { updates, .. }) => add.extend(updates.iter().map(mac)),
                Some(other) => panic!("{other:?}"),
            }
            let mut del: Vec<_> = update.ipv4_withdraw.iter().map(n4).collect();
            match &update.mp_withdraw {
                None => {}
                Some(MpUnreachAttr::Ipv6Nlri(v)) => del.extend(v.iter().map(n6)),
                Some(MpUnreachAttr::Vpnv4(v)) => del.extend(v.iter().map(|n| n4(&n.nlri))),
                Some(MpUnreachAttr::Vpnv6(v)) => del.extend(v.iter().map(|n| n6(&n.nlri))),
                Some(MpUnreachAttr::Evpn(v)) => del.extend(v.iter().map(mac)),
                Some(other) => panic!("{other:?}"),
            }
            out.extend(add.into_iter().map(|(n, id)| Add(n, id)));
            out.extend(del.into_iter().map(|(n, id)| Del(n, id)));
        }
        out
    }
}

/// This router and its neighbors: `peers[n]` is 10.0.0.n, whose next hop
/// resolves. The first ones are sources of AS 6500n, the last ones take path
/// identifiers.
struct Lab {
    bgp: Bgp,
    fam: Fam,
    peers: BTreeMap<u8, usize>,
    rx: BTreeMap<u8, Rx>,
}

impl Lab {
    /// `addpath`: number and AS of each neighbor that takes path identifiers.
    fn new(fam: Fam, addpath: &[(u8, u32)]) -> Self {
        let mut bgp = fresh_bgp();
        let fams = [fam.afi_safi()];
        let (mut peers, mut rx) = (BTreeMap::new(), BTreeMap::new());
        let sources = [2, 3, 4].map(|n| (n, 65000 + n as u32));
        for (n, remote_as) in sources.iter().chain(addpath) {
            if peers.contains_key(n) {
                continue;
            }
            let takes_ids = if addpath.iter().any(|a| a.0 == *n) {
                &fams[..]
            } else {
                &[]
            };
            let addr = format!("10.0.0.{n}");
            let (ident, prx) = add_peer(&mut bgp, &addr, *remote_as, &fams, takes_ids);
            let peer = bgp.peers.get_mut_by_idx(ident).unwrap();
            if matches!(fam, V6 | Vpnv6) {
                peer.param.local_addr = Some("[2001:db8::99]:179".parse().unwrap());
            }
            peer.as4 = true;
            // What was set here can be part of what makes a group.
            let (top, all) = split(&mut bgp);
            detach(top.update_groups, all, ident);
            attach(
                top.update_groups,
                all,
                ident,
                *top.router_id,
                top.as_sets_withdraw,
            );
            peers.insert(*n, ident);
            rx.insert(*n, prx);
        }
        Lab {
            bgp,
            fam,
            peers,
            rx,
        }
    }

    fn update(&mut self, from: u8, n: u8, via: Option<u8>) {
        let packet = self.fam.packet(from, n, via);
        let (mut top, peers) = split(&mut self.bgp);
        route_from_peer(self.peers[&from], packet, &mut top, peers, None);
        if let Some(via) = via {
            resolve(&mut self.bgp, &self.fam.nexthop(via), true);
        }
    }

    /// Another version of the path of `from` to prefix `n`.
    fn change(&mut self, from: u8, n: u8) {
        let mut packet = self.fam.packet(from, n, Some(from));
        packet.bgp_attr.as_mut().unwrap().origin = Some(Origin::Egp);
        let (mut top, peers) = split(&mut self.bgp);
        route_from_peer(self.peers[&from], packet, &mut top, peers, None);
    }

    fn announce(&mut self, from: u8, n: u8) {
        self.update(from, n, Some(from));
    }

    fn withdraw(&mut self, from: u8, n: u8) {
        self.update(from, n, None);
    }

    fn sent(&mut self, to: u8) -> Vec<Sent> {
        self.fam.sent(self.rx.get_mut(&to).unwrap())
    }

    fn group(&mut self, of: u8) -> &mut UpdateGroup {
        let fam = self.fam.afi_safi();
        let peer = self.bgp.peers.get_by_idx(self.peers[&of]).unwrap();
        let gid = peer.update_group_id[&fam].clone();
        let af = self.bgp.update_groups.get_mut(&fam).unwrap();
        af.group_by_id_mut(&gid).unwrap()
    }

    /// The advertisement interval ends.
    fn interval_ends(&mut self) {
        let fam = self.fam.afi_safi();
        let (top, peers) = split(&mut self.bgp);
        for group in top
            .update_groups
            .get_mut(&fam)
            .into_iter()
            .flat_map(|af| af.groups.values_mut())
        {
            if let Some(job) = build_flush_job_ipv4(group, peers, top.interface_addrs) {
                job.run();
            }
            if let Some(job) = build_flush_job_ipv6(group, peers) {
                job.run();
            }
        }
        for ident in self.peers.values() {
            let peer = peers.get_mut_by_idx(*ident).unwrap();
            peer.flush_vpnv4();
            peer.flush_vpnv6();
            peer.flush_evpn();
        }
    }

    /// Announce prefix `n` from `from` and let the interval end: neighbor
    /// `to` has the path, whose identifier is returned.
    fn settled(&mut self, from: u8, n: u8, to: u8) -> u32 {
        self.announce(from, n);
        self.interval_ends();
        match self.sent(to)[..] {
            [Add(m, id)] if m == n && id != 0 => id,
            ref other => panic!("{:?}: {other:?}", self.fam),
        }
    }
}

/// The path of 10.0.0.2 goes while the one of 10.0.0.3 is queued.
#[tokio::test]
async fn a_queued_path_goes_out_before_the_withdrawal_of_the_only_other_one() {
    for fam in FAMS {
        let mut lab = Lab::new(fam, &[(9, 65001)]);
        let old = lab.settled(2, 1, 9);
        lab.announce(3, 1);
        lab.announce(3, 2);
        assert_eq!(lab.sent(9), [], "{fam:?}: the interval holds them");

        lab.withdraw(2, 1);
        let sent = lab.sent(9);
        let [Add(1, new), Del(1, gone)] = sent[..] else {
            panic!("{fam:?}: {sent:?}");
        };
        assert_eq!(gone, old, "{fam:?}");
        assert_ne!(new, old, "{fam:?}");

        lab.interval_ends();
        let sent = lab.sent(9);
        assert!(
            matches!(sent[..], [Add(2, _)]),
            "{fam:?}: the other prefix waited, and the path is not sent again: {sent:?}"
        );
    }
}

/// The neighbor has a path that stays: the queued one goes on waiting.
#[tokio::test]
async fn a_queued_path_waits_when_the_neighbor_keeps_another() {
    for fam in FAMS {
        let mut lab = Lab::new(fam, &[(9, 65001)]);
        let old = lab.settled(2, 1, 9);
        lab.settled(4, 1, 9);
        lab.announce(3, 1);
        lab.withdraw(2, 1);
        assert_eq!(lab.sent(9), [Del(1, old)], "{fam:?}");
        lab.interval_ends();
        let sent = lab.sent(9);
        assert!(matches!(sent[..], [Add(1, _)]), "{fam:?}: {sent:?}");
    }
}

/// Another path of the prefix changes: the one the neighbor has is not sent
/// again.
#[tokio::test]
async fn an_unchanged_path_is_not_sent_again() {
    for fam in FAMS {
        let mut lab = Lab::new(fam, &[(9, 65001)]);
        let old = lab.settled(2, 1, 9);
        let new = lab.settled(3, 1, 9);
        assert_ne!(new, old, "{fam:?}");
        lab.withdraw(3, 1);
        lab.interval_ends();
        assert_eq!(lab.sent(9), [Del(1, new)], "{fam:?}");
    }
}

/// The path that goes is the neighbor's own, which it was never sent: it
/// loses nothing, and what is queued for it goes on waiting.
#[tokio::test]
async fn a_queued_path_waits_when_the_neighbor_never_had_the_one_that_goes() {
    for fam in FAMS {
        let mut lab = Lab::new(fam, &[(9, 65001)]);
        lab.announce(9, 1);
        lab.interval_ends();
        assert_eq!(lab.sent(9), [], "{fam:?}: its own path");
        lab.announce(3, 1);
        lab.withdraw(9, 1);
        let sent = lab.sent(9);
        assert!(
            sent.iter().all(|s| matches!(s, Del(..))),
            "{fam:?}: {sent:?}"
        );
        lab.interval_ends();
        let sent = lab.sent(9);
        assert!(matches!(sent[..], [Add(1, _)]), "{fam:?}: {sent:?}");
    }
}

/// Two new paths are queued, and one goes before the neighbor is sent
/// either: it had none to lose. For the unicast families neighbor 8 shares
/// the queue.
#[tokio::test]
async fn a_new_path_waits_when_the_other_new_one_goes() {
    for fam in FAMS {
        let mut lab = Lab::new(fam, &[(8, 65001), (9, 65001)]);
        lab.announce(2, 1);
        lab.announce(3, 1);
        lab.withdraw(2, 1);
        for n in [8, 9] {
            let sent = lab.sent(n);
            assert!(
                sent.iter().all(|s| matches!(s, Del(..))),
                "{fam:?}, neighbor {n}: {sent:?}"
            );
        }
        lab.interval_ends();
        for n in [8, 9] {
            let sent = lab.sent(n);
            assert!(
                matches!(sent[..], [Add(1, _)]),
                "{fam:?}, neighbor {n}: {sent:?}"
            );
        }
    }
}

/// The path that goes was queued again as another version: the neighbor has
/// the one before.
#[tokio::test]
async fn a_queued_path_goes_out_when_a_new_version_of_the_only_other_one_goes() {
    for fam in FAMS {
        let mut lab = Lab::new(fam, &[(9, 65001)]);
        let old = lab.settled(2, 1, 9);
        lab.change(2, 1);
        lab.announce(3, 1);
        lab.withdraw(2, 1);
        let sent = lab.sent(9);
        assert!(
            matches!(sent[..], [Add(1, _), Del(1, id)] if id == old),
            "{fam:?}: {sent:?}"
        );
    }
}

/// What is queued is a new version of a path that the neighbor has: it is
/// not without a route.
#[tokio::test]
async fn a_new_version_waits_when_the_neighbor_has_the_one_before() {
    for fam in FAMS {
        let mut lab = Lab::new(fam, &[(9, 65001)]);
        let old = lab.settled(2, 1, 9);
        let kept = lab.settled(3, 1, 9);
        lab.change(3, 1);
        lab.withdraw(2, 1);
        assert_eq!(lab.sent(9), [Del(1, old)], "{fam:?}");
        lab.interval_ends();
        assert_eq!(lab.sent(9), [Add(1, kept)], "{fam:?}");
    }
}

/// An outbound soft reconfiguration sends the unicast families at once, past
/// the queue: the neighbor has the path from then on.
#[tokio::test]
async fn a_path_sent_by_a_soft_reconfiguration_counts_as_sent() {
    for fam in [V4, V6] {
        let mut lab = Lab::new(fam, &[(9, 65001)]);
        lab.announce(2, 1);
        let ident = lab.peers[&9];
        let (mut top, peers) = split(&mut lab.bgp);
        route_soft_out_peer(ident, &mut top, peers);
        let sent = lab.sent(9);
        let [Add(1, old)] = sent[..] else {
            panic!("{fam:?}: {sent:?}");
        };
        lab.announce(3, 1);
        lab.withdraw(2, 1);
        let sent = lab.sent(9);
        assert!(
            matches!(sent[..], [Add(1, _), Del(1, id)] if id == old),
            "{fam:?}: {sent:?}"
        );
    }
}

/// The VPN families go through the queue there. Both paths are new to the
/// neighbor, as after a policy that denied them.
#[tokio::test]
async fn new_paths_of_a_soft_reconfiguration_count_as_unsent() {
    for fam in [Vpnv4, Vpnv6, Evpn] {
        let mut lab = Lab::new(fam, &[(9, 65001)]);
        lab.settled(2, 1, 9);
        lab.settled(3, 1, 9);
        let ident = lab.peers[&9];
        let (mut top, peers) = split(&mut lab.bgp);
        let out = &mut peers.get_mut_by_idx(ident).unwrap().adj_out;
        out.v4vpn.clear();
        out.v6vpn.clear();
        out.evpn.clear();
        route_soft_out_peer(ident, &mut top, peers);
        lab.withdraw(2, 1);
        let sent = lab.sent(9);
        assert!(matches!(sent[..], [Del(1, _)]), "{fam:?}: {sent:?}");
        lab.interval_ends();
        let sent = lab.sent(9);
        assert!(matches!(sent[..], [Add(1, _)]), "{fam:?}: {sent:?}");
    }
}

/// A new extended next hop has the whole IPv4 Adj-RIB-Out sent again, past
/// the queue.
#[tokio::test]
async fn a_path_that_an_enhe_resend_sent_counts_as_sent() {
    let mut lab = Lab::new(V4, &[(9, 65001)]);
    lab.announce(2, 1);
    let peer = lab.bgp.peers.get_mut_by_idx(lab.peers[&9]).unwrap();
    let nexthop = Ipv4MpReachNextHop::LinkLocal("fe80::99".parse().unwrap());
    let before = std::mem::replace(&mut peer.enhe_next_hop, EnheNextHop::Ready(nexthop));
    resend_ipv4_enhe(peer, "10.0.0.1".parse().unwrap(), false);
    peer.enhe_next_hop = before;
    assert!(lab.rx.get_mut(&9).unwrap().try_recv().is_ok());
    lab.announce(3, 1);
    lab.withdraw(2, 1);
    let sent = lab.sent(9);
    assert!(matches!(sent[..], [Add(1, _), Del(1, _)]), "{sent:?}");
}

/// Two shards dump the IPv4 table to neighbor 9. Returns their reports, not
/// handed to main yet: first that of the shard of prefix 1.
async fn dump_starts(lab: &mut Lab) -> [ShardResult; 2] {
    let (tx, mut rx) = mpsc::unbounded_channel();
    let pool = ShardPool::spawn(vec![Default::default(), Default::default()], tx);
    let own = pool.shard_of("10.61.1.0".parse().unwrap());
    lab.bgp.shards = Some(pool);
    lab.bgp.broadcast_dump_v4(lab.peers[&9]).unwrap();
    let mut reports = [rx.recv().await.unwrap(), rx.recv().await.unwrap()];
    reports.sort_by_key(|r| r.shard != own);
    // Main holds the routes itself here, and so resolves them itself.
    lab.bgp.shards = None;
    reports
}

/// The shard of the prefix has not reported: it may have sent the path.
#[tokio::test]
async fn a_path_that_a_dump_may_have_sent_counts_as_sent() {
    let mut lab = Lab::new(V4, &[(9, 65001)]);
    let [_own, other] = dump_starts(&mut lab).await;
    lab.bgp.process_shard_result(other);
    lab.announce(2, 1);
    lab.announce(3, 1);
    lab.withdraw(2, 1);
    let sent = lab.sent(9);
    assert!(matches!(sent[..], [Add(1, _), Del(1, _)]), "{sent:?}");
}

/// The shard of the prefix reports the path, which main had queued.
#[tokio::test]
async fn a_path_that_a_dump_sent_counts_as_sent() {
    let mut lab = Lab::new(V4, &[(9, 65001)]);
    let [mut own, _other] = dump_starts(&mut lab).await;
    lab.announce(2, 1);
    let peer = lab.bgp.peers.get_by_idx(lab.peers[&9]).unwrap();
    let prefix = "10.61.1.0/24".parse().unwrap();
    let row = peer.adj_out.v4.0.get(&prefix).unwrap()[0].clone();
    let id = row.local_id;
    let [ShardOut::DumpDoneV4 { advertised, .. }] = &mut own.out[..] else {
        panic!("{:?}", own.out);
    };
    advertised.push((Ipv4Nlri { id, prefix }, row));
    lab.bgp.process_shard_result(own);
    lab.announce(3, 1);
    lab.withdraw(2, 1);
    let sent = lab.sent(9);
    assert!(
        matches!(sent[..], [Add(1, _), Del(1, gone)] if gone == id),
        "{sent:?}"
    );
}

/// The shard of the prefix has reported, the other one has not: what is new
/// after that was not in the dump.
#[tokio::test]
async fn a_new_path_waits_once_the_dump_has_passed_its_prefix() {
    let mut lab = Lab::new(V4, &[(9, 65001)]);
    let [own, _other] = dump_starts(&mut lab).await;
    lab.bgp.process_shard_result(own);
    let peer = lab.bgp.peers.get_by_idx(lab.peers[&9]).unwrap();
    assert!(peer.dump_v4_req.is_some(), "the dump goes on");
    lab.announce(2, 1);
    lab.announce(3, 1);
    lab.withdraw(2, 1);
    let sent = lab.sent(9);
    assert!(matches!(sent[..], [Del(1, _)]), "{sent:?}");
    lab.interval_ends();
    let sent = lab.sent(9);
    assert!(matches!(sent[..], [Add(1, _)]), "{sent:?}");
}

/// An UPDATE of neighbor 9 about its RTC membership (RFC 4684): the Route
/// Targets, each that of the paths of one source, that it selects from now on
/// and the ones it does not any more.
fn membership(lab: &mut Lab, select: &[u8], drop: &[u8]) {
    let v4 = |ns: &[u8]| ns.iter().map(|n| Rtcv4::new(65001, rt(*n))).collect();
    let v6 = |ns: &[u8]| ns.iter().map(|n| Rtcv6::new(65001, rt(*n))).collect();
    let nhop = "10.0.0.9".parse().unwrap();
    let snpa = 0;
    let mut packet = UpdatePacket::new();
    if !select.is_empty() {
        packet.bgp_attr = Some(BgpAttr::default());
        packet.mp_update = Some(if lab.fam == Vpnv4 {
            let updates = v4(select);
            MpReachAttr::Rtcv4(Rtcv4Reach {
                snpa,
                nhop,
                updates,
            })
        } else {
            let updates = v6(select);
            MpReachAttr::Rtcv6(Rtcv6Reach {
                snpa,
                nhop,
                updates,
            })
        });
    }
    if !drop.is_empty() {
        packet.mp_withdraw = Some(if lab.fam == Vpnv4 {
            MpUnreachAttr::Rtcv4(v4(drop))
        } else {
            MpUnreachAttr::Rtcv6(v6(drop))
        });
    }
    let (mut top, peers) = split(&mut lab.bgp);
    route_from_peer(lab.peers[&9], packet, &mut top, peers, None);
}

fn rt(source: u8) -> ExtCommunityValue {
    let rd = RouteDistinguisher::from_str(&format!("65002:{source}")).unwrap();
    let mut rt: ExtCommunityValue = rd.into();
    rt.low_type = 0x02;
    rt
}

/// Neighbor 9 selects the Route Targets `selects` and has the path of
/// 10.0.0.2 to prefix 1, whose identifier is returned. Then 10.0.0.3
/// announces one, each with its own Route Target.
fn two_vpn_paths(fam: Fam, selects: &[u8]) -> (Lab, u32) {
    let mut lab = Lab::new(fam, &[(9, 65001)]);
    let peer = lab.bgp.peers.get_mut_by_idx(lab.peers[&9]).unwrap();
    let rtc = CapMultiProtocol::new(&fam.afi_safi().afi, &Safi::Rtc);
    let entry = peer.cap_map.entries.entry(rtc).or_default();
    entry.send = true;
    entry.recv = true;
    membership(&mut lab, selects, &[]);
    let announce = |lab: &mut Lab, from: u8| {
        let mut packet = fam.packet(from, 1, Some(from));
        packet.bgp_attr.as_mut().unwrap().ecom = Some(ExtCommunity([rt(from)].into()));
        let (mut top, peers) = split(&mut lab.bgp);
        route_from_peer(lab.peers[&from], packet, &mut top, peers, None);
        resolve(&mut lab.bgp, &fam.nexthop(from), true);
    };
    announce(&mut lab, 2);
    lab.interval_ends();
    let sent = lab.sent(9);
    let [Add(1, old)] = sent[..] else {
        panic!("{fam:?}: {sent:?}");
    };
    announce(&mut lab, 3);
    assert_eq!(lab.sent(9), [], "{fam:?}");
    (lab, old)
}

/// The membership drops the path that the neighbor has, and the one it
/// keeps is queued.
#[tokio::test]
async fn a_queued_path_goes_out_before_the_one_that_a_membership_drops() {
    for fam in [Vpnv4, Vpnv6] {
        let (mut lab, old) = two_vpn_paths(fam, &[2, 3]);
        membership(&mut lab, &[], &[2]);
        let sent = lab.sent(9);
        assert!(
            matches!(sent[..], [Add(1, new), Del(1, id)] if id == old && new != old),
            "{fam:?}: {sent:?}"
        );
        // With nothing left the last one is withdrawn alone.
        membership(&mut lab, &[], &[3]);
        let sent = lab.sent(9);
        assert!(
            matches!(sent[..], [Del(1, id)] if id != old),
            "{fam:?}: {sent:?}"
        );
    }
}

/// The membership moves from the Route Target of one path to that of the
/// other.
#[tokio::test]
async fn a_path_that_a_membership_selects_goes_out_before_the_one_it_drops() {
    for fam in [Vpnv4, Vpnv6] {
        let (mut lab, old) = two_vpn_paths(fam, &[2]);
        membership(&mut lab, &[3], &[2]);
        let sent = lab.sent(9);
        assert!(
            matches!(sent[..], [Add(1, new), Del(1, id)] if id == old && new != old),
            "{fam:?}: {sent:?}"
        );
    }
}

/// The path was sent with a Route Target that the membership drops, and has
/// one that it selects by now: an outbound policy changed. It is sent again,
/// and not withdrawn after that.
#[tokio::test]
async fn a_path_that_is_sent_again_under_its_identifier_is_not_withdrawn() {
    for fam in [Vpnv4, Vpnv6] {
        let (mut lab, old) = two_vpn_paths(fam, &[2, 3, 4]);
        lab.interval_ends();
        lab.sent(9);
        let peer = lab.bgp.peers.get_mut_by_idx(lab.peers[&9]).unwrap();
        let rd = RouteDistinguisher::from_str("65002:1").unwrap();
        let earlier = |rows: &Vec<BgpRib>| {
            let mut row = rows.iter().find(|r| r.local_id == old).unwrap().clone();
            let mut attr = (*row.attr).clone();
            attr.ecom = Some(ExtCommunity([rt(4)].into()));
            row.attr = attr.into();
            row
        };
        if fam == Vpnv4 {
            let table = peer.adj_out.v4vpn.table(rd);
            let (prefix, rows) = table.0.iter().next().unwrap();
            let (prefix, row) = (*prefix, earlier(rows));
            table.record_out(prefix, row, true);
        } else {
            let table = peer.adj_out.v6vpn.table(rd);
            let (prefix, rows) = table.0.iter().next().unwrap();
            let (prefix, row) = (*prefix, earlier(rows));
            table.record_out(prefix, row, true);
        }
        membership(&mut lab, &[], &[4]);
        assert_eq!(lab.sent(9), [Add(1, old)], "{fam:?}");
    }
}

/// The path went and came back while a flush was in flight: the withdrawal
/// was dropped, so the neighbor has the path all the time.
#[tokio::test]
async fn a_path_whose_withdrawal_was_dropped_counts_as_sent() {
    for fam in [V4, V6] {
        let mut lab = Lab::new(fam, &[(9, 65001)]);
        let old = lab.settled(2, 1, 9);
        flush_starts(&mut lab);
        resolve(&mut lab.bgp, &fam.nexthop(2), false);
        resolve(&mut lab.bgp, &fam.nexthop(2), true);
        flush_done(&mut lab);
        lab.announce(3, 1);
        assert_eq!(lab.sent(9), [], "{fam:?}");
        lab.withdraw(2, 1);
        let sent = lab.sent(9);
        assert!(
            matches!(sent[..], [Add(1, _), Del(1, id)] if id == old),
            "{fam:?}: {sent:?}"
        );
    }
}

/// The same when a flush in flight defers the withdrawal.
#[tokio::test]
async fn a_queued_path_waits_after_a_deferred_withdrawal_of_one_never_had() {
    for fam in [V4, V6] {
        let mut lab = Lab::new(fam, &[(9, 65001)]);
        lab.announce(9, 1);
        lab.interval_ends();
        flush_starts(&mut lab);
        lab.announce(3, 1);
        lab.withdraw(9, 1);
        assert_eq!(lab.sent(9), [], "{fam:?}: deferred");
        flush_done(&mut lab);
        let sent = lab.sent(9);
        assert!(
            sent.iter().all(|s| matches!(s, Del(..))),
            "{fam:?}: {sent:?}"
        );
        lab.interval_ends();
        let sent = lab.sent(9);
        assert!(matches!(sent[..], [Add(1, _)]), "{fam:?}: {sent:?}");
    }
}

/// The one path goes: nothing is queued, and nothing is announced. Nor is a
/// path that was never sent and goes itself.
#[tokio::test]
async fn a_withdrawal_alone_announces_nothing() {
    for fam in FAMS {
        let mut lab = Lab::new(fam, &[(9, 65001)]);
        let old = lab.settled(2, 1, 9);
        lab.announce(3, 1);
        lab.withdraw(3, 1);
        assert!(matches!(lab.sent(9)[..], [Del(1, id)] if id != old));
        lab.withdraw(2, 1);
        assert_eq!(lab.sent(9), [Del(1, old)], "{fam:?}");
        lab.interval_ends();
        assert_eq!(lab.sent(9), [], "{fam:?}");
    }
}

/// Both paths have one next hop, which is lost: the queued one is no
/// replacement. (EVPN routes do not track their next hops this way.)
#[tokio::test]
async fn paths_that_go_together_are_not_announced() {
    for fam in [V4, V6, Vpnv4, Vpnv6] {
        let mut lab = Lab::new(fam, &[(9, 65001)]);
        let old = lab.settled(2, 1, 9);
        lab.update(3, 1, Some(2));
        let _ = lab.sent(9);
        resolve(&mut lab.bgp, &fam.nexthop(2), false);
        let sent = lab.sent(9);
        assert!(sent.contains(&Del(1, old)), "{fam:?}: {sent:?}");
        assert_eq!(sent.len(), 2, "{fam:?}: {sent:?}");
        assert!(
            sent.iter().all(|s| matches!(s, Del(..))),
            "{fam:?}: {sent:?}"
        );
    }
}

/// Neighbors that share the queue, which those of the unicast families do:
/// each is told of the new path once, but for the one it came from.
#[tokio::test]
async fn the_members_of_a_group_each_get_the_queued_path_once() {
    for fam in [V4, V6] {
        let mut lab = Lab::new(fam, &[(3, 65003), (8, 65003), (9, 65003)]);
        let old = lab.settled(2, 1, 9);
        for n in [3, 8] {
            assert_eq!(lab.sent(n), [Add(1, old)], "{fam:?}");
        }
        let idents = [3, 8, 9].map(|n| lab.peers[&n]);
        let members = &lab.group(9).members;
        assert!(idents.iter().all(|ident| members.contains(ident)));
        lab.announce(3, 1);
        lab.withdraw(2, 1);
        lab.interval_ends();
        for n in [8, 9] {
            let sent = lab.sent(n);
            assert!(
                matches!(sent[..], [Add(1, new), Del(1, gone)] if gone == old && new != old),
                "{fam:?}, neighbor {n}: {sent:?}"
            );
        }
        assert_eq!(lab.sent(3), [Del(1, old)], "{fam:?}: its own path");
    }
}

/// Neighbors 3 and 9 share a queue. The path of neighbor 3, the only one that
/// neighbor 9 has, goes while the one of neighbor 2 is queued: neighbor 9
/// needs that now, and neighbor 3, which lost nothing, has it wait. Returns
/// the identifier of the queued path.
fn one_member_is_sent_the_queued_path(fam: Fam) -> (Lab, u32) {
    let mut lab = Lab::new(fam, &[(3, 65003), (9, 65003)]);
    let old = lab.settled(3, 1, 9);
    assert_eq!(lab.sent(3), [], "{fam:?}: its own path");
    let members = lab.group(9).members.clone();
    assert!([3, 9].iter().all(|n| members.contains(&lab.peers[n])));
    lab.announce(2, 1);
    lab.withdraw(3, 1);
    let sent = lab.sent(9);
    let [Add(1, new), Del(1, gone)] = sent[..] else {
        panic!("{fam:?}: {sent:?}");
    };
    assert_eq!(gone, old, "{fam:?}");
    let sent = lab.sent(3);
    assert!(
        sent.iter().all(|s| matches!(s, Del(..))),
        "{fam:?}: {sent:?}"
    );
    (lab, new)
}

#[tokio::test]
async fn a_member_that_lost_nothing_waits_for_the_queued_path() {
    for fam in [V4, V6] {
        let (mut lab, new) = one_member_is_sent_the_queued_path(fam);
        // Another path in the same UPDATE does not bring this one back.
        lab.announce(2, 2);
        lab.interval_ends();
        let mut sent = lab.sent(3);
        sent.sort_by_key(|s| matches!(s, Add(2, _)));
        assert!(
            matches!(sent[..], [Add(1, id), Add(2, _)] if id == new),
            "{fam:?}: {sent:?}"
        );
        let sent = lab.sent(9);
        assert!(matches!(sent[..], [Add(2, _)]), "{fam:?}: {sent:?}");
        lab.interval_ends();
        assert_eq!((lab.sent(3), lab.sent(9)), (vec![], vec![]), "{fam:?}");
    }
}

/// The other way round: neighbor 3 has the path that goes and no other one,
/// neighbors 8 and 9 have that of neighbor 3 as well.
#[tokio::test]
async fn members_that_keep_another_path_wait_for_the_queued_one() {
    for fam in [V4, V6] {
        let mut lab = Lab::new(fam, &[(3, 65003), (8, 65003), (9, 65003)]);
        lab.settled(3, 1, 9);
        let old = lab.settled(2, 1, 9);
        for n in [3, 8] {
            let _ = lab.sent(n);
        }
        lab.announce(4, 1);
        lab.withdraw(2, 1);
        for n in [8, 9] {
            assert_eq!(lab.sent(n), [Del(1, old)], "{fam:?}, neighbor {n}");
        }
        let sent = lab.sent(3);
        assert!(
            matches!(sent[..], [Add(1, _), Del(1, id)] if id == old),
            "{fam:?}: {sent:?}"
        );
        lab.interval_ends();
        for n in [8, 9] {
            let sent = lab.sent(n);
            assert!(
                matches!(sent[..], [Add(1, _)]),
                "{fam:?}, neighbor {n}: {sent:?}"
            );
        }
        assert_eq!(lab.sent(3), [], "{fam:?}: not again");
    }
}

/// The queued path changes after one member was sent it: that one needs the
/// new version as well.
#[tokio::test]
async fn a_new_version_of_the_queued_path_goes_to_all_members() {
    for fam in [V4, V6] {
        let (mut lab, new) = one_member_is_sent_the_queued_path(fam);
        lab.change(2, 1);
        lab.interval_ends();
        for n in [3, 9] {
            assert_eq!(lab.sent(n), [Add(1, new)], "{fam:?}, neighbor {n}");
        }
    }
}

/// The member that was sent the path leaves the group and is back before the
/// interval ends: a new session of it starts from nothing.
#[tokio::test]
async fn a_member_that_comes_back_is_sent_the_queued_path() {
    for fam in [V4, V6] {
        let (mut lab, new) = one_member_is_sent_the_queued_path(fam);
        let ident = lab.peers[&9];
        let (top, peers) = split(&mut lab.bgp);
        detach(top.update_groups, peers, ident);
        attach(
            top.update_groups,
            peers,
            ident,
            *top.router_id,
            top.as_sets_withdraw,
        );
        let with = lab.peers[&3];
        assert!(lab.group(9).members.contains(&with), "{fam:?}: same group");
        lab.interval_ends();
        for n in [3, 9] {
            assert_eq!(lab.sent(n), [Add(1, new)], "{fam:?}, neighbor {n}");
        }
    }
}

/// A flush of the queue ends.
fn flush_done(lab: &mut Lab) {
    let fam = lab.fam;
    let gid = lab.group(9).id.clone();
    let none = UpdateGroupCounters::default();
    let (top, peers) = split(&mut lab.bgp);
    let (groups, tx, id) = (top.update_groups, top.tx, *top.router_id);
    if fam == V4 {
        flush_done_ipv4(
            groups,
            peers,
            tx,
            &gid,
            none,
            top.interface_addrs,
            id,
            false,
        );
    } else {
        flush_done_ipv6(groups, peers, tx, &gid, none, id, false);
    }
}

fn flush_starts(lab: &mut Lab) {
    let v4 = lab.fam == V4;
    let group = lab.group(9);
    group.flush_inflight_ipv4 = v4;
    group.flush_inflight_ipv6 = !v4;
}

/// The path goes while a flush runs, which defers the withdrawal: the queued
/// path goes out before it then, too.
#[tokio::test]
async fn a_deferred_withdrawal_comes_after_the_queued_path() {
    for fam in [V4, V6] {
        let mut lab = Lab::new(fam, &[(9, 65001)]);
        let old = lab.settled(2, 1, 9);
        flush_starts(&mut lab);
        lab.announce(3, 1);
        lab.withdraw(2, 1);
        assert_eq!(lab.sent(9), [], "{fam:?}: deferred");
        flush_done(&mut lab);
        let sent = lab.sent(9);
        assert!(
            matches!(sent[..], [Add(1, new), Del(1, gone)] if gone == old && new != old),
            "{fam:?}: {sent:?}"
        );
        lab.interval_ends();
        assert_eq!(lab.sent(9), [], "{fam:?}");
    }
}

/// The path comes back, under its identifier, before the flush ends: the
/// deferred withdrawal would take it away until the next flush.
#[tokio::test]
async fn a_deferred_withdrawal_is_dropped_when_the_path_is_back() {
    for fam in [V4, V6] {
        let mut lab = Lab::new(fam, &[(9, 65001)]);
        let old = lab.settled(2, 1, 9);
        flush_starts(&mut lab);
        resolve(&mut lab.bgp, &fam.nexthop(2), false);
        resolve(&mut lab.bgp, &fam.nexthop(2), true);
        flush_done(&mut lab);
        assert_eq!(lab.sent(9), [], "{fam:?}");
        lab.interval_ends();
        assert_eq!(lab.sent(9), [Add(1, old)], "{fam:?}");
    }
}

/// The same for a neighbor without path identifiers.
#[tokio::test]
async fn a_deferred_withdrawal_is_dropped_when_the_prefix_is_back() {
    for fam in [V4, V6] {
        let mut lab = Lab::new(fam, &[]);
        let (ident, mut rx) = add_peer(&mut lab.bgp, "10.0.0.9", 65001, &[fam.afi_safi()], &[]);
        let peer = lab.bgp.peers.get_mut_by_idx(ident).unwrap();
        assert_eq!(peer.peer_type, PeerType::IBGP);
        peer.as4 = true;
        lab.peers.insert(9, ident);
        lab.announce(2, 1);
        lab.interval_ends();
        assert!(rx.try_recv().is_ok(), "{fam:?}: announced");
        flush_starts(&mut lab);
        lab.withdraw(2, 1);
        lab.announce(3, 1);
        flush_done(&mut lab);
        assert!(rx.try_recv().is_err(), "{fam:?}: not withdrawn");
        lab.interval_ends();
        assert!(rx.try_recv().is_ok(), "{fam:?}: replaced");
    }
}
