//! Statistics Reports (RFC 7854 §4.8): every `stats-interval`, what a
//! session is told about each peer it was told of.
//!
//! * Of a **neighbor**: how many of its UPDATEs were refused for a loop or
//!   taken as withdrawn (counters, kept on the peer from the moment its
//!   session reached Established), and how many routes its Adj-RIBs-In
//!   hold, in all and per family (gauges, read from the tables when the
//!   report is made); and how many routes it is sent, as outbound policy
//!   left them, per family and in all (RFC 8671 §6.2).
//! * Of the **Loc-RIB** (RFC 9069 §5.6): how many routes it holds, in all
//!   and per family monitored.
//!
//! A statistic the router does not keep is not sent; RFC 7854 leaves each
//! of them optional. Not kept: prefixes rejected by inbound policy (0),
//! duplicate advertisements, withdraws and updates (1, 2, 13), and loops
//! in a confederation (6).
//!
//! The target task keeps the time ([`BmpNotice::StatsDue`]); the BGP task
//! holds the numbers. With shard workers the IPv4 unicast Adj-RIBs-In are
//! theirs: each is asked for its part, and the round goes out when the
//! last has answered ([`StatsGather`]).
//!
//! [`BmpNotice::StatsDue`]: super::BmpNotice::StatsDue

use std::collections::BTreeMap;

use bgp_packet::{Afi, RouteDistinguisher, Safi};
use bmp_packet::Stat;

use crate::bgp::adj_rib::{AdjRibMupTable, In, ShardAdjIn};
use crate::bgp::peer::Peer;
use crate::bgp::route::BgpRib;

use super::Ribs;
use super::config::BmpFamily;
use super::{adj_rib_out, evpn, flowspec, mup, tables};

/// The families a neighbor's Adj-RIB-In has a table for, in the order a
/// report lists them.
const ADJ_IN_FAMILIES: [(Afi, Safi); 12] = [
    (Afi::Ip, Safi::Unicast),
    (Afi::Ip6, Safi::Unicast),
    (Afi::Ip, Safi::MplsLabel),
    (Afi::Ip6, Safi::MplsLabel),
    (Afi::Ip, Safi::MplsVpn),
    (Afi::Ip6, Safi::MplsVpn),
    (Afi::L2vpn, Safi::Evpn),
    (Afi::Ip, Safi::Mup),
    (Afi::Ip6, Safi::Mup),
    (Afi::Ip, Safi::Flowspec),
    (Afi::Ip6, Safi::Flowspec),
    (Afi::LinkState, Safi::LinkState),
];

/// How many routes `table` holds. A neighbor that sends no path
/// identifiers has one route per prefix, and the answer is the number of
/// prefixes. One that does (`paths`) has a route per path, and each is
/// counted: that is what a station holds for it.
pub fn rows<K>(table: &BTreeMap<K, Vec<BgpRib>>, paths: bool) -> u64 {
    if paths {
        table.values().map(|rows| rows.len() as u64).sum()
    } else {
        table.len() as u64
    }
}

/// The MUP routes of one family, which is that of the address a
/// route's key is made of ([`mup::family`]). Both families share the
/// tables, so each route is looked at.
fn mup_rows(tables: &BTreeMap<RouteDistinguisher, AdjRibMupTable<In>>, of: BmpFamily) -> u64 {
    tables
        .values()
        .flat_map(|table| table.0.iter())
        .filter(|(prefix, _)| mup::family(prefix) == of)
        .map(|(_, rows)| rows.len() as u64)
        .sum()
}

/// How many routes of a family the Adj-RIB-In of `peer` holds: `held` is
/// the part of it the shard keeps, the rest is on the peer.
fn family_rows(peer: &Peer, held: Option<&ShardAdjIn>, afi: Afi, safi: Safi) -> u64 {
    let paths = peer.opt.is_add_path_recv(afi, safi);
    let shard = |count: fn(&ShardAdjIn, bool) -> u64| held.map_or(0, |adj_in| count(adj_in, paths));
    match (afi, safi) {
        (Afi::Ip, Safi::Unicast) => shard(|a, paths| rows(&a.v4.0, paths)),
        (Afi::Ip6, Safi::Unicast) => shard(|a, paths| rows(&a.v6.0, paths)),
        (Afi::Ip, Safi::MplsLabel) => shard(|a, paths| rows(&a.v4lu.0, paths)),
        (Afi::Ip6, Safi::MplsLabel) => shard(|a, paths| rows(&a.v6lu.0, paths)),
        (Afi::Ip, Safi::MplsVpn) => {
            shard(|a, paths| a.v4vpn.values().map(|t| rows(&t.0, paths)).sum())
        }
        (Afi::Ip6, Safi::MplsVpn) => {
            shard(|a, paths| a.v6vpn.values().map(|t| rows(&t.0, paths)).sum())
        }
        (Afi::L2vpn, Safi::Evpn) => peer.adj_in.evpn.values().map(|t| rows(&t.0, paths)).sum(),
        (Afi::Ip, Safi::Mup) => mup_rows(&peer.adj_in.mup, BmpFamily::MupV4),
        (Afi::Ip6, Safi::Mup) => mup_rows(&peer.adj_in.mup, BmpFamily::MupV6),
        (Afi::Ip, Safi::Flowspec) => rows(&peer.adj_in.flowspec_v4.0, paths),
        (Afi::Ip6, Safi::Flowspec) => rows(&peer.adj_in.flowspec_v6.0, paths),
        (Afi::LinkState, Safi::LinkState) => rows(&peer.adj_in.bgp_ls.0, paths),
        _ => 0,
    }
}

/// What a Statistics Report says of a neighbor, in the order of the
/// statistic types.
///
/// `held` is what the shard keeps of the neighbor's Adj-RIB-In. With
/// shard workers the IPv4 unicast table is not in it: `pooled_v4` is
/// then the count gathered from them.
///
/// Every family the session carries and the Adj-RIB-In has a table for
/// is listed, an empty one with zero; their sum is the total. Route
/// target membership and SR Policy routes are kept elsewhere and are
/// not counted.
pub fn neighbor(peer: &Peer, held: Option<&ShardAdjIn>, pooled_v4: Option<u64>) -> Vec<Stat> {
    let faults = peer.update_faults;
    let families: Vec<Stat> = ADJ_IN_FAMILIES
        .into_iter()
        .filter(|(afi, safi)| peer.is_afi_safi(*afi, *safi))
        .map(|(afi, safi)| {
            let routes = match (afi, safi, pooled_v4) {
                (Afi::Ip, Safi::Unicast, Some(routes)) => routes,
                _ => family_rows(peer, held, afi, safi),
            };
            Stat::AdjRibInFamily {
                afi: afi.into(),
                safi: safi.into(),
                routes,
            }
        })
        .collect();
    let total = families
        .iter()
        .map(|stat| match stat {
            Stat::AdjRibInFamily { routes, .. } => *routes,
            _ => 0,
        })
        .sum();

    let mut stats = vec![
        Stat::ClusterListLoops(faults.cluster_list_loops),
        Stat::AsPathLoops(faults.as_path_loops),
        Stat::OriginatorIdLoops(faults.originator_id_loops),
        Stat::AdjRibIn(total),
    ];
    stats.extend(families);
    stats.push(Stat::TreatAsWithdrawUpdates(
        faults.treat_as_withdraw_updates,
    ));
    stats.push(Stat::TreatAsWithdrawPrefixes(
        faults.treat_as_withdraw_prefixes,
    ));
    stats
}

/// What a Statistics Report says, behind [`neighbor`], of the routes a
/// neighbor is sent, as outbound policy left them (RFC 8671 §6.2): for
/// each family the session carries, how many its table holds (type 17).
/// Before them their sum (type 15), when that is all the neighbor is
/// sent: when the session carries no family that is not counted.
/// `egress_v4` is `Some` where an egress task holds the IPv4 unicast
/// table, with what it counted ([`super::egress::count`]); while it has
/// counted nothing that family is not counted, and a sum of a part is
/// not sent as the total.
pub fn sent(peer: &Peer, egress_v4: Option<Option<u64>>) -> Vec<Stat> {
    let counted = |family: BmpFamily| match egress_v4 {
        Some(counted) if family == BmpFamily::Ipv4 => counted.is_some(),
        _ => true,
    };
    let carried = |family: BmpFamily| {
        let afi_safi = family.afi_safi();
        peer.is_afi_safi(afi_safi.afi, afi_safi.safi)
    };
    let families: Vec<Stat> = BmpFamily::ALL
        .into_iter()
        .filter(|family| counted(*family) && carried(*family))
        .map(|family| {
            let afi_safi = family.afi_safi();
            let add_path = peer.opt.is_add_path_send(afi_safi.afi, afi_safi.safi);
            Stat::AdjRibOutPostFamily {
                afi: afi_safi.afi.into(),
                safi: afi_safi.safi.into(),
                routes: match egress_v4 {
                    Some(Some(routes)) if family == BmpFamily::Ipv4 => routes,
                    _ => adj_rib_out::routes(peer, family, add_path),
                },
            }
        })
        .collect();
    let all = ADJ_IN_FAMILIES.into_iter().all(|(afi, safi)| {
        !peer.is_afi_safi(afi, safi)
            || BmpFamily::from_afi_safi(bgp_packet::AfiSafi::new(afi, safi)).is_some_and(counted)
    });
    let mut stats = Vec::with_capacity(families.len() + 1);
    if all && !families.is_empty() {
        let total = families
            .iter()
            .map(|stat| match stat {
                Stat::AdjRibOutPostFamily { routes, .. } => *routes,
                _ => 0,
            })
            .sum();
        stats.push(Stat::AdjRibOutPost(total));
    }
    stats.extend(families);
    stats
}

/// What a Statistics Report says of the Loc-RIB (RFC 9069 §5.6): the
/// routes selected, in all and for each of `families`, the ones the
/// session is shown. `ribs` holds the tables — with shard workers
/// main's mirror of theirs.
pub fn loc_rib<'a>(ribs: impl Into<Ribs<'a>>, families: &[BmpFamily]) -> Vec<Stat> {
    let Ribs { shard, held } = ribs.into();
    let per_family: Vec<Stat> = families
        .iter()
        .map(|family| {
            let afi_safi = family.afi_safi();
            let routes = match family {
                BmpFamily::Evpn => held.map_or(0, |held| evpn::selected(held.local_rib)),
                BmpFamily::MupV4 | BmpFamily::MupV6 => {
                    held.map_or(0, |held| mup::selected(held.local_rib, *family))
                }
                BmpFamily::FlowspecV4 | BmpFamily::FlowspecV6 => held.map_or(0, |held| {
                    flowspec::selected_count(flowspec::table(held.local_rib, *family))
                }),
                BmpFamily::LinkState => held.map_or(0, |held| held.local_rib.bgp_ls.selected.len()),
                BmpFamily::Ipv4
                | BmpFamily::Ipv6
                | BmpFamily::LabelV4
                | BmpFamily::LabelV6
                | BmpFamily::VpnV4
                | BmpFamily::VpnV6 => tables::selected(shard, *family),
            };
            Stat::LocRibFamily {
                afi: afi_safi.afi.into(),
                safi: afi_safi.safi.into(),
                routes: routes as u64,
            }
        })
        .collect();
    let total = per_family
        .iter()
        .map(|stat| match stat {
            Stat::LocRibFamily { routes, .. } => *routes,
            _ => 0,
        })
        .sum();
    let mut stats = vec![Stat::LocRib(total)];
    stats.extend(per_family);
    stats
}

/// One shard worker's part of a neighbor's IPv4 unicast Adj-RIB-In: the
/// neighbor, the Peer Up the worker was told of it, and the routes.
pub type WorkerCount = (usize, u32, u64);

/// A round of Statistics Reports that waits for the shard workers: each
/// was asked for its part of every neighbor's IPv4 unicast Adj-RIB-In.
#[derive(Debug)]
pub struct StatsGather {
    /// Names the round: the workers answer with it.
    pub round: u64,
    workers: usize,
    /// Workers that have not answered.
    waiting: usize,
    /// Per neighbor and Peer Up: how many workers answered for it, and
    /// the sum of what they said.
    v4: BTreeMap<(usize, u32), (usize, u64)>,
}

impl StatsGather {
    pub fn new(round: u64, workers: usize) -> Self {
        StatsGather {
            round,
            workers,
            waiting: workers,
            v4: BTreeMap::new(),
        }
    }

    /// A worker answers. Says whether it was the last.
    pub fn answer(&mut self, counts: Vec<WorkerCount>) -> bool {
        for (ident, epoch, routes) in counts {
            let sum = self.v4.entry((ident, epoch)).or_default();
            sum.0 += 1;
            sum.1 += routes;
        }
        self.waiting = self.waiting.saturating_sub(1);
        self.waiting == 0
    }

    /// The routes in the IPv4 unicast Adj-RIB-In of neighbor `ident`,
    /// whose Peer Up is `epoch`. `None` when a worker did not answer for
    /// that Peer Up: the session began, or ended and began again, after
    /// the worker was asked, and what it counted is not this session's.
    pub fn v4_unicast(&self, ident: usize, epoch: u32) -> Option<u64> {
        self.v4
            .get(&(ident, epoch))
            .filter(|(answered, _)| *answered == self.workers)
            .map(|(_, routes)| *routes)
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use bgp_packet::MupPrefix;

    use crate::bgp::shard::BgpShard;

    use super::*;

    #[test]
    fn a_route_is_a_path_only_where_paths_are_told_apart() {
        let mut table: BTreeMap<u8, Vec<BgpRib>> = BTreeMap::new();
        let row = || {
            BgpRib::new(
                1,
                std::net::Ipv4Addr::new(10, 0, 0, 1),
                crate::bgp::route::BgpRibType::EBGP,
                0,
                0,
                &bgp_packet::BgpAttr::default(),
                None,
                None,
                false,
            )
        };
        table.insert(1, vec![row()]);
        table.insert(2, vec![row(), row(), row()]);
        assert_eq!(rows(&table, false), 2);
        assert_eq!(rows(&table, true), 4);
    }

    #[test]
    fn a_round_waits_for_every_worker() {
        let mut gather = StatsGather::new(7, 3);
        assert!(!gather.answer(vec![(1, 10, 5), (2, 20, 1)]));
        assert!(!gather.answer(vec![(1, 10, 0), (2, 20, 1)]));
        // Not before the last has answered.
        assert_eq!(gather.v4_unicast(1, 10), None);
        assert!(gather.answer(vec![(1, 10, 2), (2, 20, 1)]));
        assert_eq!(gather.v4_unicast(1, 10), Some(7));
        assert_eq!(gather.v4_unicast(2, 20), Some(3));
    }

    const V4U: (Afi, Safi) = (Afi::Ip, Safi::Unicast);
    const V6U: (Afi, Safi) = (Afi::Ip6, Safi::Unicast);
    const EVPN: (Afi, Safi) = (Afi::L2vpn, Safi::Evpn);

    fn row(ident: usize, id: u32) -> BgpRib {
        BgpRib::new(
            ident,
            std::net::Ipv4Addr::new(10, 0, 0, 1),
            crate::bgp::route::BgpRibType::EBGP,
            id,
            0,
            &bgp_packet::BgpAttr::default(),
            None,
            None,
            false,
        )
    }

    /// A neighbor whose session carries `families`.
    fn peer(families: &[(Afi, Safi)]) -> Peer {
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        Box::leak(Box::new(rx));
        let mut peer = Peer::new(
            1,
            65100,
            std::net::Ipv4Addr::new(10, 255, 0, 1),
            65001,
            "10.0.0.2".parse::<IpAddr>().unwrap(),
            None,
            tx,
            crate::context::ProtoContext::default_table_no_rib(),
        );
        for (afi, safi) in families {
            let entry = peer
                .cap_map
                .entries
                .entry(bgp_packet::CapMultiProtocol::new(afi, safi))
                .or_default();
            entry.send = true;
            entry.recv = true;
        }
        peer
    }

    /// The neighbor's routes come with path identifiers in `family`.
    fn with_paths(mut peer: Peer, (afi, safi): (Afi, Safi)) -> Peer {
        peer.opt.add_path.insert(
            bgp_packet::AfiSafi::new(afi, safi),
            bgp_packet::Direct {
                send: false,
                recv: true,
            },
        );
        peer
    }

    /// A shard that holds, of neighbor 1: 10.1.0.0/16 with two paths and
    /// 10.2.0.0/16 with one, and 2001:db8:1::/48.
    fn held() -> BgpShard {
        let mut shard = BgpShard::default();
        for (prefix, id) in [("10.1.0.0/16", 1), ("10.1.0.0/16", 2), ("10.2.0.0/16", 1)] {
            shard.adj_in_add_v4(1, None, prefix.parse().unwrap(), &row(1, id));
        }
        shard.adj_in_add_v6(1, "2001:db8:1::/48".parse().unwrap(), &row(1, 0));
        shard
    }

    fn family((afi, safi): (Afi, Safi), routes: u64) -> Stat {
        Stat::AdjRibInFamily {
            afi: afi.into(),
            safi: safi.into(),
            routes,
        }
    }

    fn sent_family((afi, safi): (Afi, Safi), routes: u64) -> Stat {
        Stat::AdjRibOutPostFamily {
            afi: afi.into(),
            safi: safi.into(),
            routes,
        }
    }

    /// Each counter under the statistic that is its own, every family of
    /// the session with its table's routes, an empty one with zero, and
    /// their sum as the total.
    #[tokio::test]
    async fn a_neighbors_report_lists_its_counters_and_every_family_it_carries() {
        let mut peer = peer(&[V4U, V6U, EVPN]);
        peer.update_faults = crate::bgp::peer::UpdateFaults {
            as_path_loops: 1,
            originator_id_loops: 2,
            cluster_list_loops: 3,
            treat_as_withdraw_updates: 4,
            treat_as_withdraw_prefixes: 5,
        };
        let shard = held();
        assert_eq!(
            neighbor(&peer, shard.adj_in(1), None),
            [
                Stat::ClusterListLoops(3),
                Stat::AsPathLoops(1),
                Stat::OriginatorIdLoops(2),
                Stat::AdjRibIn(3),
                family(V4U, 2),
                family(V6U, 1),
                family(EVPN, 0),
                Stat::TreatAsWithdrawUpdates(4),
                Stat::TreatAsWithdrawPrefixes(5),
            ]
        );
        // What it is sent, of every family the session carries (RFC
        // 8671 §6.2), behind their total.
        assert_eq!(
            sent(&peer, None),
            [
                Stat::AdjRibOutPost(0),
                sent_family(V4U, 0),
                sent_family(V6U, 0),
                sent_family(EVPN, 0),
            ]
        );
        // An egress task holds the IPv4 table: what it counted stands
        // for that family, and in the total.
        assert_eq!(
            sent(&peer, Some(Some(7))),
            [
                Stat::AdjRibOutPost(7),
                sent_family(V4U, 7),
                sent_family(V6U, 0),
                sent_family(EVPN, 0),
            ]
        );
        // It has counted nothing yet: the family is not counted, and a
        // sum of the others is not sent as the total.
        assert_eq!(
            sent(&peer, Some(None)),
            [sent_family(V6U, 0), sent_family(EVPN, 0)]
        );
        // The wire's numbers for the families.
        assert_eq!(
            family(EVPN, 0),
            Stat::AdjRibInFamily {
                afi: 25,
                safi: 70,
                routes: 0
            }
        );
    }

    /// A family the session does not carry is not listed, whatever a
    /// table holds; a neighbor nothing is held of has empty tables.
    #[tokio::test]
    async fn a_family_the_session_does_not_carry_is_not_listed() {
        let shard = held();
        let only_v6 = neighbor(&peer(&[V6U]), shard.adj_in(1), None);
        assert_eq!(only_v6[3..5], [Stat::AdjRibIn(1), family(V6U, 1)]);
        assert_eq!(only_v6.len(), 7);
        assert_eq!(
            sent(&peer(&[V6U]), None),
            [Stat::AdjRibOutPost(0), sent_family(V6U, 0)],
            "all it is sent is counted, and has its total"
        );

        let nothing_held = neighbor(&peer(&[V4U, V6U]), None, None);
        assert_eq!(
            nothing_held[3..6],
            [Stat::AdjRibIn(0), family(V4U, 0), family(V6U, 0)]
        );
    }

    /// Where the neighbor sends path identifiers a route is a path — in
    /// that family, and in no other.
    #[tokio::test]
    async fn a_neighbor_that_sends_path_identifiers_has_its_paths_counted() {
        let shard = held();
        let peer = with_paths(peer(&[V4U, V6U]), V4U);
        assert_eq!(
            neighbor(&peer, shard.adj_in(1), None)[3..6],
            [Stat::AdjRibIn(4), family(V4U, 3), family(V6U, 1)]
        );
    }

    /// With shard workers the IPv4 unicast table is theirs: what they
    /// counted stands for it, and for it alone.
    #[tokio::test]
    async fn what_the_workers_counted_stands_for_the_ipv4_unicast_table() {
        let shard = held();
        assert_eq!(
            neighbor(&peer(&[V4U, V6U]), shard.adj_in(1), Some(9))[3..6],
            [Stat::AdjRibIn(10), family(V4U, 9), family(V6U, 1)]
        );
        // A session without IPv4 unicast has no place for it.
        assert_eq!(
            neighbor(&peer(&[V6U]), shard.adj_in(1), Some(9))[3..5],
            [Stat::AdjRibIn(1), family(V6U, 1)]
        );
    }

    /// The tables the main task keeps on the peer are counted from there:
    /// EVPN per route distinguisher, MUP by the family of each route.
    #[tokio::test]
    async fn the_families_kept_on_the_peer_are_counted_there() {
        let mup4 = (Afi::Ip, Safi::Mup);
        let mup6 = (Afi::Ip6, Safi::Mup);
        let mut peer = peer(&[mup4, mup6]);
        let rd: RouteDistinguisher = "65001:1".parse().unwrap();
        let table = peer.adj_in.mup.entry(rd).or_default();
        let v4 = MupPrefix::Isd {
            prefix: "10.0.0.0/8".parse().unwrap(),
        };
        let v6 = MupPrefix::Dsd {
            address: "2001:db8::1".parse().unwrap(),
        };
        table.0.insert(v4, vec![row(1, 0)]);
        table.0.insert(v6, vec![row(1, 0), row(1, 1)]);
        assert_eq!(
            neighbor(&peer, None, None)[3..6],
            [Stat::AdjRibIn(3), family(mup4, 1), family(mup6, 2)]
        );
    }

    /// The Loc-RIB's report: the routes selected, for the families the
    /// session is shown and for no other, and their sum.
    #[test]
    fn the_loc_ribs_report_counts_the_families_the_session_is_shown() {
        let mut shard = BgpShard::default();
        for prefix in ["10.1.0.0/16", "10.2.0.0/16"] {
            shard.v4.update(prefix.parse().unwrap(), row(1, 0));
        }
        // A second path for a prefix is no second route.
        shard.v4.update("10.1.0.0/16".parse().unwrap(), row(2, 0));
        shard
            .v6
            .update("2001:db8:1::/48".parse().unwrap(), row(1, 0));
        let of = |afi: u16, routes: u64| Stat::LocRibFamily {
            afi,
            safi: 1,
            routes,
        };
        assert_eq!(
            loc_rib(&shard, &[BmpFamily::Ipv4, BmpFamily::Ipv6]),
            [Stat::LocRib(3), of(1, 2), of(2, 1)]
        );
        assert_eq!(
            loc_rib(&shard, &[BmpFamily::Ipv6]),
            [Stat::LocRib(1), of(2, 1)]
        );
        assert_eq!(loc_rib(&shard, &[]), [Stat::LocRib(0)]);
    }

    /// A worker that was told of another Peer Up of the neighbor, or of
    /// none, counted another session's routes: the sum is not the
    /// neighbor's.
    #[test]
    fn a_count_of_another_session_is_not_the_neighbors() {
        let mut gather = StatsGather::new(1, 2);
        gather.answer(vec![(1, 10, 5), (2, 20, 4)]);
        // The second worker answers for the Peer Up that followed, and
        // not at all for neighbor 2.
        assert!(gather.answer(vec![(1, 11, 0)]));
        assert_eq!(gather.v4_unicast(1, 10), None);
        assert_eq!(gather.v4_unicast(1, 11), None);
        assert_eq!(gather.v4_unicast(2, 20), None);
        // A neighbor nobody answered for.
        assert_eq!(gather.v4_unicast(3, 30), None);
    }
}
