//! EVPN (RFC 7432) as a monitoring station is shown it.
//!
//! The family differs from the families of prefixes in two ways.
//!
//! * **Its routes are no prefixes.** A route is told from the others by
//!   its route distinguisher and the key of its route type
//!   ([`EvpnKey`]), and its NLRI says more than that key: the Ethernet
//!   Segment and the labels of a MAC/IP route, the gateway of an IP
//!   prefix route, the flags of the multicast ones. A table row keeps
//!   those beside its attributes, and the NLRI reported is put together
//!   from the row ([`announced`]) — as the UPDATE of every family is
//!   (RFC 7854 §5). A route that is withdrawn has only its key left
//!   ([`withdrawn`]).
//! * **The shard does not hold it.** The Loc-RIB's tables are the BGP
//!   task's own (`LocalRib::evpn`), a neighbor's Adj-RIB-In is on the
//!   peer, and neither notes what changes in it. So the changes are
//!   noted where the tables are written: every write of the Loc-RIB's
//!   goes through three functions of `LocalRib`, which keep an
//!   [`EvpnJournal`]; the Adj-RIB-In is written in two places of the
//!   receive path, which tell the log the other families share
//!   ([`ReceivedLog`](super::adj_rib_in::ReceivedLog)). The dump walks
//!   the tables themselves. MUP is held the same way, and what the two
//!   share of it is in [`held`](super::held).
//!
//! Apart from that it is reported as the other families are: three
//! views, a dump closed by an End-of-RIB, then the changes.

use std::collections::BTreeMap;

use bgp_packet::{EvpnPrefix, EvpnRoute, RouteDistinguisher};

use crate::bgp::adj_rib::{AdjRibEvpnTable, In};
use crate::bgp::route::{
    BgpRib, LocalRib, LocalRibEvpnTable, evpn_route_from_prefix, evpn_route_from_row,
};

use super::config::BmpFamily;
use super::event::BmpNlri;
use super::held::{self, Journal, RdKey};
use super::tables::RouteName;

/// What tells an EVPN route from the others: its route distinguisher,
/// and the key of its route type.
pub type EvpnKey = RdKey<EvpnPrefix>;

/// What the EVPN tables of the Loc-RIB changed.
pub type EvpnJournal = Journal<EvpnKey>;

impl RouteName for EvpnKey {
    fn nlri(&self, _family: BmpFamily, row: Option<&BgpRib>) -> BmpNlri {
        BmpNlri::Evpn(match row {
            Some(row) => announced(&self.rd, &self.prefix, row),
            None => withdrawn(&self.rd, &self.prefix),
        })
    }
}

/// The NLRI of the route `(rd, prefix)` as `row` has it. Without a path
/// identifier: the UPDATE says the one a neighbor gave, zero included,
/// beside it ([`BmpRoute::path_id`](super::event::BmpRoute::path_id)).
pub fn announced(rd: &RouteDistinguisher, prefix: &EvpnPrefix, row: &BgpRib) -> EvpnRoute {
    evpn_route_from_row(rd, prefix, row, 0)
}

/// The NLRI the route `(rd, prefix)` is withdrawn with: its key, and
/// zero in every field that is no part of it — a withdrawal is matched
/// on the key (RFC 7432 §7), and the path that had the rest is gone.
///
/// That is the NLRI the router withdraws a route with itself, but for
/// the label of a MAC/IP route: there the router writes the VNI its own
/// route distinguishers are numbered with, which a distinguisher from
/// elsewhere does not say.
pub fn withdrawn(rd: &RouteDistinguisher, prefix: &EvpnPrefix) -> EvpnRoute {
    let mut route = evpn_route_from_prefix(rd, prefix, 0);
    if let EvpnRoute::Mac(mac) = &mut route {
        mac.vni = 0;
    }
    route
}

/// How many EVPN routes have a selected path.
pub fn selected(local_rib: &LocalRib) -> usize {
    local_rib
        .evpn
        .values()
        .map(|table| table.selected.len())
        .sum()
}

/// [`held::walk`] of a neighbor's Adj-RIB-In: each route with the paths
/// the neighbor sent for it.
pub fn received_after<'a>(
    tables: &'a BTreeMap<RouteDistinguisher, AdjRibEvpnTable<In>>,
    after: Option<&EvpnKey>,
    max: usize,
) -> (Vec<(EvpnKey, &'a Vec<BgpRib>)>, bool) {
    held::walk(tables, after, max, |table| &table.0, |_| true)
}

/// [`held::walk`] of the candidate paths: each route with every path it has,
/// whoever each is from.
pub fn candidates_after<'a>(
    tables: &'a BTreeMap<RouteDistinguisher, LocalRibEvpnTable>,
    after: Option<&EvpnKey>,
    max: usize,
) -> (Vec<(EvpnKey, &'a Vec<BgpRib>)>, bool) {
    held::walk(tables, after, max, |table| &table.cands, |_| true)
}

/// [`held::walk`] of the selected paths: the Loc-RIB.
pub fn selected_after<'a>(
    tables: &'a BTreeMap<RouteDistinguisher, LocalRibEvpnTable>,
    after: Option<&EvpnKey>,
    max: usize,
) -> (Vec<(EvpnKey, &'a BgpRib)>, bool) {
    held::walk(tables, after, max, |table| &table.selected, |_| true)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use bgp_packet::{BgpAttr, Label};

    use crate::bgp::route::BgpRibType;

    use super::*;

    fn rd(text: &str) -> RouteDistinguisher {
        text.parse().unwrap()
    }

    /// The MAC/IP route of the MAC address 02:00:00:00:00:`n`.
    fn mac(n: u8) -> EvpnPrefix {
        EvpnPrefix::MacIp {
            eth_tag: 0,
            mac: [2, 0, 0, 0, 0, n],
            ip: None,
        }
    }

    fn imet() -> EvpnPrefix {
        EvpnPrefix::InclusiveMulticast {
            eth_tag: 0,
            orig: "192.0.2.2".parse().unwrap(),
        }
    }

    fn row(label: Option<u32>) -> BgpRib {
        let mut row = BgpRib::new(
            2,
            Ipv4Addr::new(10, 0, 0, 2),
            BgpRibType::EBGP,
            7,
            0,
            &BgpAttr::default(),
            label.map(|label| Label::new(label, 0, true)),
            None,
            false,
        );
        row.esi = Some([0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
        row.evpn_label2 = Some(5000);
        row
    }

    /// An announced route says what its row has beside the key; the
    /// path identifier is no part of the NLRI here, whatever the row's.
    #[test]
    fn an_announced_route_is_its_key_and_what_the_row_says_beside_it() {
        let EvpnRoute::Mac(sent) = announced(&rd("65000:1"), &mac(1), &row(Some(100))) else {
            panic!("a MAC/IP route");
        };
        assert_eq!(sent.id, 0);
        assert_eq!(sent.rd, rd("65000:1"));
        assert_eq!(sent.mac, [2, 0, 0, 0, 0, 1]);
        assert_eq!(sent.vni, 100);
        assert_eq!(sent.label2, Some(5000));
        assert_eq!(sent.esi[9], 9);

        let key = EvpnKey::new(rd("65000:1"), mac(1));
        let nlri = key.nlri(BmpFamily::Evpn, Some(&row(Some(100))));
        assert_eq!(nlri, BmpNlri::Evpn(EvpnRoute::Mac(sent)));
    }

    /// A withdrawn route is its key, and zero where the path that is
    /// gone said more — the label of a MAC/IP route too, where the
    /// router's own withdrawal writes a number taken from its own
    /// distinguishers.
    #[test]
    fn a_withdrawn_route_is_its_key_and_nothing_else() {
        // A distinguisher as the router numbers its own: the VNI 1000
        // is in it.
        for in_rd in ["65000:1", "10.0.0.1:1000"] {
            let EvpnRoute::Mac(gone) = withdrawn(&rd(in_rd), &mac(1)) else {
                panic!("a MAC/IP route");
            };
            assert_eq!((gone.id, gone.vni, gone.label2), (0, 0, None), "{in_rd}");
            assert_eq!(gone.esi, [0; 10]);
            assert_eq!((gone.rd, gone.mac), (rd(in_rd), [2, 0, 0, 0, 0, 1]));

            let key = EvpnKey::new(rd(in_rd), mac(1));
            let nlri = key.nlri(BmpFamily::Evpn, None);
            assert_eq!(nlri, BmpNlri::Evpn(EvpnRoute::Mac(gone)));
        }
        let EvpnRoute::Multicast(gone) = withdrawn(&rd("65000:1"), &imet()) else {
            panic!("an Inclusive Multicast route");
        };
        assert_eq!(gone.addr.to_string(), "192.0.2.2");
    }

    /// The journal notes nothing until it is told to, each half by
    /// itself.
    #[test]
    fn the_journal_notes_what_it_is_told_to() {
        let key = || EvpnKey::new(rd("65000:1"), mac(1));
        let mut journal = EvpnJournal::default();
        journal.selected.record(key());
        journal.candidates.record(key(), 2, 0);
        assert!(journal.is_empty());

        journal.watch(true, false);
        journal.selected.record(key());
        journal.candidates.record(key(), 2, 0);
        assert!(!journal.is_empty());
        assert_eq!(journal.selected.take(), [key()]);
        assert!(journal.candidates.take().is_empty());
        assert!(journal.is_empty());

        journal.watch(false, true);
        journal.selected.record(key());
        journal.candidates.record(key(), 2, 0);
        assert!(journal.selected.take().is_empty());
        assert_eq!(journal.candidates.take(), [(key(), 2, 0)]);
        assert_eq!(
            format!("{journal:?}"),
            "Journal { selected: false, candidates: true }"
        );
    }

    /// How many routes the Loc-RIB has: those with a selected path, in
    /// the tables of every distinguisher.
    #[test]
    fn the_selected_routes_are_counted_over_the_distinguishers() {
        let mut local_rib = LocalRib::default();
        assert_eq!(selected(&local_rib), 0);
        for (in_rd, n) in [("65000:1", 1), ("65000:1", 2), ("65000:2", 1)] {
            local_rib.update_evpn(rd(in_rd), mac(n), row(Some(100)));
        }
        // Another path of a route that has one.
        let mut other = row(Some(100));
        other.ident = 3;
        local_rib.update_evpn(rd("65000:1"), mac(1), other);
        assert_eq!(selected(&local_rib), 3);

        // A path taken out of a route the table never had leaves the
        // route's place behind, empty, until selection has been over
        // it: that is no route.
        assert!(
            local_rib
                .remove_evpn(rd("65000:2"), &mac(9), 0, 1)
                .is_empty()
        );
        assert_eq!(selected(&local_rib), 3);
        local_rib.select_best_path_evpn(&rd("65000:2"), &mac(9));
        assert_eq!(selected(&local_rib), 3);
    }

    /// A path of the route from `ident`, with an AS path of `hops`
    /// ASes: the shorter is the better.
    fn path(ident: usize, hops: usize) -> BgpRib {
        let asns = vec!["65002"; hops].join(" ");
        let attr = BgpAttr {
            aspath: Some(asns.parse().unwrap()),
            ..Default::default()
        };
        BgpRib::new(
            ident,
            Ipv4Addr::new(10, 0, 0, ident as u8),
            BgpRibType::EBGP,
            0,
            0,
            &attr,
            Some(Label::new(100, 0, true)),
            None,
            false,
        )
    }

    /// What the journal of `local_rib` noted since it was last asked:
    /// the candidate paths, each as the neighbor it is from, and how
    /// many routes have another selected path.
    fn noted(local_rib: &mut LocalRib) -> (Vec<usize>, usize) {
        let candidates = local_rib.bmp_evpn.candidates.take();
        let candidates = candidates.into_iter().map(|(_, ident, _)| ident);
        (
            candidates.collect(),
            local_rib.bmp_evpn.selected.take().len(),
        )
    }

    /// Every write of the EVPN tables goes through three functions of
    /// `LocalRib`, and each notes what it changed and nothing else: a
    /// candidate path that came or is another, a route whose selected
    /// path is another. A path put in again as it is, is no change, and
    /// neither is a selection that selects what was selected.
    #[test]
    fn the_tables_note_the_paths_and_the_routes_that_change() {
        let (red, host) = (rd("65000:1"), mac(1));
        let mut local_rib = LocalRib::default();
        // Nobody is shown anything: nothing is noted.
        local_rib.update_evpn(red, host.clone(), path(2, 2));
        local_rib.select_best_path_evpn(&red, &host);
        assert_eq!(noted(&mut local_rib), (vec![], 0));
        assert!(local_rib.bmp_evpn.is_empty());

        local_rib.bmp_evpn.watch(true, true);
        // The same path again, and a selection that changes nothing.
        local_rib.update_evpn(red, host.clone(), path(2, 2));
        local_rib.select_best_path_evpn(&red, &host);
        assert_eq!(noted(&mut local_rib), (vec![], 0));

        // It says something else of the route: the path is another, and
        // it is the selected one.
        let mut second = path(2, 2);
        second.evpn_label2 = Some(5000);
        local_rib.update_evpn(red, host.clone(), second.clone());
        assert_eq!(noted(&mut local_rib), (vec![2], 1));

        // A worse path of another neighbor: a candidate, and the route
        // is selected as it was. So when that path changes.
        local_rib.update_evpn(red, host.clone(), path(3, 4));
        assert_eq!(noted(&mut local_rib), (vec![3], 0));
        local_rib.update_evpn(red, host.clone(), path(3, 3));
        local_rib.select_best_path_evpn(&red, &host);
        assert_eq!(noted(&mut local_rib), (vec![3], 0));

        // A better one: both.
        local_rib.update_evpn(red, host.clone(), path(3, 1));
        assert_eq!(noted(&mut local_rib), (vec![3], 1));
        assert_eq!(local_rib.evpn[&red].selected[&host].ident, 3);

        // A path that is not there is taken out: nothing.
        assert!(local_rib.remove_evpn(red, &host, 0, 9).is_empty());
        assert!(local_rib.remove_evpn(red, &host, 5, 3).is_empty());
        local_rib.select_best_path_evpn(&red, &host);
        assert_eq!(noted(&mut local_rib), (vec![], 0));

        // The selected path is taken out: the path at once, the route
        // when the selection is run.
        assert_eq!(local_rib.remove_evpn(red, &host, 0, 3).len(), 1);
        assert_eq!(noted(&mut local_rib), (vec![3], 0));
        local_rib.select_best_path_evpn(&red, &host);
        assert_eq!(noted(&mut local_rib), (vec![], 1));
        assert_eq!(local_rib.evpn[&red].selected[&host].ident, 2);

        // The last path: the route is gone.
        local_rib.remove_evpn(red, &host, 0, 2);
        local_rib.select_best_path_evpn(&red, &host);
        assert_eq!(noted(&mut local_rib), (vec![2], 1));
        assert!(!local_rib.evpn[&red].selected.contains_key(&host));

        // Withdrawn once more: the route had no selected path and has
        // none, and there is nothing to tell.
        assert!(local_rib.remove_evpn(red, &host, 0, 2).is_empty());
        local_rib.select_best_path_evpn(&red, &host);
        assert_eq!(noted(&mut local_rib), (vec![], 0));

        // Each half by itself.
        local_rib.bmp_evpn.watch(false, true);
        local_rib.update_evpn(red, host.clone(), path(2, 2));
        assert_eq!(noted(&mut local_rib), (vec![2], 0));
        local_rib.bmp_evpn.watch(true, false);
        local_rib.update_evpn(red, host.clone(), path(2, 1));
        assert_eq!(noted(&mut local_rib), (vec![], 1));
    }

    /// While the sweep of a session that ended runs, the candidate
    /// paths that go are not noted — the neighbor's Peer Down says it —
    /// and the routes that lose their selected path are.
    #[test]
    fn a_paused_journal_notes_the_routes_and_not_the_paths() {
        let (red, host) = (rd("65000:1"), mac(1));
        let mut local_rib = LocalRib::default();
        local_rib.bmp_evpn.watch(true, true);
        local_rib.update_evpn(red, host.clone(), path(2, 2));
        noted(&mut local_rib);

        assert!(!local_rib.bmp_evpn.candidates.pause(true));
        local_rib.remove_evpn(red, &host, 0, 2);
        local_rib.select_best_path_evpn(&red, &host);
        local_rib.update_evpn(red, mac(2), path(2, 2));
        assert!(local_rib.bmp_evpn.candidates.pause(false));
        assert_eq!(noted(&mut local_rib), (vec![], 2));
    }

    /// Two rows say the same of an EVPN route when their attributes do
    /// and each field the NLRI is put together from does; a candidate
    /// path is another, too, when it is stale and was not.
    #[test]
    fn a_row_is_another_when_what_its_nlri_says_is() {
        use crate::bgp::route::{same_evpn_candidate, same_evpn_selected};

        let base = path(2, 2);
        assert!(same_evpn_selected(&base, &base.clone()));
        assert!(same_evpn_candidate(&base, &base.clone()));
        let changes: [fn(&mut BgpRib); 7] = [
            |row| row.esi = Some([1; 10]),
            |row| row.evpn_label2 = Some(5000),
            |row| row.evpn_gw_ip = Some("10.1.0.1".parse().unwrap()),
            |row| row.smet_flags = 0x06,
            |row| row.igmp_max_resp_time = 100,
            |row| row.label = Some(Label::new(101, 0, true)),
            |row| *row = path(2, 3),
        ];
        for (n, change) in changes.into_iter().enumerate() {
            let mut other = base.clone();
            change(&mut other);
            assert!(!same_evpn_selected(&base, &other), "change {n}");
            assert!(!same_evpn_candidate(&base, &other), "change {n}");
        }
        let mut stale = base.clone();
        stale.stale = true;
        assert!(same_evpn_selected(&base, &stale));
        assert!(!same_evpn_candidate(&base, &stale));
    }
}
