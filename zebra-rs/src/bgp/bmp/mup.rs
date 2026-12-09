//! MUP (draft-ietf-bess-mup-safi, SAFI 85) as a monitoring station is
//! shown it.
//!
//! It is held as EVPN is ([`held`](super::held)): the BGP task has the
//! tables, one per route distinguisher, and they are keyed by what tells
//! a route of a route type from the others ([`MupKey`]). Two things are
//! its own.
//!
//! * **Two families share the tables.** IPv4 MUP and IPv6 MUP are two
//!   address families on the wire, and one table here: a route is of the
//!   family of the address its key has ([`family`]) — the prefix of a
//!   segment discovery or a session, the address of a direct segment or
//!   of an endpoint. A station is shown each family as a RIB of its own,
//!   so the walk of one passes the routes of the other by, and what
//!   changes is noted for each ([`MupJournal`]).
//! * **A Type 1 Session Transformed route says more than its key.**
//!   Its TEID, QFI, endpoint and source are no part of the key; a table
//!   row keeps them beside its attributes, and the NLRI reported is put
//!   together from the row ([`announced`]), as the router's own sender
//!   does. A route that is withdrawn has only its key left
//!   ([`withdrawn`]).

use std::collections::BTreeMap;

use bgp_packet::{Afi, MupPrefix, MupRoute, RouteDistinguisher};

use crate::bgp::adj_rib::{AdjRibMupTable, In};
use crate::bgp::route::{BgpRib, LocalRib, LocalRibMupTable};

use super::config::BmpFamily;
use super::event::BmpNlri;
use super::held::{self, Journal, RdKey};
use super::tables::RouteName;

/// What tells a MUP route from the others: its route distinguisher, and
/// the key of its route type.
pub type MupKey = RdKey<MupPrefix>;

/// The family the route `prefix` is of: that of the address its key
/// has. A route of a type the router does not know has none it can
/// read, and is IPv4 MUP — as the router keeps it and sends it on.
pub fn family(prefix: &MupPrefix) -> BmpFamily {
    match prefix.afi() {
        Afi::Ip6 => BmpFamily::MupV6,
        _ => BmpFamily::MupV4,
    }
}

impl RouteName for MupKey {
    fn nlri(&self, _family: BmpFamily, row: Option<&BgpRib>) -> BmpNlri {
        BmpNlri::Mup(match row {
            Some(row) => announced(&self.rd, &self.prefix, row),
            None => withdrawn(&self.rd, &self.prefix),
        })
    }
}

/// The NLRI of the route `(rd, prefix)` as `row` has it. Without a path
/// identifier: the UPDATE says the one a neighbor gave, zero included,
/// beside it ([`BmpRoute::path_id`](super::event::BmpRoute::path_id)).
pub fn announced(rd: &RouteDistinguisher, prefix: &MupPrefix, row: &BgpRib) -> MupRoute {
    prefix.to_route_with(*rd, row.mup_st1.as_ref())
}

/// The NLRI the route `(rd, prefix)` is withdrawn with: its key, and
/// zero in every field that is no part of it — a withdrawal is matched
/// on the key, and the path that had the rest is gone. It is the NLRI
/// the router withdraws a route with itself.
pub fn withdrawn(rd: &RouteDistinguisher, prefix: &MupPrefix) -> MupRoute {
    prefix.to_route(*rd)
}

/// What the MUP tables of the Loc-RIB changed, for each of the two
/// families that share them: a target may be shown one and not the
/// other.
#[derive(Debug, Default)]
pub struct MupJournal {
    pub v4: Journal<MupKey>,
    pub v6: Journal<MupKey>,
}

impl MupJournal {
    /// The journal of `family`; of IPv4 MUP for a family that is not
    /// MUP at all.
    pub fn of(&mut self, family: BmpFamily) -> &mut Journal<MupKey> {
        match family {
            BmpFamily::MupV6 => &mut self.v6,
            _ => &mut self.v4,
        }
    }

    /// The journal of the family the route `prefix` is of.
    pub fn of_route(&mut self, prefix: &MupPrefix) -> &mut Journal<MupKey> {
        self.of(family(prefix))
    }

    /// Whether there is nothing to tell.
    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    /// Suspend or resume noting the candidate paths of both families,
    /// and say whether each was suspended.
    pub fn pause_candidates(&mut self, paused: (bool, bool)) -> (bool, bool) {
        (
            self.v4.candidates.pause(paused.0),
            self.v6.candidates.pause(paused.1),
        )
    }
}

/// How many routes of `family` have a selected path.
pub fn selected(local_rib: &LocalRib, of: BmpFamily) -> usize {
    local_rib
        .mup
        .values()
        .flat_map(|table| table.selected.keys())
        .filter(|prefix| family(prefix) == of)
        .count()
}

/// [`held::walk`] of a neighbor's Adj-RIB-In, for the routes of the
/// family `of`: each with the paths the neighbor sent for it.
pub fn received_after<'a>(
    tables: &'a BTreeMap<RouteDistinguisher, AdjRibMupTable<In>>,
    of: BmpFamily,
    after: Option<&MupKey>,
    max: usize,
) -> (Vec<(MupKey, &'a Vec<BgpRib>)>, bool) {
    held::walk(tables, after, max, |table| &table.0, |p| family(p) == of)
}

/// [`held::walk`] of the candidate paths of the family `of`: each route
/// with every path it has, whoever each is from.
pub fn candidates_after<'a>(
    tables: &'a BTreeMap<RouteDistinguisher, LocalRibMupTable>,
    of: BmpFamily,
    after: Option<&MupKey>,
    max: usize,
) -> (Vec<(MupKey, &'a Vec<BgpRib>)>, bool) {
    held::walk(
        tables,
        after,
        max,
        |table| &table.cands,
        |p| family(p) == of,
    )
}

/// [`held::walk`] of the selected paths of the family `of`: its Loc-RIB.
pub fn selected_after<'a>(
    tables: &'a BTreeMap<RouteDistinguisher, LocalRibMupTable>,
    of: BmpFamily,
    after: Option<&MupKey>,
    max: usize,
) -> (Vec<(MupKey, &'a BgpRib)>, bool) {
    held::walk(
        tables,
        after,
        max,
        |table| &table.selected,
        |p| family(p) == of,
    )
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use bgp_packet::{BgpAttr, MupSt1Fields};

    use crate::bgp::route::BgpRibType;

    use super::*;

    const V4: BmpFamily = BmpFamily::MupV4;
    const V6: BmpFamily = BmpFamily::MupV6;

    fn rd(text: &str) -> RouteDistinguisher {
        text.parse().unwrap()
    }

    /// The interwork segment of `prefix`.
    fn isd(prefix: &str) -> MupPrefix {
        MupPrefix::Isd {
            prefix: prefix.parse().unwrap(),
        }
    }

    /// The direct segment at `address`.
    fn dsd(address: &str) -> MupPrefix {
        MupPrefix::Dsd {
            address: address.parse().unwrap(),
        }
    }

    /// The session of the UE `prefix`.
    fn st1(prefix: &str) -> MupPrefix {
        MupPrefix::T1st {
            prefix: prefix.parse().unwrap(),
        }
    }

    /// What a session says beside its key: the tunnel `teid` to the
    /// endpoint 192.0.2.9.
    fn session(teid: u32) -> MupSt1Fields {
        MupSt1Fields {
            teid,
            qfi: 9,
            endpoint: "192.0.2.9".parse().unwrap(),
            source: None,
        }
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
            None,
            None,
            false,
        )
    }

    /// A route is of the family of the address its key has, whatever
    /// its route type; one of a type the router does not know is IPv4
    /// MUP.
    #[test]
    fn a_route_is_of_the_family_of_the_address_its_key_has() {
        for (prefix, of) in [
            (dsd("192.0.2.1"), V4),
            (dsd("2001:db8::1"), V6),
            (isd("10.0.0.0/8"), V4),
            (isd("2001:db8::/32"), V6),
            (st1("10.9.0.1/32"), V4),
            (st1("2001:db8:9::1/128"), V6),
            (
                MupPrefix::T2st {
                    endpoint: "192.0.2.1".parse().unwrap(),
                    teid: 1,
                },
                V4,
            ),
            (
                MupPrefix::T2st {
                    endpoint: "2001:db8::1".parse().unwrap(),
                    teid: 1,
                },
                V6,
            ),
            (
                MupPrefix::Unknown {
                    route_type: 9,
                    body: vec![1],
                },
                V4,
            ),
        ] {
            assert_eq!(family(&prefix), of, "{prefix:?}");
        }
    }

    /// An announced route says what its row has beside the key — which
    /// only a session has — and the path identifier is no part of the
    /// NLRI here, whatever the row's.
    #[test]
    fn an_announced_route_is_its_key_and_what_the_row_says_beside_it() {
        let ue = st1("10.9.0.1/32");
        let mut row = path(2, 1);
        row.remote_id = 7;
        row.mup_st1 = Some(session(1000));
        let sent = announced(&rd("65000:1"), &ue, &row);
        assert_eq!(sent.add_path_id(), 0);
        assert_eq!(sent.st1_fields(), Some(session(1000)));
        assert_eq!(
            MupPrefix::from_route(&sent),
            (rd("65000:1"), ue.clone()),
            "the route is the one the key names"
        );

        let key = MupKey::new(rd("65000:1"), ue);
        let nlri = key.nlri(V4, Some(&row));
        assert_eq!(nlri, BmpNlri::Mup(sent));
        assert_eq!(
            nlri.to_string(),
            "[ST1][65000:1][ue=10.9.0.1/32][teid=1000][qfi=9][ep=192.0.2.9]"
        );

        // A route of another type has nothing beside its key, whatever
        // a row says.
        let segment = isd("10.0.1.0/24");
        let sent = announced(&rd("65000:1"), &segment, &row);
        assert_eq!(sent, segment.to_route(rd("65000:1")));
        assert_eq!(
            BmpNlri::Mup(sent).to_string(),
            "[ISD][65000:1][10.0.1.0/24]"
        );
    }

    /// A withdrawn route is its key: a session has zero where it said
    /// its tunnel, and no source.
    #[test]
    fn a_withdrawn_route_is_its_key_and_nothing_else() {
        let ue = st1("2001:db8:9::1/128");
        let key = MupKey::new(rd("65000:1"), ue.clone());
        let BmpNlri::Mup(gone) = key.nlri(V6, None) else {
            panic!("a MUP route");
        };
        assert_eq!(gone, withdrawn(&rd("65000:1"), &ue));
        assert_eq!(gone.add_path_id(), 0);
        let said = gone.st1_fields().unwrap();
        assert_eq!((said.teid, said.qfi, said.source), (0, 0, None));
        assert!(said.endpoint.is_unspecified() && said.endpoint.is_ipv6());
        assert_eq!(MupPrefix::from_route(&gone), (rd("65000:1"), ue));

        let segment = dsd("192.0.2.1");
        let gone = withdrawn(&rd("65000:2"), &segment);
        assert_eq!(MupPrefix::from_route(&gone), (rd("65000:2"), segment));
        assert_eq!(BmpNlri::Mup(gone).to_string(), "[DSD][65000:2][192.0.2.1]");
    }

    /// How many routes the Loc-RIB of each family has: those with a
    /// selected path, in the tables of every distinguisher, which the
    /// two families share.
    #[test]
    fn the_selected_routes_are_counted_for_each_family() {
        let mut local_rib = LocalRib::default();
        assert_eq!((selected(&local_rib, V4), selected(&local_rib, V6)), (0, 0));
        for (in_rd, prefix) in [
            ("65000:1", isd("10.0.1.0/24")),
            ("65000:1", dsd("192.0.2.1")),
            ("65000:1", isd("2001:db8:1::/48")),
            ("65000:2", isd("10.0.1.0/24")),
            ("65000:2", st1("2001:db8:9::1/128")),
        ] {
            local_rib.update_mup(rd(in_rd), prefix, path(2, 1));
        }
        // Another path of a route that has one.
        local_rib.update_mup(rd("65000:1"), dsd("192.0.2.1"), path(3, 1));
        assert_eq!((selected(&local_rib, V4), selected(&local_rib, V6)), (3, 2));
        // A family that is not MUP has none of them.
        assert_eq!(selected(&local_rib, BmpFamily::Evpn), 0);

        // A path taken out of a route the table never had leaves the
        // route's place behind, empty: that is no route.
        assert!(
            local_rib
                .remove_mup(rd("65000:2"), &dsd("192.0.2.9"), 0, 1)
                .is_empty()
        );
        local_rib.select_best_path_mup(&rd("65000:2"), &dsd("192.0.2.9"));
        assert_eq!((selected(&local_rib, V4), selected(&local_rib, V6)), (3, 2));
    }

    /// What the journal of `family` noted since it was last asked: the
    /// candidate paths, each as the neighbor it is from, and how many
    /// routes have another selected path.
    fn noted(local_rib: &mut LocalRib, family: BmpFamily) -> (Vec<usize>, usize) {
        let journal = local_rib.bmp_mup.of(family);
        let candidates = journal.candidates.take();
        let candidates = candidates.into_iter().map(|(_, ident, _)| ident);
        (candidates.collect(), journal.selected.take().len())
    }

    /// Every write of the MUP tables goes through three functions of
    /// `LocalRib`, and each notes what it changed and nothing else: a
    /// candidate path that came or is another, a route whose selected
    /// path is another. A path put in again as it is, is no change, and
    /// neither is a selection that selects what was selected.
    #[test]
    fn the_tables_note_the_paths_and_the_routes_that_change() {
        let (red, ue) = (rd("65000:1"), st1("10.9.0.1/32"));
        let mut local_rib = LocalRib::default();
        // Nobody is shown anything: nothing is noted.
        local_rib.update_mup(red, ue.clone(), path(2, 2));
        local_rib.select_best_path_mup(&red, &ue);
        assert_eq!(noted(&mut local_rib, V4), (vec![], 0));
        assert!(local_rib.bmp_mup.is_empty());

        local_rib.bmp_mup.of(V4).watch(true, true);
        assert!(local_rib.bmp_mup.is_empty());
        // The same path again, and a selection that changes nothing.
        local_rib.update_mup(red, ue.clone(), path(2, 2));
        local_rib.select_best_path_mup(&red, &ue);
        assert_eq!(noted(&mut local_rib, V4), (vec![], 0));

        // It says something else of the route — the session has a
        // tunnel now: the path is another, and it is the selected one.
        let mut second = path(2, 2);
        second.mup_st1 = Some(session(1000));
        local_rib.update_mup(red, ue.clone(), second.clone());
        assert!(!local_rib.bmp_mup.is_empty());
        assert_eq!(noted(&mut local_rib, V4), (vec![2], 1));
        // Another tunnel.
        second.mup_st1 = Some(session(2000));
        local_rib.update_mup(red, ue.clone(), second.clone());
        assert_eq!(noted(&mut local_rib, V4), (vec![2], 1));

        // A worse path of another neighbor: a candidate, and the route
        // is selected as it was. So when that path changes.
        local_rib.update_mup(red, ue.clone(), path(3, 4));
        assert_eq!(noted(&mut local_rib, V4), (vec![3], 0));
        local_rib.update_mup(red, ue.clone(), path(3, 3));
        local_rib.select_best_path_mup(&red, &ue);
        assert_eq!(noted(&mut local_rib, V4), (vec![3], 0));

        // A better one: both.
        local_rib.update_mup(red, ue.clone(), path(3, 1));
        assert_eq!(noted(&mut local_rib, V4), (vec![3], 1));
        assert_eq!(local_rib.mup[&red].selected[&ue].ident, 3);

        // A path that is not there is taken out: nothing.
        assert!(local_rib.remove_mup(red, &ue, 0, 9).is_empty());
        assert!(local_rib.remove_mup(red, &ue, 5, 3).is_empty());
        local_rib.select_best_path_mup(&red, &ue);
        assert_eq!(noted(&mut local_rib, V4), (vec![], 0));

        // The selected path is taken out: the path at once, the route
        // when the selection is run.
        assert_eq!(local_rib.remove_mup(red, &ue, 0, 3).len(), 1);
        assert_eq!(noted(&mut local_rib, V4), (vec![3], 0));
        local_rib.select_best_path_mup(&red, &ue);
        assert_eq!(noted(&mut local_rib, V4), (vec![], 1));
        assert_eq!(local_rib.mup[&red].selected[&ue].ident, 2);

        // The last path: the route is gone.
        local_rib.remove_mup(red, &ue, 0, 2);
        local_rib.select_best_path_mup(&red, &ue);
        assert_eq!(noted(&mut local_rib, V4), (vec![2], 1));
        assert!(!local_rib.mup[&red].selected.contains_key(&ue));

        // Withdrawn once more: the route had no selected path and has
        // none, and there is nothing to tell.
        assert!(local_rib.remove_mup(red, &ue, 0, 2).is_empty());
        local_rib.select_best_path_mup(&red, &ue);
        assert_eq!(noted(&mut local_rib, V4), (vec![], 0));

        // Each half by itself.
        local_rib.bmp_mup.of(V4).watch(false, true);
        local_rib.update_mup(red, ue.clone(), path(2, 2));
        assert_eq!(noted(&mut local_rib, V4), (vec![2], 0));
        local_rib.bmp_mup.of(V4).watch(true, false);
        local_rib.update_mup(red, ue.clone(), path(2, 1));
        assert_eq!(noted(&mut local_rib, V4), (vec![], 1));
    }

    /// The two families share the tables and not the journal: a route
    /// is noted for the family it is of, and only while that family is
    /// followed.
    #[test]
    fn a_change_is_noted_for_the_family_of_the_route() {
        let red = rd("65000:1");
        let (four, six) = (isd("10.0.1.0/24"), isd("2001:db8:1::/48"));
        let mut local_rib = LocalRib::default();
        let both = |local_rib: &mut LocalRib| (noted(local_rib, V4), noted(local_rib, V6));

        // IPv4 MUP alone is followed.
        local_rib.bmp_mup.of(V4).watch(true, true);
        local_rib.update_mup(red, six.clone(), path(2, 2));
        assert!(local_rib.bmp_mup.is_empty());
        local_rib.update_mup(red, four.clone(), path(2, 2));
        assert!(!local_rib.bmp_mup.is_empty());
        assert_eq!(both(&mut local_rib), ((vec![2], 1), (vec![], 0)));

        // IPv6 MUP alone.
        local_rib.bmp_mup.of(V4).watch(false, false);
        local_rib.bmp_mup.of(V6).watch(true, true);
        local_rib.remove_mup(red, &four, 0, 2);
        local_rib.select_best_path_mup(&red, &four);
        assert!(local_rib.bmp_mup.is_empty());
        local_rib.remove_mup(red, &six, 0, 2);
        local_rib.select_best_path_mup(&red, &six);
        assert_eq!(both(&mut local_rib), ((vec![], 0), (vec![2], 1)));

        // Both: each in its own.
        local_rib.bmp_mup.of(V4).watch(true, true);
        local_rib.update_mup(red, four.clone(), path(2, 2));
        local_rib.update_mup(red, six.clone(), path(3, 2));
        let routes =
            |local_rib: &mut LocalRib, family| local_rib.bmp_mup.of(family).selected.take();
        assert_eq!(routes(&mut local_rib, V4), [MupKey::new(red, four)]);
        assert_eq!(routes(&mut local_rib, V6), [MupKey::new(red, six)]);
    }

    /// While the sweep of a session that ended runs, the candidate
    /// paths that go are not noted — the neighbor's Peer Down says it —
    /// and the routes that lose their selected path are. In both
    /// families, and each goes on as it was afterwards.
    #[test]
    fn a_paused_journal_notes_the_routes_and_not_the_paths() {
        let red = rd("65000:1");
        let (four, six) = (isd("10.0.1.0/24"), isd("2001:db8:1::/48"));
        let mut local_rib = LocalRib::default();
        local_rib.bmp_mup.of(V4).watch(true, true);
        local_rib.bmp_mup.of(V6).watch(true, true);
        local_rib.update_mup(red, four.clone(), path(2, 2));
        local_rib.update_mup(red, six.clone(), path(2, 2));
        noted(&mut local_rib, V4);
        noted(&mut local_rib, V6);

        let was = local_rib.bmp_mup.pause_candidates((true, true));
        assert_eq!(was, (false, false));
        for prefix in [&four, &six] {
            local_rib.remove_mup(red, prefix, 0, 2);
            local_rib.select_best_path_mup(&red, prefix);
        }
        local_rib.update_mup(red, dsd("192.0.2.1"), path(2, 2));
        assert_eq!(local_rib.bmp_mup.pause_candidates(was), (true, true));
        assert_eq!(noted(&mut local_rib, V4), (vec![], 2));
        assert_eq!(noted(&mut local_rib, V6), (vec![], 1));

        // A journal that was suspended before stays so.
        local_rib.bmp_mup.v6.candidates.pause(true);
        let was = local_rib.bmp_mup.pause_candidates((true, true));
        assert_eq!(was, (false, true));
        local_rib.bmp_mup.pause_candidates(was);
        local_rib.update_mup(red, four.clone(), path(2, 2));
        local_rib.update_mup(red, six.clone(), path(2, 2));
        assert_eq!(noted(&mut local_rib, V4), (vec![2], 1));
        assert_eq!(noted(&mut local_rib, V6), (vec![], 1));
    }

    /// Two rows say the same of a MUP route when their attributes do
    /// and what a session says beside its key does; a candidate path is
    /// another, too, when it is stale and was not.
    #[test]
    fn a_row_is_another_when_what_its_nlri_says_is() {
        use crate::bgp::route::{same_mup_candidate, same_mup_selected};

        let mut base = path(2, 2);
        base.mup_st1 = Some(session(1000));
        assert!(same_mup_selected(&base, &base.clone()));
        assert!(same_mup_candidate(&base, &base.clone()));
        let changes: [fn(&mut BgpRib); 5] = [
            |row| row.mup_st1 = Some(session(2000)),
            |row| row.mup_st1 = None,
            |row| {
                let mut said = session(1000);
                said.source = Some("192.0.2.8".parse().unwrap());
                row.mup_st1 = Some(said);
            },
            |row| {
                let said = row.mup_st1;
                *row = path(2, 3);
                row.mup_st1 = said;
            },
            |row| row.remote_id = 1,
        ];
        for (n, change) in changes.into_iter().enumerate() {
            let mut other = base.clone();
            change(&mut other);
            assert!(!same_mup_selected(&base, &other), "change {n}");
            assert!(!same_mup_candidate(&base, &other), "change {n}");
        }
        let mut stale = base.clone();
        stale.stale = true;
        assert!(same_mup_selected(&base, &stale));
        assert!(!same_mup_candidate(&base, &stale));
    }

    /// A walk of the tables is of one family: the Loc-RIB of IPv4 MUP
    /// has no IPv6 MUP route in it, in whichever table that is and
    /// wherever a chunk ends.
    #[test]
    fn a_walk_is_of_the_routes_of_one_family() {
        let mut local_rib = LocalRib::default();
        for (in_rd, prefix) in [
            ("65000:1", dsd("192.0.2.1")),
            ("65000:1", dsd("2001:db8::1")),
            ("65000:1", isd("10.0.1.0/24")),
            ("65000:1", isd("2001:db8:1::/48")),
            ("65000:2", isd("2001:db8:2::/48")),
            ("65000:3", st1("10.9.0.1/32")),
        ] {
            let mut row = path(2, 1);
            row.mup_st1 = matches!(prefix, MupPrefix::T1st { .. }).then(|| session(1000));
            local_rib.update_mup(rd(in_rd), prefix, row);
        }
        let names = |rows: Vec<(MupKey, &BgpRib)>| -> Vec<String> {
            rows.iter()
                .map(|(key, row)| key.nlri(V4, Some(row)).to_string())
                .collect()
        };
        let all = |of| {
            let (rows, done) = selected_after(&local_rib.mup, of, None, 10);
            assert!(done);
            names(rows)
        };
        assert_eq!(
            all(V4),
            [
                "[DSD][65000:1][192.0.2.1]",
                "[ISD][65000:1][10.0.1.0/24]",
                "[ST1][65000:3][ue=10.9.0.1/32][teid=1000][qfi=9][ep=192.0.2.9]"
            ]
        );
        assert_eq!(
            all(V6),
            [
                "[DSD][65000:1][2001:db8::1]",
                "[ISD][65000:1][2001:db8:1::/48]",
                "[ISD][65000:2][2001:db8:2::/48]"
            ]
        );
        assert!(all(BmpFamily::Evpn).is_empty());

        // In chunks, each going on behind the last route of the one
        // before: the same routes, and the walk is over with the last
        // of the family, not of the tables.
        for of in [V4, V6] {
            for chunk in 1..4 {
                let (mut told, mut after, mut done) = (Vec::new(), None, false);
                while !done {
                    let (rows, over) = selected_after(&local_rib.mup, of, after.as_ref(), chunk);
                    assert!(rows.len() <= chunk);
                    after = rows.last().map(|(key, _)| key.clone()).or(after);
                    told.extend(names(rows));
                    done = over;
                }
                assert_eq!(told, all(of), "{of:?} in chunks of {chunk}");
            }
        }

        // The candidate paths, and what a neighbor sent, the same way.
        let (rows, done) = candidates_after(&local_rib.mup, V6, None, 10);
        assert_eq!((rows.len(), done), (3, true));
        assert!(
            rows.iter()
                .all(|(key, paths)| family(&key.prefix) == V6 && paths.len() == 1)
        );

        let mut adj_in: BTreeMap<RouteDistinguisher, AdjRibMupTable<In>> = BTreeMap::new();
        for prefix in [dsd("192.0.2.1"), isd("2001:db8:1::/48"), st1("10.9.0.1/32")] {
            adj_in
                .entry(rd("65000:1"))
                .or_default()
                .add(prefix, path(2, 1));
        }
        let (rows, done) = received_after(&adj_in, V4, None, 1);
        assert_eq!((rows.len(), done), (1, false));
        let (rows, done) = received_after(&adj_in, V4, Some(&rows[0].0), 1);
        assert_eq!((rows.len(), done), (1, true));
        assert_eq!(rows[0].0.prefix, st1("10.9.0.1/32"));
        let (rows, done) = received_after(&adj_in, V6, None, 1);
        assert_eq!((rows.len(), done), (1, true));
    }
}
