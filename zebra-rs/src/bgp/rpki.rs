//! Origin validation in BGP (RFC 6811, RFC 8481).
//!
//! A received IPv4 or IPv6 unicast route is given one of three states
//! against the VRPs of `rpki` — valid, invalid, not-found — just before
//! its neighbor's inbound policy runs. The state is kept on the
//! Adj-RIB-In row and on the Loc-RIB row ([`BgpRib::rpki`]). `match rpki`
//! in a policy is the only thing that acts on it: it is not an input to
//! best-path selection, and nothing is dropped by default (RFC 8481
//! section 5).
//!
//! When the VRPs change, the RPKI task says which prefixes' VRPs did
//! ([`RpkiRx`](crate::rpki::RpkiRx)). Only a route to a prefix inside one
//! of them can have changed state, so only those rows of each neighbor's
//! Adj-RIB-In are looked at again ([`revalidate`]). A row whose state did
//! change is taken through the receive path again when a policy can tell
//! the difference, and has its state updated where it lies otherwise.
//! The rows come from the Adj-RIB-In, which is always kept: no Route
//! Refresh is sent (RFC 9324).
//!
//! This module holds what a shard needs — the view of the database, the
//! walk of an Adj-RIB-In, the update in place. The main task's half (the
//! second pass through the receive path) is in `route.rs`, beside the
//! receive path itself.

use std::fmt;
use std::ops::Bound;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use bgp_packet::{BgpAttr, Ipv4Nlri, OriginAs};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use prefix_trie::Prefix;

use crate::rpki::{RpkiDb, RpkiState};

use super::adj_rib::{AdjRibTable, In};
use super::route::{BgpRib, LocalRibTable};
use super::shard::msg::ShardUpdateV4;
use super::shard::{BgpShard, ShardMsg, ShardOut};

/// What a BGP instance, and each of its shards, holds of the validation
/// database. An instance that was given none (a VRF's, until it is
/// attached) finds every route not-found.
#[derive(Clone, Default)]
pub struct RpkiView {
    db: Option<Arc<RpkiDb>>,
    /// The AS of the instance: the origin of a route with an empty
    /// AS_PATH, one originated inside this AS (RFC 6811 section 2).
    /// Shared between the instance and its shards.
    local_as: Arc<AtomicU32>,
}

impl RpkiView {
    pub fn new(db: Arc<RpkiDb>, local_as: u32) -> Self {
        Self {
            db: Some(db),
            local_as: Arc::new(AtomicU32::new(local_as)),
        }
    }

    /// The instance's AS number is `asn` from now on. Every clone of the
    /// view sees it.
    pub fn set_local_as(&self, asn: u32) {
        self.local_as.store(asn, Ordering::Relaxed);
    }

    /// Whether `rpki` is in use: something is configured to feed the
    /// database. While it is not, no route is looked up and no validation
    /// state is shown.
    pub fn active(&self) -> bool {
        self.db.as_ref().is_some_and(|db| db.active())
    }

    /// The state of a route to `prefix` carrying `attr`.
    pub fn state(&self, prefix: IpNet, attr: &BgpAttr) -> RpkiState {
        let Some(db) = &self.db else {
            return RpkiState::NotFound;
        };
        let local_as = self.local_as.load(Ordering::Relaxed);
        let origin = attr
            .aspath
            .as_ref()
            .map_or(OriginAs::As(local_as), |path| path.origin_as(local_as));
        db.validate(prefix, origin)
    }
}

impl fmt::Debug for RpkiView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RpkiView")
            .field("db", &self.db)
            .field("local_as", &self.local_as.load(Ordering::Relaxed))
            .finish()
    }
}

/// A prefix as the key of an Adj-RIB-In, for the range scan of
/// [`revalidate`].
pub trait Covering: Ord + Copy {
    /// The first and the last key a prefix inside `self` can have.
    ///
    /// `ipnet` orders prefixes by address and then by length, so every
    /// prefix inside `self` has a key from `self` itself (its network
    /// address, its length) up to the host route of its last address —
    /// also one whose key has bits set after its length, which the table
    /// keeps as it is given. The only other keys between the two are of
    /// such prefixes too: one whose network lies outside `self`.
    fn span(&self) -> (Self, Self);
    fn net(&self) -> IpNet;
}

impl Covering for Ipv4Net {
    fn span(&self) -> (Self, Self) {
        // 32 is a prefix length an IPv4 address can have.
        (
            self.trunc(),
            Ipv4Net::new(self.broadcast(), 32).unwrap_or(*self),
        )
    }
    fn net(&self) -> IpNet {
        IpNet::V4(*self)
    }
}

impl Covering for Ipv6Net {
    fn span(&self) -> (Self, Self) {
        (
            self.trunc(),
            Ipv6Net::new(self.broadcast(), 128).unwrap_or(*self),
        )
    }
    fn net(&self) -> IpNet {
        IpNet::V6(*self)
    }
}

/// Bring the state of the rows of one neighbor's Adj-RIB-In up to date:
/// those to a prefix inside one of `within`, or all of them for `None`.
/// Returns each row whose state changed, as it is now.
///
/// No prefix of `within` lies inside another (the RPKI task sees to it),
/// so no row is looked at twice. A row whose key has bits set after its
/// length may be looked at without being inside any of them
/// ([`Covering::span`]); no VRP of its prefix changed, and its state
/// comes out as it was.
pub fn revalidate<P: Covering>(
    view: &RpkiView,
    table: &mut AdjRibTable<In, P>,
    within: Option<&[P]>,
) -> Vec<(P, BgpRib)> {
    let mut changed = Vec::new();
    let mut look = |prefix: &P, rows: &mut Vec<BgpRib>| {
        for row in rows.iter_mut() {
            let state = view.state(prefix.net(), &row.attr);
            if state != row.rpki {
                row.rpki = state;
                changed.push((*prefix, row.clone()));
            }
        }
    };
    match within {
        None => {
            for (prefix, rows) in table.0.iter_mut() {
                look(prefix, rows);
            }
        }
        Some(within) => {
            for q in within {
                let (first, last) = q.span();
                for (prefix, rows) in table
                    .0
                    .range_mut((Bound::Included(first), Bound::Included(last)))
                {
                    look(prefix, rows);
                }
            }
        }
    }
    changed
}

/// Set the state of the Loc-RIB rows of `prefix` that came from neighbor
/// `ident` under path-id `id`: the candidate, and the selected row when
/// it is that path. Nothing else of the rows changes, so the selection
/// stands. Returns whether a row was there.
fn set_state<P: Prefix>(
    table: &mut LocalRibTable<P>,
    prefix: &P,
    ident: usize,
    id: u32,
    state: RpkiState,
) -> bool {
    let mut found = false;
    if let Some(cands) = table.0.get_mut(prefix) {
        for row in cands
            .iter_mut()
            .filter(|row| row.ident == ident && row.remote_id == id)
        {
            row.rpki = state;
            found = true;
        }
    }
    if let Some(best) = table.1.get_mut(prefix)
        && best.ident == ident
        && best.remote_id == id
    {
        best.rpki = state;
    }
    found
}

impl super::shard::InPolicy {
    /// Whether the neighbor's inbound policy can tell one validation
    /// state from another.
    pub fn uses_rpki(&self) -> bool {
        self.policy_list
            .policy_list
            .as_ref()
            .is_some_and(|list| list.uses_rpki())
    }
}

impl BgpShard {
    /// The validation state of an IPv4 unicast Loc-RIB row, in place.
    /// The owning shard calls it for a state no policy looks at; main
    /// calls it at N>1 to keep its read replica of the table in step.
    pub fn set_rpki_v4(&mut self, prefix: Ipv4Net, ident: usize, id: u32, state: RpkiState) {
        set_state(&mut self.v4, &prefix, ident, id, state);
    }

    /// [`Self::set_rpki_v4`] for IPv6 unicast.
    pub fn set_rpki_v6(&mut self, prefix: Ipv6Net, ident: usize, id: u32, state: RpkiState) {
        set_state(&mut self.v6, &prefix, ident, id, state);
    }

    /// [`ShardMsg::RpkiRevalidateV4`]: look again at this shard's IPv4
    /// unicast Adj-RIB-In rows to a prefix inside one of `within` (all of
    /// them for `None`).
    ///
    /// A row whose state changed is handed to main to be received again
    /// ([`ShardOut::RpkiReplayV4`]) when a policy can tell: its
    /// neighbor's inbound policy has a `match rpki`, or `replay_all`
    /// says an outbound policy has. Main does it, not the shard, because
    /// a route that inbound policy now lets in needs its next hop
    /// tracked and resolved, which is main's. Otherwise the state on the
    /// Loc-RIB row is updated here and main is told so for its replica
    /// ([`ShardOut::RpkiStateV4`]): nothing is selected again and nothing
    /// is advertised.
    pub(super) fn rpki_revalidate_v4(
        &mut self,
        within: Option<&[Ipv4Net]>,
        replay_all: bool,
    ) -> Vec<ShardOut> {
        let mut outs = Vec::new();
        let idents: Vec<usize> = self.adj_in.keys().copied().collect();
        for ident in idents {
            let Some(adj_in) = self.adj_in.get_mut(&ident) else {
                continue;
            };
            let changed = revalidate(&self.rpki, &mut adj_in.v4, within);
            if changed.is_empty() {
                continue;
            }
            let replay = replay_all
                || self
                    .in_policy
                    .get(&ident)
                    .is_some_and(|policy| policy.uses_rpki());
            for (prefix, row) in changed {
                if replay {
                    outs.push(ShardOut::RpkiReplayV4 {
                        ident,
                        nlri: Ipv4Nlri {
                            id: row.remote_id,
                            prefix,
                        },
                        row,
                    });
                } else if set_state(&mut self.v4, &prefix, ident, row.remote_id, row.rpki) {
                    outs.push(ShardOut::RpkiStateV4 {
                        prefix,
                        ident,
                        id: row.remote_id,
                        state: row.rpki,
                    });
                }
            }
        }
        outs
    }

    /// [`ShardMsg::RpkiReplayV4`]: receive `update` again, the route of
    /// an Adj-RIB-In row whose validation state changed — if the row is
    /// still the one main was handed. `expect` is the attribute of that
    /// row; a row received since has another one, and a withdrawn row is
    /// gone. Either way what the neighbor sent last has been through the
    /// receive path with the VRPs of now, and the older route must not
    /// be put back over it.
    pub(super) fn rpki_replay_v4(
        &mut self,
        expect: &Arc<BgpAttr>,
        update: ShardUpdateV4,
    ) -> Vec<ShardOut> {
        let stored = self.adj_in(update.ident).is_some_and(|adj_in| {
            adj_in.v4.0.get(&update.nlri.prefix).is_some_and(|rows| {
                rows.iter()
                    .any(|row| row.remote_id == update.nlri.id && Arc::ptr_eq(&row.attr, expect))
            })
        });
        if !stored {
            return Vec::new();
        }
        self.handle(ShardMsg::UpdateV4(update))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpki::SOURCE_STATIC;
    use crate::rpki::Vrp;
    use bgp_packet::{As4Path, Origin};
    use std::net::Ipv4Addr;

    fn v4(s: &str) -> Ipv4Net {
        s.parse().unwrap()
    }

    fn v6(s: &str) -> Ipv6Net {
        s.parse().unwrap()
    }

    fn attr(path: &str) -> BgpAttr {
        BgpAttr {
            origin: Some(Origin::Igp),
            aspath: Some(path.parse::<As4Path>().unwrap()),
            ..Default::default()
        }
    }

    fn row(ident: usize, id: u32, path: &str) -> BgpRib {
        BgpRib::new_arc(
            ident,
            Ipv4Addr::new(10, 0, 0, ident as u8),
            super::super::route::BgpRibType::EBGP,
            id,
            0,
            Arc::new(attr(path)),
            None,
            None,
            false,
        )
    }

    /// A database with `vrps` as static entries, and a view of it for
    /// an instance in AS 65000.
    fn view(vrps: &[(&str, u8, u32)]) -> (Arc<RpkiDb>, RpkiView) {
        let db = Arc::new(RpkiDb::default());
        set(&db, vrps);
        let view = RpkiView::new(db.clone(), 65000);
        (db, view)
    }

    fn vrp(prefix: &str, max_len: u8, asn: u32) -> Vrp {
        Vrp {
            prefix: prefix.parse().unwrap(),
            max_len,
            asn,
        }
    }

    /// Make `vrps` the static entries of `db`, as the RPKI task does at
    /// the end of a commit.
    fn set(db: &RpkiDb, vrps: &[(&str, u8, u32)]) {
        let mut table = db.write();
        let old: Vec<Vrp> = table
            .iter_v4()
            .chain(table.iter_v6())
            .map(|e| e.0)
            .collect();
        for gone in old {
            table.remove(&gone, SOURCE_STATIC);
        }
        for (prefix, max_len, asn) in vrps {
            table.insert(vrp(prefix, *max_len, *asn), SOURCE_STATIC);
        }
        drop(table);
        db.set_source(SOURCE_STATIC, !vrps.is_empty());
    }

    #[test]
    fn a_view_without_a_database_finds_nothing() {
        let view = RpkiView::default();
        assert!(!view.active());
        assert_eq!(
            view.state("192.0.2.0/24".parse().unwrap(), &attr("65001")),
            RpkiState::NotFound
        );
    }

    /// The three states, and the origin of each shape of AS_PATH.
    #[test]
    fn the_state_follows_the_origin_of_the_path() {
        let (_db, view) = view(&[("192.0.2.0/24", 24, 65001), ("198.51.100.0/24", 24, 65000)]);
        assert!(view.active());
        let p: IpNet = "192.0.2.0/24".parse().unwrap();
        assert_eq!(view.state(p, &attr("65002 65001")), RpkiState::Valid);
        assert_eq!(view.state(p, &attr("65001 65002")), RpkiState::Invalid);
        // An AS_SET at the end names no origin: no VRP matches.
        assert_eq!(view.state(p, &attr("65002 {65001}")), RpkiState::Invalid);
        assert_eq!(
            view.state("203.0.113.0/24".parse().unwrap(), &attr("65001")),
            RpkiState::NotFound
        );
        // An empty path, and no path at all: originated in this AS.
        let own: IpNet = "198.51.100.0/24".parse().unwrap();
        assert_eq!(view.state(own, &attr("")), RpkiState::Valid);
        assert_eq!(view.state(own, &BgpAttr::default()), RpkiState::Valid);
        assert_eq!(view.state(p, &attr("")), RpkiState::Invalid);
        // The AS is read at each lookup, through every clone.
        let clone = view.clone();
        view.set_local_as(65001);
        assert_eq!(clone.state(p, &attr("")), RpkiState::Valid);
        assert_eq!(clone.state(own, &attr("")), RpkiState::Invalid);
    }

    /// With nothing configured to feed the database no route is looked
    /// up, whatever the table still holds.
    #[test]
    fn nothing_is_looked_up_while_rpki_is_not_in_use() {
        let (db, view) = view(&[("192.0.2.0/24", 24, 65001)]);
        let p: IpNet = "192.0.2.0/24".parse().unwrap();
        assert_eq!(view.state(p, &attr("65009")), RpkiState::Invalid);
        db.set_source(SOURCE_STATIC, false);
        assert!(!view.active());
        assert_eq!(view.state(p, &attr("65009")), RpkiState::NotFound);
    }

    /// The property the range scan stands on: in the order of the
    /// Adj-RIB-In's keys, the prefixes inside Q are the keys from Q to
    /// the host route of Q's last address, and no other canonical prefix
    /// has a key there.
    #[test]
    fn the_prefixes_inside_one_are_a_contiguous_range_of_keys() {
        let all: Vec<Ipv4Net> = [
            "10.0.0.0/7",
            "10.0.0.0/8",
            "10.0.0.0/16",
            "10.0.0.0/24",
            "10.0.0.0/32",
            "10.0.0.128/25",
            "10.0.0.255/32",
            "10.0.1.0/24",
            "10.0.255.0/24",
            "10.0.255.255/32",
            "10.1.0.0/16",
            "10.1.0.0/24",
            "10.128.0.0/9",
            "10.255.255.255/32",
            "11.0.0.0/8",
            "9.255.255.255/32",
            "0.0.0.0/0",
        ]
        .iter()
        .map(|s| v4(s))
        .collect();
        let mut table: AdjRibTable<In> = AdjRibTable::new();
        for p in &all {
            table.add(*p, row(1, 0, "65001"));
        }
        for q in &all {
            let (first, last) = q.span();
            let in_range: Vec<Ipv4Net> = table.0.range(first..=last).map(|(p, _)| *p).collect();
            let inside: Vec<Ipv4Net> = table.0.keys().filter(|p| q.contains(*p)).copied().collect();
            assert_eq!(in_range, inside, "prefixes inside {q}");
        }
        // The range starts at the network address, whatever the host
        // bits of the prefix it is asked for.
        let spelled = Ipv4Net::new(Ipv4Addr::new(10, 0, 0, 1), 16).unwrap();
        assert_eq!(spelled.span(), v4("10.0.0.0/16").span());
        assert_eq!(
            v4("10.0.0.0/16").span(),
            (v4("10.0.0.0/16"), v4("10.0.255.255/32"))
        );
        let spelled = Ipv6Net::new("2001:db8::1".parse().unwrap(), 32).unwrap();
        assert_eq!(spelled.span(), v6("2001:db8::/32").span());
        // The same for IPv6, on one case with a prefix on each side.
        let mut table6: AdjRibTable<In, Ipv6Net> = AdjRibTable::new();
        for s in [
            "2001:db8::/31",
            "2001:db8::/32",
            "2001:db8::/48",
            "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff/128",
            "2001:db9::/32",
            "2001:db7:ffff::/48",
        ] {
            table6.add(v6(s), row(1, 0, "65001"));
        }
        let (first, last) = v6("2001:db8::/32").span();
        let in_range: Vec<String> = table6
            .0
            .range(first..=last)
            .map(|(p, _)| p.to_string())
            .collect();
        assert_eq!(
            in_range,
            [
                "2001:db8::/32",
                "2001:db8::/48",
                "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff/128"
            ]
        );
    }

    /// Only the rows inside a changed prefix are looked at, each path of
    /// a prefix by itself, and only a row whose state changed is
    /// returned.
    #[test]
    fn revalidate_changes_the_rows_inside_the_changed_prefixes() {
        let (db, view) = view(&[]);
        let mut table: AdjRibTable<In> = AdjRibTable::new();
        table.add(v4("192.0.2.0/24"), row(1, 1, "65001"));
        table.add(v4("192.0.2.0/24"), row(1, 2, "65002"));
        table.add(v4("192.0.2.0/25"), row(1, 0, "65001"));
        table.add(v4("198.51.100.0/24"), row(1, 0, "65001"));
        let states = |table: &AdjRibTable<In>| -> Vec<(String, u32, RpkiState)> {
            table
                .0
                .iter()
                .flat_map(|(p, rows)| rows.iter().map(|r| (p.to_string(), r.remote_id, r.rpki)))
                .collect()
        };

        // A VRP for 192.0.2.0/24 from AS 65001, max-length 24. The row
        // of 198.51.100.0/24 is given a state it does not have, to show
        // that the walk does not reach it.
        set(&db, &[("192.0.2.0/24", 24, 65001)]);
        table.0.get_mut(&v4("198.51.100.0/24")).unwrap()[0].rpki = RpkiState::Valid;
        let changed = revalidate(&view, &mut table, Some(&[v4("192.0.2.0/24")]));
        assert_eq!(
            changed
                .iter()
                .map(|(p, r)| (p.to_string(), r.remote_id, r.rpki))
                .collect::<Vec<_>>(),
            [
                ("192.0.2.0/24".to_string(), 1, RpkiState::Valid),
                ("192.0.2.0/24".to_string(), 2, RpkiState::Invalid),
                ("192.0.2.0/25".to_string(), 0, RpkiState::Invalid),
            ]
        );
        assert_eq!(
            states(&table),
            [
                ("192.0.2.0/24".to_string(), 1, RpkiState::Valid),
                ("192.0.2.0/24".to_string(), 2, RpkiState::Invalid),
                ("192.0.2.0/25".to_string(), 0, RpkiState::Invalid),
                ("198.51.100.0/24".to_string(), 0, RpkiState::Valid),
            ]
        );

        // The same again changes nothing.
        assert!(revalidate(&view, &mut table, Some(&[v4("192.0.2.0/24")])).is_empty());

        // Every row: the one that was out of reach is put right.
        let changed = revalidate(&view, &mut table, None);
        assert_eq!(changed.len(), 1);
        assert_eq!(changed[0].0, v4("198.51.100.0/24"));
        assert_eq!(changed[0].1.rpki, RpkiState::NotFound);

        // The VRP goes: its rows are not-found again.
        set(&db, &[]);
        let changed = revalidate(&view, &mut table, Some(&[v4("192.0.2.0/24")]));
        assert_eq!(changed.len(), 3);
        assert!(states(&table).iter().all(|s| s.2 == RpkiState::NotFound));
    }

    /// A key can have bits set after its length: the table keeps a
    /// prefix as it is given. Such a key is one of the prefixes inside Q
    /// under another spelling, and is found; or it lies between their
    /// keys without being one of them, and its state does not change.
    /// Neither ends the scan early.
    #[test]
    fn revalidate_finds_a_row_whose_key_has_host_bits() {
        let (db, view) = view(&[]);
        let mut table: AdjRibTable<In> = AdjRibTable::new();
        // 10.0.0.1/8 is not inside 10.0.0.0/16; 10.0.0.1/24 is, and so
        // is 10.0.255.255/24. The host route of the last address has
        // the last key of the scan, and is longer than the VRP allows.
        table.add(
            Ipv4Net::new(Ipv4Addr::new(10, 0, 0, 1), 8).unwrap(),
            row(1, 0, "65001"),
        );
        table.add(
            Ipv4Net::new(Ipv4Addr::new(10, 0, 0, 1), 24).unwrap(),
            row(1, 0, "65001"),
        );
        table.add(v4("10.0.3.0/24"), row(1, 0, "65001"));
        table.add(
            Ipv4Net::new(Ipv4Addr::new(10, 0, 255, 255), 24).unwrap(),
            row(1, 0, "65001"),
        );
        table.add(v4("10.0.255.255/32"), row(1, 0, "65001"));
        set(&db, &[("10.0.0.0/16", 24, 65001)]);
        let changed = revalidate(&view, &mut table, Some(&[v4("10.0.0.0/16")]));
        assert_eq!(
            changed
                .iter()
                .map(|(p, r)| (p.to_string(), r.rpki))
                .collect::<Vec<_>>(),
            [
                ("10.0.0.1/24".to_string(), RpkiState::Valid),
                ("10.0.3.0/24".to_string(), RpkiState::Valid),
                ("10.0.255.255/24".to_string(), RpkiState::Valid),
                ("10.0.255.255/32".to_string(), RpkiState::Invalid),
            ]
        );
    }
}
