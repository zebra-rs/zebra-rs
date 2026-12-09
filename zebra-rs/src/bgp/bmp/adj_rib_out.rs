//! The Adj-RIBs-Out as a monitoring station sees them (RFC 8671): for
//! each neighbor of the default instance, and of each VRF that reports
//! to the target, the routes it is sent, as outbound policy left them.
//! An instance's task holds the tables of its own neighbors, and
//! reports them itself.
//!
//! * **One view.** *Post-policy* is a neighbor's Adj-RIB-Out, as `show
//!   bgp neighbor <n> advertised-routes` lists it: a route is in it once
//!   it is to be sent, which is up to the neighbor's advertisement
//!   interval before its UPDATE leaves. It goes under the neighbor's own
//!   per-peer header with the O and the L flag (RFC 8671 §4). The
//!   pre-policy view — what would be sent were there no policy — is not
//!   kept anywhere, and is not reported.
//! * **The families.** Every one a target can be shown
//!   ([`BmpFamily::ALL`]).
//!   A neighbor's tables are on the neighbor, one for each family or —
//!   VPN, EVPN, MUP — one for each route distinguisher; the two MUP
//!   families share theirs, and a route is of the family its key says.
//! * **What a row says.** A row is the Loc-RIB's path with the
//!   attributes that go out, the next hop among them, and with what the
//!   NLRI says beside its key: the label of a labeled-unicast route,
//!   the Ethernet Segment, labels and gateway of an EVPN route, the
//!   fields of a MUP Session Transformed route. Two things it does not
//!   say are read from the neighbor when the route is reported
//!   ([`SentAs`]): the IPv6 next hop of an IPv4 unicast route sent over
//!   an interface (RFC 8950), and the label of a VPN route, which the
//!   router chooses by the next hop the neighbor is sent — the row
//!   keeps the label the route was learned with.
//! * **The changes.** The view follows the table, not the UPDATEs: a
//!   path that enters, changes in or leaves a neighbor's Adj-RIB-Out is
//!   noted where the table is written
//!   ([`SentJournal`](crate::bgp::adj_rib::SentJournal)), while a target
//!   is shown the family's view ([`watch`]). The journal is read once per
//!   turn of the BGP task's loop, and each path is reported as it is
//!   then ([`changes`]). A route sent again as it is says nothing.
//!   A table of a route distinguisher is made when the first route goes
//!   under it, and is followed from then
//!   ([`SentByRd`](crate::bgp::adj_rib::SentByRd)).
//! * **The dump.** A session starts with the Adj-RIB-Out of every
//!   neighbor that is Established then, each family closed by an
//!   End-of-RIB, behind the dump of the Adj-RIBs-In and walked the same
//!   way. A neighbor whose session comes up later is in no dump: what
//!   it is sent is reported as it is put in its table.
//! * **A session that ends.** A Peer Down takes every route of the
//!   neighbor with it; the sweep of its table is not reported, and
//!   empties the journal.
//! * **Path identifiers.** A neighbor that is sent them (ADD-PATH, RFC
//!   7911) is reported each path under the identifier it goes out with.
//!   Another holds one path for a prefix, and that one is reported.
//! * **The next hop of RFC 8950.** A neighbor on an interface is sent
//!   IPv4 routes with the router's IPv6 addresses there as their next
//!   hop, which is not in the row: it is read from the neighbor when the
//!   route is reported ([`path`]). While the router has no such address
//!   the routes are held back, and none is reported; when it has one, or
//!   another, the neighbor is sent its table again, and so is the
//!   station ([`note_all_v4`]).
//! * **The other egress models.** With the per-peer egress task (`router
//!   bgp sharding peer-sharding`) or the per-group one, the IPv4 unicast
//!   Adj-RIBs-Out are held by those tasks and not by the BGP task
//!   ([`held_here`]): the tasks say what changes in them, answer the
//!   dump and count them ([`super::egress`]).

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use bgp_packet::{Ipv4MpReachNextHop, RouteDistinguisher};

use crate::bgp::adj_rib::{AdjRibTable, Out, SentByRd};
use crate::bgp::peer::Peer;
use crate::bgp::route::{BgpRib, EnheNextHop, Vpnv4LabelRule, vpnv6_service_label};

use super::config::BmpFamily;
use super::event::{BmpNlri, NeighborRib, RoutePath};
use super::evpn::EvpnKey;
use super::held::{self, RdKey};
use super::mup::{self, MupKey};
use super::stats::rows as count;
use super::tables::{Position, RouteKey, RouteName, TableKey};
use super::target::TargetHandle;

/// Whether the Adj-RIBs-Out of `family` are held by the BGP task, where
/// they are read. The IPv4 unicast ones are not under either of the two
/// egress models that give them to a task of their own; which model runs
/// is settled when the router starts.
pub fn held_here(family: BmpFamily) -> bool {
    family != BmpFamily::Ipv4
        || !(crate::bgp::peer_egress::peer_egress_task_enabled()
            || crate::bgp::group_egress::egress_group_task_enabled())
}

/// What a neighbor is sent of a route that the row of its Adj-RIB-Out
/// does not say, and the neighbor does: read from it once, before its
/// tables are.
#[derive(Debug, Clone, Copy)]
pub struct SentAs {
    /// The next hop its IPv4 unicast routes go out with (RFC 8950).
    enhe: EnheNextHop,
    /// How the label of a VPN-IPv4 route is chosen for it.
    vpn_v4: Vpnv4LabelRule,
}

impl SentAs {
    pub fn of(peer: &Peer) -> Self {
        SentAs {
            enhe: peer.enhe_next_hop,
            vpn_v4: Vpnv4LabelRule::of(peer),
        }
    }

    /// What the neighbor is sent of `row`, a path of its Adj-RIB-Out of
    /// `family`, beside the NLRI: the attributes of the row, which hold
    /// its next hop, and for IPv4 unicast the next hop of RFC 8950 when
    /// the session has one. `None`: the route is held back — the
    /// session is to have such a next hop and the router has no address
    /// for it yet.
    pub fn path(&self, family: BmpFamily, row: &BgpRib) -> Option<RoutePath> {
        let (nexthop, link_local) = match (family, self.enhe) {
            (BmpFamily::Ipv4, EnheNextHop::Missing) => return None,
            (BmpFamily::Ipv4, EnheNextHop::Ready(Ipv4MpReachNextHop::LinkLocal(link_local))) => {
                (Some(IpAddr::V6(link_local)), None)
            }
            (
                BmpFamily::Ipv4,
                EnheNextHop::Ready(Ipv4MpReachNextHop::Dual { global, link_local }),
            ) => (Some(IpAddr::V6(global)), Some(link_local)),
            _ => (None, None),
        };
        Some(RoutePath {
            attr: Some(row.attr.clone()),
            nexthop,
            link_local,
        })
    }

    /// The NLRI the route `key` of `family` goes out with as `row` has
    /// it: what the row says ([`RouteName::nlri`]), and for a VPN route
    /// the label the router sends this neighbor, which is the one the
    /// encoder writes (`vpnv4_service_label`, `vpnv6_service_label`).
    pub fn nlri(&self, family: BmpFamily, key: &impl RouteName, row: &BgpRib) -> BmpNlri {
        let mut nlri = key.nlri(family, Some(row));
        if let BmpNlri::Prefix { label, .. } = &mut nlri {
            match family {
                BmpFamily::VpnV4 => *label = Some(self.vpn_v4.label(row)),
                BmpFamily::VpnV6 => *label = Some(vpnv6_service_label(row, &row.attr)),
                _ => {}
            }
        }
        nlri
    }
}

/// The paths a station is told of a route whose rows in the table are
/// `rows`: every one for a neighbor that is sent path identifiers, the
/// one the neighbor holds otherwise.
pub fn paths(rows: &[BgpRib], add_path: bool) -> &[BgpRib] {
    if add_path {
        rows
    } else {
        &rows[..rows.len().min(1)]
    }
}

/// One path of a neighbor's Adj-RIB-Out that changed.
#[derive(Debug, Clone)]
pub struct SentChange {
    pub family: BmpFamily,
    /// The route, as it goes out now, or as it is withdrawn.
    pub nlri: BmpNlri,
    /// The identifier of its row.
    pub id: u32,
    /// What the neighbor is sent of it now. `None`: it is withdrawn.
    pub path: Option<RoutePath>,
}

/// How a table's routes are read: `add_path` says whether the neighbor
/// is sent the family with path identifiers — each path is then a route
/// of its own, and otherwise a route is said once, whichever rows were
/// noted for it — and `sent` what it is sent that the rows do not say.
struct Reader<F> {
    sent: SentAs,
    add_path: F,
}

impl<F: Fn(BmpFamily) -> bool> Reader<F> {
    /// What `noted` names of the routes of a table whose rows are
    /// `table`, each path as it is now: `family_of` and `key_of` say
    /// which family a route is of and what it is called there. A route
    /// the neighbor is not sent yet ([`SentAs::path`]) is not said at
    /// all.
    fn changes<P: Ord, K: RouteName>(
        &self,
        noted: &BTreeSet<(P, u32)>,
        table: Option<&BTreeMap<P, Vec<BgpRib>>>,
        family_of: impl Fn(&P) -> BmpFamily,
        key_of: impl Fn(&P) -> K,
        out: &mut Vec<SentChange>,
    ) {
        let mut said: Option<&P> = None;
        for (prefix, id) in noted {
            let family = family_of(prefix);
            let rows = table
                .and_then(|table| table.get(prefix))
                .map(Vec::as_slice)
                .unwrap_or_default();
            let row = if (self.add_path)(family) {
                rows.iter().find(|row| row.local_id == *id)
            } else {
                if said == Some(prefix) {
                    continue;
                }
                said = Some(prefix);
                rows.first()
            };
            let key = key_of(prefix);
            match row {
                None => out.push(SentChange {
                    family,
                    nlri: key.nlri(family, None),
                    id: *id,
                    path: None,
                }),
                Some(row) => {
                    if let Some(path) = self.sent.path(family, row) {
                        out.push(SentChange {
                            family,
                            nlri: self.sent.nlri(family, &key, row),
                            id: row.local_id,
                            path: Some(path),
                        });
                    }
                }
            }
        }
    }

    /// [`Self::changes`] of a family that has one table.
    fn one<P: Ord + Clone, K: RouteName>(
        &self,
        table: &mut AdjRibTable<Out, P>,
        family: BmpFamily,
        key_of: impl Fn(&P) -> K,
        out: &mut Vec<SentChange>,
    ) {
        let noted = table.take_noted();
        self.changes(&noted, Some(&table.0), |_| family, key_of, out);
    }

    /// [`Self::changes`] of the tables that are kept by route
    /// distinguisher.
    fn by_rd<P: Ord + Clone, K: RouteName>(
        &self,
        tables: &mut SentByRd<P>,
        family_of: impl Fn(&P) -> BmpFamily,
        key_of: impl Fn(RouteDistinguisher, &P) -> K,
        out: &mut Vec<SentChange>,
    ) {
        for (rd, noted) in tables.take_noted() {
            let table = tables.get(&rd).map(|table| &table.0);
            self.changes(&noted, table, &family_of, |prefix| key_of(rd, prefix), out);
        }
    }
}

/// What the Adj-RIBs-Out of `peer` noted since they were last read,
/// each path as it is now, table by table. `add_path` says of a family
/// whether the neighbor is sent it with path identifiers.
pub fn changes(peer: &mut Peer, add_path: impl Fn(BmpFamily) -> bool) -> Vec<SentChange> {
    let reader = Reader {
        sent: SentAs::of(peer),
        add_path,
    };
    let adj_out = &mut peer.adj_out;
    let mut out = Vec::new();
    let unicast = |prefix: &_| RouteKey::new(None, *prefix);
    reader.one(&mut adj_out.v4, BmpFamily::Ipv4, unicast, &mut out);
    reader.one(&mut adj_out.v4lu, BmpFamily::LabelV4, unicast, &mut out);
    let unicast = |prefix: &_| RouteKey::new(None, *prefix);
    reader.one(&mut adj_out.v6, BmpFamily::Ipv6, unicast, &mut out);
    reader.one(&mut adj_out.v6lu, BmpFamily::LabelV6, unicast, &mut out);
    reader.by_rd(
        &mut adj_out.v4vpn,
        |_| BmpFamily::VpnV4,
        |rd, prefix| RouteKey::new(Some(rd), *prefix),
        &mut out,
    );
    reader.by_rd(
        &mut adj_out.v6vpn,
        |_| BmpFamily::VpnV6,
        |rd, prefix| RouteKey::new(Some(rd), *prefix),
        &mut out,
    );
    reader.by_rd(
        &mut adj_out.evpn,
        |_| BmpFamily::Evpn,
        |rd, prefix| EvpnKey::new(rd, prefix.clone()),
        &mut out,
    );
    reader.by_rd(
        &mut adj_out.mup,
        mup::family,
        |rd, prefix| MupKey::new(rd, prefix.clone()),
        &mut out,
    );
    let flow = |key: &_| Clone::clone(key);
    reader.one(
        &mut adj_out.flowspec_v4,
        BmpFamily::FlowspecV4,
        flow,
        &mut out,
    );
    reader.one(
        &mut adj_out.flowspec_v6,
        BmpFamily::FlowspecV6,
        flow,
        &mut out,
    );
    let object = |key: &_| Clone::clone(key);
    reader.one(&mut adj_out.bgp_ls, BmpFamily::LinkState, object, &mut out);
    out
}

/// Have each Adj-RIB-Out of `peer` note what changes in it exactly
/// while `shown` says a target is shown its family: `noted` is then
/// raised with each change. The two MUP families share their tables,
/// which note for either.
pub fn watch(peer: &mut Peer, noted: &Arc<AtomicBool>, shown: impl Fn(BmpFamily) -> bool) {
    let when = |family| shown(family).then_some(noted);
    let adj_out = &mut peer.adj_out;
    adj_out.v4.watch(when(BmpFamily::Ipv4));
    adj_out.v6.watch(when(BmpFamily::Ipv6));
    adj_out.v4lu.watch(when(BmpFamily::LabelV4));
    adj_out.v6lu.watch(when(BmpFamily::LabelV6));
    adj_out.v4vpn.watch(when(BmpFamily::VpnV4));
    adj_out.v6vpn.watch(when(BmpFamily::VpnV6));
    adj_out.evpn.watch(when(BmpFamily::Evpn));
    adj_out
        .mup
        .watch(when(BmpFamily::MupV4).or(when(BmpFamily::MupV6)));
    adj_out.flowspec_v4.watch(when(BmpFamily::FlowspecV4));
    adj_out.flowspec_v6.watch(when(BmpFamily::FlowspecV6));
    adj_out.bgp_ls.watch(when(BmpFamily::LinkState));
}

/// Have every Adj-RIB-Out of `peer` that is followed note all it holds:
/// the station is to be told all of it.
pub fn note_all(peer: &mut Peer) {
    let adj_out = &mut peer.adj_out;
    adj_out.v4.note_all();
    adj_out.v6.note_all();
    adj_out.v4lu.note_all();
    adj_out.v6lu.note_all();
    adj_out.v4vpn.note_all();
    adj_out.v6vpn.note_all();
    adj_out.evpn.note_all();
    adj_out.mup.note_all();
    adj_out.flowspec_v4.note_all();
    adj_out.flowspec_v6.note_all();
    adj_out.bgp_ls.note_all();
}

/// [`note_all`] for the IPv4 unicast table alone.
pub fn note_all_v4(peer: &mut Peer) {
    peer.adj_out.v4.note_all();
}

/// Where the walk of a VPN family's tables goes on: `after`, as the
/// distinguisher and the prefix the tables are kept by.
fn vpn_position<P: TableKey>(after: Option<&Position>) -> Option<RdKey<P>> {
    let key = after?.prefix()?;
    Some(RdKey::new(key.rd?, P::position(Some(key.prefix))?))
}

/// Where the dump of an IPv4 unicast table that an egress task holds
/// goes on.
pub fn v4_position(after: Option<&Position>) -> Option<ipnet::Ipv4Net> {
    prefix_position(after)
}

/// Where the walk of a unicast or labeled-unicast table goes on.
fn prefix_position<P: TableKey>(after: Option<&Position>) -> Option<P> {
    P::position(Some(after?.prefix()?.prefix))
}

/// The next chunk of the dump of the Adj-RIB-Out of `family` of `peer`,
/// queued on `target` (`name`) as the RIB `rib` of the neighbor: up to
/// `max` routes that follow `after`, and the End-of-RIB when the tables
/// end with them. As in every dump, the position is a route, not an
/// iterator: the tables change between two calls, and what changes
/// behind the position was reported as a change.
pub fn dump(
    target: &mut TargetHandle,
    name: &str,
    rib: NeighborRib,
    peer: &Peer,
    family: BmpFamily,
    after: Option<&Position>,
    max: usize,
) {
    let sent = SentAs::of(peer);
    let adj_out = &peer.adj_out;
    // A family of prefixes with one table.
    fn one<'a, P: TableKey>(
        table: &'a AdjRibTable<Out, P>,
        after: Option<&Position>,
        max: usize,
    ) -> (Vec<(RouteKey, &'a Vec<BgpRib>)>, bool) {
        let (rows, done) = held::walk_one(&table.0, prefix_position::<P>(after).as_ref(), max);
        let rows = rows.into_iter();
        (
            rows.map(|(prefix, rows)| (RouteKey::new(None, prefix), rows))
                .collect(),
            done,
        )
    }
    // A VPN family: a table for each distinguisher.
    fn vpn<'a, P: TableKey>(
        tables: &'a SentByRd<P>,
        after: Option<&Position>,
        max: usize,
    ) -> (Vec<(RouteKey, &'a Vec<BgpRib>)>, bool) {
        let at = vpn_position::<P>(after);
        let (rows, done) = held::walk(tables, at.as_ref(), max, |table| &table.0, |_| true);
        let rows = rows.into_iter();
        (
            rows.map(|(key, rows)| (RouteKey::new(Some(key.rd), key.prefix), rows))
                .collect(),
            done,
        )
    }
    match family {
        BmpFamily::Ipv4 => {
            let (rows, done) = one(&adj_out.v4, after, max);
            target.dump_sent(name, rib, family, rows, sent, done)
        }
        BmpFamily::Ipv6 => {
            let (rows, done) = one(&adj_out.v6, after, max);
            target.dump_sent(name, rib, family, rows, sent, done)
        }
        BmpFamily::LabelV4 => {
            let (rows, done) = one(&adj_out.v4lu, after, max);
            target.dump_sent(name, rib, family, rows, sent, done)
        }
        BmpFamily::LabelV6 => {
            let (rows, done) = one(&adj_out.v6lu, after, max);
            target.dump_sent(name, rib, family, rows, sent, done)
        }
        BmpFamily::VpnV4 => {
            let (rows, done) = vpn(&adj_out.v4vpn, after, max);
            target.dump_sent(name, rib, family, rows, sent, done)
        }
        BmpFamily::VpnV6 => {
            let (rows, done) = vpn(&adj_out.v6vpn, after, max);
            target.dump_sent(name, rib, family, rows, sent, done)
        }
        BmpFamily::Evpn => {
            let at = after.and_then(Position::evpn);
            let (rows, done) = held::walk(&adj_out.evpn, at, max, |table| &table.0, |_| true);
            target.dump_sent(name, rib, family, rows, sent, done)
        }
        BmpFamily::MupV4 | BmpFamily::MupV6 => {
            let at = after.and_then(Position::mup);
            let of = |prefix: &_| mup::family(prefix) == family;
            let (rows, done) = held::walk(&adj_out.mup, at, max, |table| &table.0, of);
            target.dump_sent(name, rib, family, rows, sent, done)
        }
        BmpFamily::FlowspecV4 | BmpFamily::FlowspecV6 => {
            let table = match family {
                BmpFamily::FlowspecV6 => &adj_out.flowspec_v6,
                _ => &adj_out.flowspec_v4,
            };
            let at = after.and_then(Position::flowspec);
            let (rows, done) = held::walk_one(&table.0, at, max);
            target.dump_sent(name, rib, family, rows, sent, done)
        }
        BmpFamily::LinkState => {
            let at = after.and_then(Position::link_state);
            let (rows, done) = held::walk_one(&adj_out.bgp_ls.0, at, max);
            target.dump_sent(name, rib, family, rows, sent, done)
        }
    }
}

/// How many routes the Adj-RIB-Out of `family` of `peer` holds: paths
/// for a neighbor that is sent path identifiers, routes otherwise.
pub fn routes(peer: &Peer, family: BmpFamily, add_path: bool) -> u64 {
    let adj_out = &peer.adj_out;
    fn by_rd<P>(tables: &SentByRd<P>, add_path: bool, of: impl Fn(&P) -> bool) -> u64 {
        tables
            .values()
            .flat_map(|table| table.0.iter())
            .filter(|(prefix, _)| of(prefix))
            .map(|(_, rows)| if add_path { rows.len() as u64 } else { 1 })
            .sum()
    }
    match family {
        BmpFamily::Ipv4 => count(&adj_out.v4.0, add_path),
        BmpFamily::Ipv6 => count(&adj_out.v6.0, add_path),
        BmpFamily::LabelV4 => count(&adj_out.v4lu.0, add_path),
        BmpFamily::LabelV6 => count(&adj_out.v6lu.0, add_path),
        BmpFamily::VpnV4 => by_rd(&adj_out.v4vpn, add_path, |_| true),
        BmpFamily::VpnV6 => by_rd(&adj_out.v6vpn, add_path, |_| true),
        BmpFamily::Evpn => by_rd(&adj_out.evpn, add_path, |_| true),
        BmpFamily::MupV4 | BmpFamily::MupV6 => by_rd(&adj_out.mup, add_path, |prefix| {
            mup::family(prefix) == family
        }),
        BmpFamily::FlowspecV4 => count(&adj_out.flowspec_v4.0, add_path),
        BmpFamily::FlowspecV6 => count(&adj_out.flowspec_v6.0, add_path),
        BmpFamily::LinkState => count(&adj_out.bgp_ls.0, add_path),
    }
}
