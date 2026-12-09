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
//! * **The families.** IPv4 and IPv6 unicast ([`FAMILIES`]): the two
//!   whose row holds all that is sent of the route.
//! * **The changes.** The view follows the table, not the UPDATEs: a
//!   path that enters, changes in or leaves a neighbor's Adj-RIB-Out is
//!   noted where the table is written
//!   ([`SentJournal`](crate::bgp::adj_rib::SentJournal)), while a target
//!   is shown the family's view ([`watch`]). The journal is read once per
//!   turn of the BGP task's loop, and each path is reported as it is
//!   then ([`changes`]). A route sent again as it is says nothing.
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
//!   station ([`AdjRibTable::note_all`]).
//! * **The other egress models.** With the per-peer egress task (`router
//!   bgp sharding peer-sharding`) or the per-group one, the IPv4 unicast
//!   Adj-RIBs-Out are held by those tasks and not by the BGP task: that
//!   family is then not reported ([`held_here`]), and `show bgp bmp`
//!   says so.

use std::net::IpAddr;
use std::ops::Bound;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use bgp_packet::Ipv4MpReachNextHop;
use ipnet::{Ipv4Net, Ipv6Net};

use crate::bgp::adj_rib::{AdjRibTable, Out};
use crate::bgp::peer::Peer;
use crate::bgp::route::{BgpRib, EnheNextHop};

use super::config::BmpFamily;
use super::event::RoutePath;
use super::tables::RouteKey;

/// The families whose Adj-RIB-Out is reported.
pub const FAMILIES: [BmpFamily; 2] = [BmpFamily::Ipv4, BmpFamily::Ipv6];

/// Whether the Adj-RIB-Out of `family` is one that is reported.
pub fn reported(family: BmpFamily) -> bool {
    FAMILIES.contains(&family)
}

/// Whether the Adj-RIBs-Out of `family` are held by the BGP task, where
/// they are read. The IPv4 unicast ones are not under either of the two
/// egress models that give them to a task of their own; which model runs
/// is settled when the router starts.
pub fn held_here(family: BmpFamily) -> bool {
    family != BmpFamily::Ipv4
        || !(crate::bgp::peer_egress::peer_egress_task_enabled()
            || crate::bgp::group_egress::egress_group_task_enabled())
}

/// What a neighbor that is sent IPv4 unicast routes with the next hop
/// `enhe` is sent of `row`, a path of its Adj-RIB-Out of `family`: the
/// attributes of the row, and for IPv4 the next hop of RFC 8950 when the
/// session has one. `None`: the route is held back — the session is to
/// have such a next hop and the router has no address for it yet.
pub fn path(family: BmpFamily, enhe: EnheNextHop, row: &BgpRib) -> Option<RoutePath> {
    let (nexthop, link_local) = match (family, enhe) {
        (BmpFamily::Ipv4, EnheNextHop::Missing) => return None,
        (BmpFamily::Ipv4, EnheNextHop::Ready(Ipv4MpReachNextHop::LinkLocal(link_local))) => {
            (Some(IpAddr::V6(link_local)), None)
        }
        (BmpFamily::Ipv4, EnheNextHop::Ready(Ipv4MpReachNextHop::Dual { global, link_local })) => {
            (Some(IpAddr::V6(global)), Some(link_local))
        }
        _ => (None, None),
    };
    Some(RoutePath {
        attr: Some(row.attr.clone()),
        nexthop,
        link_local,
    })
}

/// The paths a station is told of a prefix whose rows in the table are
/// `rows`: every one for a neighbor that is sent path identifiers, the
/// one the neighbor holds otherwise.
pub fn paths(rows: &[BgpRib], add_path: bool) -> &[BgpRib] {
    if add_path {
        rows
    } else {
        &rows[..rows.len().min(1)]
    }
}

/// One path of a neighbor's Adj-RIB-Out that changed: the route, the
/// identifier of its row, and what the neighbor is sent of it now —
/// `None`: it is withdrawn.
pub type SentChange = (RouteKey, u32, Option<RoutePath>);

/// What `table` noted since it was last read, each path as it is now.
/// `add_path`: the neighbor is sent path identifiers, and each path is a
/// route of its own; otherwise a prefix is said once, whichever rows
/// were noted for it. `path_of` is [`path`] for the neighbor: a route it
/// holds back is not said at all.
fn table_changes<P>(
    table: &mut AdjRibTable<Out, P>,
    add_path: bool,
    path_of: impl Fn(&BgpRib) -> Option<RoutePath>,
) -> Vec<SentChange>
where
    P: Ord + Copy + Into<RouteKey>,
{
    let noted = table.take_noted();
    let mut changes = Vec::with_capacity(noted.len());
    let mut said: Option<P> = None;
    for (prefix, id) in noted {
        let rows = table.0.get(&prefix).map(Vec::as_slice).unwrap_or_default();
        let row = if add_path {
            rows.iter().find(|row| row.local_id == id)
        } else {
            if said == Some(prefix) {
                continue;
            }
            said = Some(prefix);
            rows.first()
        };
        match row {
            None => changes.push((prefix.into(), id, None)),
            Some(row) => {
                if let Some(path) = path_of(row) {
                    changes.push((prefix.into(), row.local_id, Some(path)));
                }
            }
        }
    }
    changes
}

/// What the Adj-RIB-Out of `family` of `peer` noted since it was last
/// read ([`table_changes`]). Nothing for a family that is not reported.
pub fn changes(peer: &mut Peer, family: BmpFamily, add_path: bool) -> Vec<SentChange> {
    let enhe = peer.enhe_next_hop;
    let path_of = |row: &BgpRib| path(family, enhe, row);
    match family {
        BmpFamily::Ipv4 => table_changes(&mut peer.adj_out.v4, add_path, path_of),
        BmpFamily::Ipv6 => table_changes(&mut peer.adj_out.v6, add_path, path_of),
        _ => Vec::new(),
    }
}

/// Have the Adj-RIB-Out of `family` of `peer` note what changes in it
/// (`Some`: the flag raised with each change), or stop that.
pub fn watch(peer: &mut Peer, family: BmpFamily, noted: Option<&Arc<AtomicBool>>) {
    match family {
        BmpFamily::Ipv4 => peer.adj_out.v4.watch(noted),
        BmpFamily::Ipv6 => peer.adj_out.v6.watch(noted),
        _ => {}
    }
}

/// Have the Adj-RIB-Out of `family` of `peer` note all it holds, if it
/// is followed: the station is to be told all of it.
pub fn note_all(peer: &mut Peer, family: BmpFamily) {
    match family {
        BmpFamily::Ipv4 => peer.adj_out.v4.note_all(),
        BmpFamily::Ipv6 => peer.adj_out.v6.note_all(),
        _ => {}
    }
}

/// Up to `max` prefixes of `table` that follow `after`, each with its
/// rows, and whether the table ends with them. As in every dump, the
/// position is a prefix, not an iterator: the table changes between two
/// calls, and what changes behind the position was reported as a change.
fn rows_after<P>(
    table: &AdjRibTable<Out, P>,
    after: Option<P>,
    max: usize,
) -> (Vec<(RouteKey, &[BgpRib])>, bool)
where
    P: Ord + Copy + Into<RouteKey>,
{
    let from = match after {
        Some(after) => Bound::Excluded(after),
        None => Bound::Unbounded,
    };
    let mut left = table.0.range((from, Bound::Unbounded));
    let rows = left
        .by_ref()
        .take(max)
        .map(|(prefix, rows)| ((*prefix).into(), rows.as_slice()))
        .collect();
    (rows, left.next().is_none())
}

/// The next chunk of the dump of the Adj-RIB-Out of `family` of `peer`:
/// up to `max` prefixes that follow `after`, and whether the table ends
/// with them. A family that is not reported has an empty table.
pub fn dump_after(
    peer: &Peer,
    family: BmpFamily,
    after: Option<RouteKey>,
    max: usize,
) -> (Vec<(RouteKey, &[BgpRib])>, bool) {
    let after = after.map(|key| key.prefix);
    match family {
        BmpFamily::Ipv4 => rows_after(
            &peer.adj_out.v4,
            <Ipv4Net as super::tables::TableKey>::position(after),
            max,
        ),
        BmpFamily::Ipv6 => rows_after(
            &peer.adj_out.v6,
            <Ipv6Net as super::tables::TableKey>::position(after),
            max,
        ),
        _ => (Vec::new(), true),
    }
}

/// How many routes the Adj-RIB-Out of `family` of `peer` holds: paths
/// for a neighbor that is sent path identifiers, prefixes otherwise.
pub fn routes(peer: &Peer, family: BmpFamily, add_path: bool) -> u64 {
    match family {
        BmpFamily::Ipv4 => super::stats::rows(&peer.adj_out.v4.0, add_path),
        BmpFamily::Ipv6 => super::stats::rows(&peer.adj_out.v6.0, add_path),
        _ => 0,
    }
}
