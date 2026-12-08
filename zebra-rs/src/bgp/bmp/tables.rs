//! Where the routes of each family a target can be shown are kept.
//!
//! A family is a table of IPv4 prefixes or one of IPv6 prefixes — unicast
//! and labeled unicast are two tables of the same kind — so what reads a
//! family asks for its table here and goes on with either kind
//! ([`ByAfi`]), in code written once for both ([`TableKey`]).

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use prefix_trie::Prefix;

use crate::bgp::adj_rib::{AdjRibTable, In, ShardAdjIn};
use crate::bgp::route::LocalRibTable;
use crate::bgp::shard::BgpShard;

use super::config::BmpFamily;

/// The table of a family: one of IPv4 prefixes, or one of IPv6 prefixes.
pub enum ByAfi<A, B> {
    V4(A),
    V6(B),
}

/// The Loc-RIB's table of a family: its candidate paths, the ones
/// selected, and the journals of both.
pub type Rib<'a> = ByAfi<&'a LocalRibTable<Ipv4Net>, &'a LocalRibTable<Ipv6Net>>;

/// [`Rib`], to take what its journals hold.
pub type RibMut<'a> = ByAfi<&'a mut LocalRibTable<Ipv4Net>, &'a mut LocalRibTable<Ipv6Net>>;

/// A neighbor's Adj-RIB-In of a family.
pub type AdjIn<'a> = ByAfi<&'a AdjRibTable<In, Ipv4Net>, &'a AdjRibTable<In, Ipv6Net>>;

/// The prefix a table is keyed by.
pub trait TableKey: Prefix + Ord + Copy + Into<IpNet> {
    /// Where a walk of a table of these goes on: `after`, when it is a
    /// prefix of this kind. A walk that has not begun has none.
    fn position(after: Option<IpNet>) -> Option<Self>;
}

impl TableKey for Ipv4Net {
    fn position(after: Option<IpNet>) -> Option<Self> {
        match after? {
            IpNet::V4(prefix) => Some(prefix),
            IpNet::V6(_) => None,
        }
    }
}

impl TableKey for Ipv6Net {
    fn position(after: Option<IpNet>) -> Option<Self> {
        match after? {
            IpNet::V6(prefix) => Some(prefix),
            IpNet::V4(_) => None,
        }
    }
}

/// The Loc-RIB's table of `family` in `shard`.
pub fn rib(shard: &BgpShard, family: BmpFamily) -> Rib<'_> {
    match family {
        BmpFamily::Ipv4 => ByAfi::V4(&shard.v4),
        BmpFamily::Ipv6 => ByAfi::V6(&shard.v6),
        BmpFamily::LabelV4 => ByAfi::V4(&shard.v4lu),
        BmpFamily::LabelV6 => ByAfi::V6(&shard.v6lu),
    }
}

/// [`rib`], to take what its journals hold.
pub fn rib_mut(shard: &mut BgpShard, family: BmpFamily) -> RibMut<'_> {
    match family {
        BmpFamily::Ipv4 => ByAfi::V4(&mut shard.v4),
        BmpFamily::Ipv6 => ByAfi::V6(&mut shard.v6),
        BmpFamily::LabelV4 => ByAfi::V4(&mut shard.v4lu),
        BmpFamily::LabelV6 => ByAfi::V6(&mut shard.v6lu),
    }
}

/// The table of `family` in `held`, what the shard keeps of a neighbor's
/// Adj-RIB-In.
pub fn adj_in(held: &ShardAdjIn, family: BmpFamily) -> AdjIn<'_> {
    match family {
        BmpFamily::Ipv4 => ByAfi::V4(&held.v4),
        BmpFamily::Ipv6 => ByAfi::V6(&held.v6),
        BmpFamily::LabelV4 => ByAfi::V4(&held.v4lu),
        BmpFamily::LabelV6 => ByAfi::V6(&held.v6lu),
    }
}

/// How many prefixes of `family` have a selected path.
pub fn selected(shard: &BgpShard, family: BmpFamily) -> usize {
    match rib(shard, family) {
        ByAfi::V4(table) => table.1.len(),
        ByAfi::V6(table) => table.1.len(),
    }
}

/// Whether no table has noted a selected path that changed.
pub fn no_selected_changed(shard: &BgpShard) -> bool {
    BmpFamily::ALL
        .into_iter()
        .all(|family| match rib(shard, family) {
            ByAfi::V4(table) => table.4.is_empty(),
            ByAfi::V6(table) => table.4.is_empty(),
        })
}

/// Whether no table has noted a candidate path that changed.
pub fn no_candidate_changed(shard: &BgpShard) -> bool {
    BmpFamily::ALL
        .into_iter()
        .all(|family| match rib(shard, family) {
            ByAfi::V4(table) => table.5.is_empty(),
            ByAfi::V6(table) => table.5.is_empty(),
        })
}

/// Have the table of `family` note the selected paths that change when
/// `selected`, and the candidate paths that do when `candidates`.
pub fn watch(shard: &mut BgpShard, family: BmpFamily, selected: bool, candidates: bool) {
    fn set<P>(table: &mut LocalRibTable<P>, selected: bool, candidates: bool) {
        table.4.set_enabled(selected);
        table.5.set_enabled(candidates);
    }
    match rib_mut(shard, family) {
        ByAfi::V4(table) => set(table, selected, candidates),
        ByAfi::V6(table) => set(table, selected, candidates),
    }
}
