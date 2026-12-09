//! Flow Specification (RFC 8955, RFC 8956; SAFI 133) as a monitoring
//! station is shown it.
//!
//! The BGP task holds the tables, as it does those of EVPN and of MUP
//! ([`held`](super::held)). Three things are its own.
//!
//! * **A flow specification has no route distinguisher.** Each of the
//!   two families — IPv4 and IPv6 — is one table of the Loc-RIB and one
//!   of a neighbor's Adj-RIB-In, and a route is of the family whose
//!   table it is in ([`table`], [`received`]).
//! * **The route is its own key.** What tells a flow specification
//!   from the others is the NLRI itself: its components, in the order
//!   of their types. The tables add the path identifier it was learned
//!   with, so two paths of a neighbor that sends identifiers are two
//!   rows — and so are, in the Loc-RIB, the same flow specification
//!   learned under two identifiers, each of them selected. A station
//!   is told the NLRI without it ([`named`]); the identifier of a
//!   neighbor's path goes in front as for every family, and the
//!   Loc-RIB has none to say: there a flow specification is one route,
//!   whatever the number of rows, and its path is that of the lowest
//!   identifier ([`selected`], [`selected_after`], [`selected_count`]).
//! * **It has no next hop.** What is done with the traffic is in the
//!   extended communities of the path, which are among its attributes.
//!
//! Whether a flow specification is valid (RFC 9117) decides whether the
//! router acts on it and sends it on, not whether it is in a table: one
//! that is not valid is in the Adj-RIB-In, and may be the path selected
//! in the Loc-RIB, and is reported in both.

use std::collections::BTreeMap;
use std::ops::Bound;

use bgp_packet::{Afi, FlowspecNlri};

use crate::bgp::adj_rib::MainAdjIn;
use crate::bgp::route::{BgpRib, LocalRib, LocalRibFlowspecTable};

use super::config::BmpFamily;
use super::event::BmpNlri;
use super::held::Journal;
use super::tables::RouteName;

/// The family of the flow specifications of `afi`: the one the table
/// they are kept in is of.
pub fn family(afi: Afi) -> BmpFamily {
    match afi {
        Afi::Ip6 => BmpFamily::FlowspecV6,
        _ => BmpFamily::FlowspecV4,
    }
}

impl RouteName for FlowspecNlri {
    fn nlri(&self, _family: BmpFamily, _row: Option<&BgpRib>) -> BmpNlri {
        BmpNlri::Flowspec(named(self))
    }
}

/// The flow specification `key` as it is reported: its components,
/// without the path identifier the table keeps it under. Announced and
/// withdrawn alike — it says nothing that is no part of its key.
pub fn named(key: &FlowspecNlri) -> FlowspecNlri {
    FlowspecNlri {
        id: 0,
        afi: key.afi,
        components: key.components.clone(),
    }
}

/// What the Flow Specification tables changed in the Loc-RIB, for each
/// of the two families: a target may be shown one and not the other,
/// and each then notes for itself.
#[derive(Debug, Default)]
pub struct FlowspecJournal {
    pub v4: Journal<FlowspecNlri>,
    pub v6: Journal<FlowspecNlri>,
}

impl FlowspecJournal {
    /// The journal of `family`, which is one of the two.
    pub fn of(&mut self, family: BmpFamily) -> &mut Journal<FlowspecNlri> {
        match family {
            BmpFamily::FlowspecV6 => &mut self.v6,
            _ => &mut self.v4,
        }
    }

    /// Whether there is nothing to tell of either family.
    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    /// Suspend or resume the noting of candidate paths in both
    /// families, and say whether each was suspended: IPv4, then IPv6.
    pub fn pause_candidates(&mut self, paused: (bool, bool)) -> (bool, bool) {
        (
            self.v4.candidates.pause(paused.0),
            self.v6.candidates.pause(paused.1),
        )
    }
}

/// The Loc-RIB's table of `family`, which is one of the two.
pub fn table(local_rib: &LocalRib, family: BmpFamily) -> &LocalRibFlowspecTable {
    match family {
        BmpFamily::FlowspecV6 => &local_rib.flowspec_v6,
        _ => &local_rib.flowspec_v4,
    }
}

/// What a neighbor sent of `family`: each flow specification with the
/// path the neighbor has for it.
pub fn received(adj_in: &MainAdjIn, family: BmpFamily) -> &BTreeMap<FlowspecNlri, Vec<BgpRib>> {
    match family {
        BmpFamily::FlowspecV6 => &adj_in.flowspec_v6.0,
        _ => &adj_in.flowspec_v4.0,
    }
}

/// The path the Loc-RIB has for the flow specification `key` names:
/// that of the row with the lowest path identifier, which may be
/// another row than `key`'s. None when no row is left of it.
///
/// The rows of a flow specification are next to each other, in the
/// order of their identifiers: the table is ordered by the components
/// first.
pub fn selected<'a>(table: &'a LocalRibFlowspecTable, key: &FlowspecNlri) -> Option<&'a BgpRib> {
    if key.id == 0
        && let Some(row) = table.selected.get(key)
    {
        return Some(row);
    }
    let (first, row) = table.selected.range(named(key)..).next()?;
    (first.components == key.components).then_some(row)
}

/// The dump's next chunk of the Loc-RIB: at most `max` flow
/// specifications behind `after`, each once ([`selected`]), and whether
/// that was the last of them.
pub fn selected_after<'a>(
    table: &'a LocalRibFlowspecTable,
    after: Option<&FlowspecNlri>,
    max: usize,
) -> (Vec<(FlowspecNlri, &'a BgpRib)>, bool) {
    // Behind every row of the flow specification the last chunk ended
    // with.
    let start = match after {
        Some(key) => Bound::Excluded(FlowspecNlri {
            id: u32::MAX,
            ..key.clone()
        }),
        None => Bound::Unbounded,
    };
    let mut left = table.selected.range((start, Bound::Unbounded));
    let mut rows: Vec<(FlowspecNlri, &BgpRib)> = Vec::new();
    let again = |rows: &[(FlowspecNlri, &BgpRib)], key: &FlowspecNlri| {
        rows.last()
            .is_some_and(|(last, _)| last.components == key.components)
    };
    while rows.len() < max {
        let Some((key, row)) = left.next() else {
            return (rows, true);
        };
        if !again(&rows, key) {
            rows.push((key.clone(), row));
        }
    }
    let done = !left.any(|(key, _)| !again(&rows, key));
    (rows, done)
}

/// How many flow specifications the Loc-RIB has: each once.
pub fn selected_count(table: &LocalRibFlowspecTable) -> usize {
    let mut before: Option<&FlowspecNlri> = None;
    table
        .selected
        .keys()
        .filter(|key| {
            let again =
                key.id != 0 && before.is_some_and(|before| before.components == key.components);
            before = Some(key);
            !again
        })
        .count()
}
