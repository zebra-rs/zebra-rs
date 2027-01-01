//! Origin validation (RFC 6811, RFC 8481) and the verification of
//! AS_PATHs against the ASPA records (draft-ietf-sidrops-aspa-verification)
//! in BGP.
//!
//! A received IPv4 or IPv6 unicast route is given one of three states
//! against the VRPs of `rpki` — valid, invalid, not-found — just before
//! its neighbor's inbound policy runs. The state is kept on the
//! Adj-RIB-In row and on the Loc-RIB row ([`BgpRib::rpki`]). `match rpki`
//! in a policy is the only thing that acts on it: it is not an input to
//! best-path selection, and nothing is dropped by default (RFC 8481
//! section 5).
//!
//! The same route, when it came from an eBGP neighbor whose
//! `otc-local-role` says who that neighbor is ([`aspa_neighbor`]), has
//! its AS_PATH verified against the ASPA records at the same point:
//! valid, unknown or invalid, kept beside the origin state and acted on
//! by `match aspa` alone. A route of any other neighbor is unverified.
//! When the records of a customer AS change, the rows whose path has
//! that AS are verified again ([`reverify`]) and taken the way a row
//! whose origin state changed is.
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
//! A route this router originates itself — a `network`, a redistributed
//! route — has no AS_PATH, and its origin is the router's own AS (RFC
//! 8481 section 4). It is given its state where it is put into the
//! Loc-RIB, which is the only table it is in, and that is where a
//! change of the VRPs finds it again ([`originated_restated`]): it is
//! originated again when an outbound policy can tell the difference,
//! and has its state updated where it lies otherwise.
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

use crate::rpki::{AspaNeighbor, AspaState, RpkiDb, RpkiState, Validity};

use super::adj_rib::{AdjRibTable, In};
use super::peer::Peer;
use super::route::{BgpRib, BgpRibType, LocalRibTable};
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

    /// Whether the verification of AS_PATHs is in use: something is
    /// configured to feed the ASPA table. While it is not, every route
    /// is unverified and no ASPA state is shown.
    pub fn aspa_active(&self) -> bool {
        self.db.as_ref().is_some_and(|db| db.aspa_active())
    }

    /// What the verification of the AS_PATH of `attr` comes to for a
    /// route received from `neighbor`: unverified for a neighbor whose
    /// routes are not verified (`None`).
    pub fn aspa(&self, neighbor: Option<AspaNeighbor>, attr: &BgpAttr) -> AspaState {
        match &self.db {
            Some(db) => db.verify(neighbor, attr.aspath.as_ref()),
            None => AspaState::Unverified,
        }
    }
}

/// `peer` as the verification of its routes' AS_PATHs sees it, or
/// `None` for a neighbor whose routes are not verified: an iBGP one
/// (aspa-verification §6.2), and an eBGP one with no `otc-local-role`,
/// since nothing then says whether its routes come from a customer, a
/// peer or a provider (§6.3).
///
/// A change of the role bounces the session, so every row of a
/// neighbor's Adj-RIB-In was received under the role it has now.
///
/// With `local-as` the substitute AS is put in front of the AS_PATH of
/// what the neighbor sends before the route is stored (the ingress
/// prepend of `route_from_peer`), and it is that path the verification
/// is given, on receipt and from the stored row: the neighbor is known
/// with the substitute, to have it taken off. `no-prepend` can change
/// without a bounce, so a neighbor's rows may be of both kinds; a path
/// that does not start with the substitute is read as it is.
pub fn aspa_neighbor(peer: &Peer) -> Option<AspaNeighbor> {
    if !peer.is_ebgp() {
        return None;
    }
    let local = peer.config.otc_local_role?;
    Some(AspaNeighbor::new(peer.remote_as, local.role).prepending(peer.change_local_as()))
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
            let state = received_origin(view, prefix.net(), &row.attr, row.rpki.signalled);
            if state != row.rpki.origin {
                row.rpki.origin = state;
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

/// RFC 8097 §2: the state the origin validation state community of
/// `attr` says — the one instance the receive rule left
/// (`route::origin_validation_state_ingress`).
pub fn signalled_state(attr: &BgpAttr) -> Option<RpkiState> {
    attr.ecom
        .as_ref()?
        .0
        .iter()
        .filter_map(|v| v.as_origin_validation_state())
        .filter_map(|state| match state {
            0 => Some(RpkiState::Valid),
            1 => Some(RpkiState::NotFound),
            2 => Some(RpkiState::Invalid),
            _ => None,
        })
        .max_by_key(|state| match state {
            RpkiState::Valid => 0,
            RpkiState::NotFound => 1,
            RpkiState::Invalid => 2,
        })
}

/// RFC 8097 §2, `rpki send-state-community`: the state to send a
/// neighbor `prefix` with, `attr` being the route as it is sent, after
/// outbound policy. While this router has VRPs, the state of the route
/// as the neighbor gets it — looked up now, from the AS_PATH it is sent
/// (RFC 8893, as [`egress_validity`]), not read from the row: after a
/// change of VRPs the routes are sent again before the shards have
/// restated their IPv4 rows. Without VRPs, the state taken from the
/// route's own community (`rpki accept-state-community`), if any. `None`:
/// this router has no state of the route to say.
pub fn sent_state(
    view: &RpkiView,
    prefix: IpNet,
    attr: &BgpAttr,
    stored: Validity,
) -> Option<RpkiState> {
    if view.active() {
        Some(view.state(prefix, attr))
    } else {
        stored.signalled
    }
}

/// Give `attr`, as it is sent, one origin validation state community
/// saying `state`, in place of any it carried (RFC 8097 §2: "SHOULD NOT
/// send more than one instance").
pub fn attach_state_community(state: RpkiState, attr: &mut BgpAttr) {
    let value = match state {
        RpkiState::Valid => 0,
        RpkiState::NotFound => 1,
        RpkiState::Invalid => 2,
    };
    super::route::remove_origin_validation_state(attr);
    attr.ecom.get_or_insert_with(Default::default).0.insert(
        bgp_packet::ExtCommunityValue::origin_validation_state(value),
    );
}

/// What a route `peer` sent said of its state, to keep on its row: the
/// state of its RFC 8097 community when the neighbor has `rpki
/// accept-state-community`, nothing otherwise.
pub fn signalled(peer: &Peer, attr: &BgpAttr) -> Option<RpkiState> {
    if peer.config.rpki_accept_state_community {
        signalled_state(attr)
    } else {
        None
    }
}

/// The origin validation state of a received route: from this router's
/// VRPs while it has any (RFC 6811); otherwise the state its neighbor
/// said (`signalled`, RFC 8097 §2: "in the absence of validation state
/// set based on local data"), or not-found.
pub fn received_origin(
    view: &RpkiView,
    prefix: IpNet,
    attr: &BgpAttr,
    signalled: Option<RpkiState>,
) -> RpkiState {
    if view.active() {
        view.state(prefix, attr)
    } else {
        signalled.unwrap_or(RpkiState::NotFound)
    }
}

/// Whether this router originated `row` itself: a `network` or a
/// redistributed route. A route imported from the VPN table has the
/// same type and is another router's.
pub fn originated_here(row: &BgpRib) -> bool {
    row.typ == BgpRibType::Originated && !row.vrf_imported
}

/// The validation state an outbound policy of a neighbor reads for a
/// route it is about to be sent with `attr` (RFC 8893): the state of the
/// route's *effective* origin AS, the last AS of the AS_PATH as the
/// neighbor will receive it. `attr` is that attribute, after the egress
/// rewrite of the AS_PATH.
///
/// Only a neighbor whose egress can make the path end in another AS than
/// the stored one (`remove-private-as`, `as-override`, `local-as …
/// replace-as`: [`EgressAs::may_change_origin`]) has a state of its own,
/// and only where its policy has a `match rpki`. Everywhere else the
/// effective origin is the stored one, and so is the state (`stored`).
///
/// [`EgressAs::may_change_origin`]: super::route::EgressAs::may_change_origin
pub fn egress_validity(
    view: &RpkiView,
    eas: &super::route::EgressAs,
    policy: Option<&crate::policy::PolicyList>,
    prefix: IpNet,
    attr: &BgpAttr,
    stored: Validity,
) -> Validity {
    if !eas.may_change_origin() || !policy.is_some_and(|list| list.uses_rpki()) || !view.active() {
        return stored;
    }
    Validity {
        origin: view.state(prefix, attr),
        ..stored
    }
}

/// The routes of `table` this router originated whose origin validation
/// state is no longer what the VRPs say: those to a prefix inside one of
/// `within`, or all of them for `None`. Each is returned as it has to
/// be — the stored row, with the state of now — and the table is left
/// as it is: the caller puts the row back where a policy can tell, and
/// sets the state in place where none can.
///
/// These rows are in no Adj-RIB-In, so [`revalidate`] does not come by
/// them.
pub fn originated_restated<P: Covering + Prefix>(
    view: &RpkiView,
    table: &LocalRibTable<P>,
    within: Option<&[P]>,
) -> Vec<(P, BgpRib)> {
    let mut changed = Vec::new();
    let mut look = |prefix: P, rows: &Vec<BgpRib>| {
        for row in rows.iter().filter(|row| originated_here(row)) {
            let state = view.state(prefix.net(), &row.attr);
            if state != row.rpki.origin {
                let mut row = row.clone();
                row.rpki.origin = state;
                changed.push((prefix, row));
            }
        }
    };
    match within {
        None => {
            for (prefix, rows) in table.0.iter() {
                look(prefix, rows);
            }
        }
        Some(within) => {
            for q in within {
                for (prefix, rows) in table.0.children(q) {
                    look(prefix, rows);
                }
            }
        }
    }
    changed
}

/// Whether the AS_PATH of `attr` has one of `customers`, which are in
/// increasing order.
fn path_has(attr: &BgpAttr, customers: &[u32]) -> bool {
    attr.aspath.as_ref().is_some_and(|path| {
        path.segs
            .iter()
            .flat_map(|segment| segment.asn.iter())
            .any(|asn| customers.binary_search(asn).is_ok())
    })
}

/// Bring the ASPA state of the rows of the Adj-RIB-In of `neighbor` up
/// to date: those whose AS_PATH has one of `customers` (in increasing
/// order), or all of them for `None`. Returns each row whose state
/// changed, as it is now.
///
/// "An affected route is any route (Valid, Invalid, or Unknown) whose
/// AS_PATH contains that CAS" (aspa-verification §5.8): a path without
/// any of the changed customer ASes reads no record that changed, and
/// comes out as it did.
pub fn reverify<P: Copy + Ord>(
    view: &RpkiView,
    neighbor: AspaNeighbor,
    table: &mut AdjRibTable<In, P>,
    customers: Option<&[u32]>,
) -> Vec<(P, BgpRib)> {
    let mut changed = Vec::new();
    for (prefix, rows) in table.0.iter_mut() {
        for row in rows.iter_mut() {
            if customers.is_some_and(|customers| !path_has(&row.attr, customers)) {
                continue;
            }
            let state = view.aspa(Some(neighbor), &row.attr);
            if state != row.rpki.aspa {
                row.rpki.aspa = state;
                changed.push((*prefix, row.clone()));
            }
        }
    }
    changed
}

/// Set the states of the Loc-RIB rows of `prefix` that came from
/// neighbor `ident` under path-id `id`: the candidate, and the selected
/// row when it is that path. Nothing else of the rows changes, so the
/// selection stands. Returns whether a row was there.
pub(super) fn set_state<P: Prefix + Copy>(
    table: &mut LocalRibTable<P>,
    prefix: &P,
    ident: usize,
    id: u32,
    state: Validity,
) -> bool {
    let mut found = false;
    if let Some(cands) = table.0.get_mut(prefix) {
        for row in cands
            .iter_mut()
            .filter(|row| row.ident == ident && row.remote_id == id)
        {
            // A subscriber may filter on validation even when the source
            // does not. Its publication can be a non-selected candidate.
            if row.rpki != state {
                table.6.record(*prefix);
                row.rpki = state;
            }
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

    /// Whether the neighbor's inbound policy can tell one outcome of
    /// the AS_PATH verification from another.
    pub fn uses_aspa(&self) -> bool {
        self.policy_list
            .policy_list
            .as_ref()
            .is_some_and(|list| list.uses_aspa())
    }
}

impl BgpShard {
    /// The states of an IPv4 unicast Loc-RIB row, in place. The owning
    /// shard calls it for a state no policy looks at; main calls it at
    /// N>1 to keep its read replica of the table in step.
    pub fn set_rpki_v4(&mut self, prefix: Ipv4Net, ident: usize, id: u32, state: Validity) {
        set_state(&mut self.v4, &prefix, ident, id, state);
    }

    /// [`Self::set_rpki_v4`] for IPv6 unicast.
    pub fn set_rpki_v6(&mut self, prefix: Ipv6Net, ident: usize, id: u32, state: Validity) {
        set_state(&mut self.v6, &prefix, ident, id, state);
    }

    /// What follows from the rows of neighbor `ident` whose state
    /// changed: each is handed to main to be received again
    /// ([`ShardOut::RpkiReplayV4`]) when a policy can tell (`replay`),
    /// and has its states set on the Loc-RIB row here otherwise, of
    /// which main is told for its replica ([`ShardOut::RpkiStateV4`]).
    fn restated_v4(
        &mut self,
        ident: usize,
        changed: Vec<(Ipv4Net, BgpRib)>,
        replay: bool,
        outs: &mut Vec<ShardOut>,
    ) {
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

    /// [`ShardMsg::AspaReverifyV4`]: verify again the AS_PATH of this
    /// shard's IPv4 unicast Adj-RIB-In rows of `neighbors`, those with
    /// one of `customers` on it (all of them for `None`). A row that
    /// came out otherwise goes the way [`Self::rpki_revalidate_v4`]
    /// sends one whose origin state changed, with `match aspa` as the
    /// clause a policy tells by.
    pub(super) fn aspa_reverify_v4(
        &mut self,
        neighbors: &[(usize, AspaNeighbor)],
        customers: Option<&[u32]>,
        replay_all: bool,
    ) -> Vec<ShardOut> {
        let mut outs = Vec::new();
        for (ident, neighbor) in neighbors {
            let Some(adj_in) = self.adj_in.get_mut(ident) else {
                continue;
            };
            let changed = reverify(&self.rpki, *neighbor, &mut adj_in.v4, customers);
            if changed.is_empty() {
                continue;
            }
            let replay = replay_all
                || self
                    .in_policy
                    .get(ident)
                    .is_some_and(|policy| policy.uses_aspa());
            self.restated_v4(*ident, changed, replay, &mut outs);
        }
        outs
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
    ///
    /// A route this router originated is in the Loc-RIB alone, and its
    /// state has one reader, outbound policy. Where `replay_all` says
    /// one reads it, the route is originated again — the delta an
    /// origination answers with ([`ShardOut::BestPathV4`]), which main
    /// reduces into advertisements; otherwise its state is set in place
    /// as a received route's is.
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
            self.restated_v4(ident, changed, replay, &mut outs);
        }
        for (prefix, row) in originated_restated(&self.rpki, &self.v4, within) {
            if replay_all {
                outs.push(self.originated_delta_v4(prefix, row));
            } else if set_state(&mut self.v4, &prefix, row.ident, row.remote_id, row.rpki) {
                outs.push(ShardOut::RpkiStateV4 {
                    prefix,
                    ident: row.ident,
                    id: row.remote_id,
                    state: row.rpki,
                });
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
                .flat_map(|(p, rows)| {
                    rows.iter()
                        .map(|r| (p.to_string(), r.remote_id, r.rpki.origin))
                })
                .collect()
        };

        // A VRP for 192.0.2.0/24 from AS 65001, max-length 24. The row
        // of 198.51.100.0/24 is given a state it does not have, to show
        // that the walk does not reach it.
        set(&db, &[("192.0.2.0/24", 24, 65001)]);
        table.0.get_mut(&v4("198.51.100.0/24")).unwrap()[0]
            .rpki
            .origin = RpkiState::Valid;
        let changed = revalidate(&view, &mut table, Some(&[v4("192.0.2.0/24")]));
        assert_eq!(
            changed
                .iter()
                .map(|(p, r)| (p.to_string(), r.remote_id, r.rpki.origin))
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
        assert_eq!(changed[0].1.rpki.origin, RpkiState::NotFound);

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
                .map(|(p, r)| (p.to_string(), r.rpki.origin))
                .collect::<Vec<_>>(),
            [
                ("10.0.0.1/24".to_string(), RpkiState::Valid),
                ("10.0.3.0/24".to_string(), RpkiState::Valid),
                ("10.0.255.255/24".to_string(), RpkiState::Valid),
                ("10.0.255.255/32".to_string(), RpkiState::Invalid),
            ]
        );
    }

    /// Make `records` (customer AS, its provider ASes) the configured
    /// ASPA records of `db`, as the RPKI task does at the end of a
    /// commit.
    /// The walk of the routes this router originated takes those and
    /// no other: a route imported from the VPN table has the type of an
    /// originated one and is another router's, and a received one has
    /// its Adj-RIB-In row to be found by. What it returns is the row
    /// with the state of now; the table is as it was.
    #[test]
    fn the_walk_of_originated_routes_takes_those_alone() {
        use super::super::route::ORIGINATED_PEER;
        let own = |id: u32| {
            let mut rib = BgpRib::new(
                ORIGINATED_PEER,
                Ipv4Addr::UNSPECIFIED,
                BgpRibType::Originated,
                id,
                32768,
                &BgpAttr::new(),
                None,
                None,
                false,
            );
            rib.nexthop_reachable = true;
            rib
        };
        let mut table = LocalRibTable::<Ipv4Net>::default();
        table.update(v4("192.0.2.0/24"), own(0));
        table.update(v4("192.0.2.0/24"), own(2));
        table.update(v4("192.0.2.128/25"), own(0));
        table.update(v4("198.51.100.0/24"), own(0));
        let mut imported = own(7);
        imported.vrf_imported = true;
        table.update(v4("192.0.2.0/24"), imported);
        // A received route with an empty AS_PATH, as an iBGP neighbor
        // sends one: the same origin, and not this walk's to look at.
        let mut received = row(3, 0, "");
        received.typ = BgpRibType::IBGP;
        table.update(v4("192.0.2.0/24"), received);

        let (db, view) = view(&[("192.0.2.0/24", 24, 65000), ("198.51.100.0/24", 24, 65009)]);
        let found = |table: &LocalRibTable<Ipv4Net>, within: Option<&[Ipv4Net]>| {
            let mut found: Vec<(String, u32, RpkiState)> =
                originated_restated(&view, table, within)
                    .into_iter()
                    .map(|(prefix, row)| {
                        assert!(originated_here(&row));
                        (prefix.to_string(), row.remote_id, row.rpki.origin)
                    })
                    .collect();
            found.sort_by(|a, b| (&a.0, a.1).cmp(&(&b.0, b.1)));
            found
        };
        let all = [
            ("192.0.2.0/24".to_string(), 0, RpkiState::Valid),
            ("192.0.2.0/24".to_string(), 2, RpkiState::Valid),
            // Longer than the VRP's max-length.
            ("192.0.2.128/25".to_string(), 0, RpkiState::Invalid),
            ("198.51.100.0/24".to_string(), 0, RpkiState::Invalid),
        ];
        assert_eq!(found(&table, None), all);
        assert_eq!(found(&table, Some(&[v4("192.0.2.0/24")])), all[..3]);
        assert_eq!(found(&table, Some(&[v4("192.0.2.128/25")])), all[2..3]);
        assert_eq!(found(&table, Some(&[v4("198.51.0.0/16")])), all[3..]);
        assert_eq!(found(&table, Some(&[v4("203.0.113.0/24")])), []);
        assert_eq!(found(&table, Some(&[])), []);
        // Nothing was written.
        for (_, rows) in table.0.iter() {
            for row in rows {
                assert_eq!(row.rpki.origin, RpkiState::NotFound);
            }
        }

        // A row that has the state the VRPs give it is not returned.
        for (prefix, row) in originated_restated(&view, &table, None) {
            set_state(&mut table, &prefix, row.ident, row.remote_id, row.rpki);
        }
        assert_eq!(found(&table, None), []);
        set(&db, &[]);
        assert_eq!(found(&table, None).len(), 4);
    }

    fn set_aspas(db: &RpkiDb, records: &[(u32, &[u32])]) {
        let mut table = db.aspa_write();
        let old: Vec<u32> = table.held_by(SOURCE_STATIC).collect();
        for customer in old {
            table.remove(customer, SOURCE_STATIC);
        }
        for (customer, providers) in records {
            table.set(*customer, SOURCE_STATIC, providers);
        }
        drop(table);
        db.set_aspa_static(!records.is_empty());
    }

    /// The neighbor 65002 as a customer of this router: its routes are
    /// read by the upstream procedure.
    fn customer() -> AspaNeighbor {
        AspaNeighbor::new(65002, bgp_packet::BgpRole::Provider)
    }

    /// The ASPA outcome of every row, by prefix and path-id.
    fn outcomes(table: &AdjRibTable<In>) -> Vec<(String, u32, AspaState)> {
        table
            .0
            .iter()
            .flat_map(|(p, rows)| {
                rows.iter()
                    .map(|r| (p.to_string(), r.remote_id, r.rpki.aspa))
            })
            .collect()
    }

    #[test]
    fn a_view_without_a_database_verifies_nothing() {
        let view = RpkiView::default();
        assert!(!view.aspa_active());
        assert_eq!(
            view.aspa(Some(customer()), &attr("65002 65001")),
            AspaState::Unverified
        );
    }

    /// The outcome is what the records make of the path for that
    /// neighbor — and unverified while nothing feeds the ASPA table, or
    /// when there is no neighbor to verify for. The VRPs are another
    /// table.
    #[test]
    fn the_outcome_follows_the_records_and_the_neighbor() {
        let (db, view) = view(&[("192.0.2.0/24", 24, 65001)]);
        assert!(view.active());
        assert!(!view.aspa_active());
        let path = attr("65002 65001");
        assert_eq!(view.aspa(Some(customer()), &path), AspaState::Unverified);

        set_aspas(&db, &[(65001, &[65002])]);
        assert!(view.aspa_active());
        assert_eq!(view.aspa(Some(customer()), &path), AspaState::Valid);
        assert_eq!(
            view.aspa(Some(customer()), &attr("65002 65003 65001")),
            AspaState::Invalid
        );
        assert_eq!(
            view.aspa(Some(customer()), &attr("65002 65009")),
            AspaState::Unknown
        );
        // A route of an eBGP neighbor has an AS_PATH.
        assert_eq!(
            view.aspa(Some(customer()), &BgpAttr::default()),
            AspaState::Invalid
        );
        assert_eq!(view.aspa(None, &path), AspaState::Unverified);
        // The same path from a provider is read the other way: 65002
        // above 65003 is a hop down, which nothing forbids.
        let provider = AspaNeighbor::new(65002, bgp_packet::BgpRole::Customer);
        assert_eq!(
            view.aspa(Some(provider), &attr("65002 65003 65001")),
            AspaState::Unknown
        );

        // A clone reads the same database.
        let clone = view.clone();
        set_aspas(&db, &[(65001, &[65003])]);
        assert_eq!(clone.aspa(Some(customer()), &path), AspaState::Invalid);

        set_aspas(&db, &[]);
        assert!(!view.aspa_active());
        assert_eq!(view.aspa(Some(customer()), &path), AspaState::Unverified);
    }

    /// The state of the route as sent is looked up only toward a
    /// neighbor whose egress can change the origin, whose outbound
    /// policy reads a state, and while the instance has `rpki`. Every
    /// other one is given the stored validity, as it is.
    #[test]
    fn the_state_as_sent_is_looked_up_only_where_it_can_differ() {
        use crate::policy::{PolicyAction, PolicyList};
        use crate::rpki::AspaState;
        let (_db, view) = view(&[("192.0.2.0/24", 24, 65100)]);
        let prefix: IpNet = "192.0.2.0/24".parse().unwrap();
        let sent = attr("65100");
        let stored = Validity {
            origin: RpkiState::Invalid,
            aspa: AspaState::Invalid,
            signalled: None,
        };
        let changing = super::super::route::EgressAs {
            is_ebgp: true,
            local_as: 65000,
            remote_as: 65004,
            as_override: false,
            remove_private_as: None,
            local_as_substitute: Some(65100),
            local_as_replace: true,
            otc_local_role: None,
            route_server_client: false,
        };
        let mut reading = PolicyList::default();
        reading.entry(10).match_rpki = Some(RpkiState::Invalid);
        reading.entry(10).action = PolicyAction::Deny;
        let mut other = PolicyList::default();
        other.entry(10).action = PolicyAction::Permit;

        let got = egress_validity(&view, &changing, Some(&reading), prefix, &sent, stored);
        assert_eq!(got.origin, RpkiState::Valid);
        assert_eq!(got.aspa, AspaState::Invalid, "ASPA is not looked at again");

        let plain = super::super::route::EgressAs {
            local_as_substitute: None,
            local_as_replace: false,
            ..changing
        };
        let none = RpkiView::default();
        for (what, view, eas, policy) in [
            ("no knob", &view, &plain, Some(&reading)),
            ("no match rpki", &view, &changing, Some(&other)),
            ("no policy", &view, &changing, None),
            ("no rpki", &none, &changing, Some(&reading)),
        ] {
            let got = egress_validity(view, eas, policy, prefix, &sent, stored);
            assert_eq!(got.origin, RpkiState::Invalid, "{what}");
        }
    }

    /// Every peer of an instance reads the instance's view: one in the
    /// map when the instance is attached, and one put in after.
    #[test]
    fn every_peer_of_a_map_has_the_instances_view() {
        let (_db, view) = view(&[("192.0.2.0/24", 24, 65000)]);
        let mut peers = super::super::peer_map::PeerMap::new();
        let before: std::net::IpAddr = "10.0.0.2".parse().unwrap();
        peers.insert(before, peer(65002, None));
        assert!(!peers.get(&before).unwrap().rpki.active());
        peers.rpki_attach(view);
        let after: std::net::IpAddr = "10.0.0.3".parse().unwrap();
        peers.insert(after, peer(65003, None));
        for addr in [before, after] {
            assert!(peers.get(&addr).unwrap().rpki.active(), "{addr}");
        }
    }

    fn peer(remote_as: u32, role: Option<bgp_packet::BgpRole>) -> Peer {
        let (tx, _rx) = tokio::sync::mpsc::channel(1);
        let mut peer = Peer::new(
            0,
            65000,
            Ipv4Addr::new(10, 0, 0, 9),
            remote_as,
            "10.0.0.2".parse().unwrap(),
            None,
            tx,
            crate::context::ProtoContext::default_table_no_rib(),
        );
        peer.peer_type = if remote_as == 65000 {
            super::super::peer::PeerType::IBGP
        } else {
            super::super::peer::PeerType::EBGP
        };
        peer.config.otc_local_role = role.map(|role| super::super::peer::OtcLocalRole {
            role,
            strict: false,
        });
        peer
    }

    /// A neighbor's routes are verified when it is an eBGP neighbor and
    /// `otc-local-role` says what this router is to it; it is then
    /// known by its AS and that role.
    #[tokio::test]
    async fn only_an_ebgp_neighbor_with_a_role_is_verified_for() {
        use bgp_packet::BgpRole;
        assert_eq!(aspa_neighbor(&peer(65002, None)), None);
        for role in [
            BgpRole::Provider,
            BgpRole::Peer,
            BgpRole::RouteServer,
            BgpRole::RouteServerClient,
            BgpRole::Customer,
        ] {
            assert_eq!(
                aspa_neighbor(&peer(65002, Some(role))),
                Some(AspaNeighbor::new(65002, role)),
                "{role:?}"
            );
            assert_eq!(aspa_neighbor(&peer(65000, Some(role))), None, "iBGP");
        }
        // `local-as`: the neighbor is known with the AS this router
        // puts in front of its paths, while that AS is the one the
        // session presents.
        let mut migrating = peer(65002, Some(BgpRole::Provider));
        migrating.config.local_as = Some(super::super::peer::LocalAs {
            as_number: 64510,
            no_prepend: false,
            replace_as: false,
            dual_as: true,
        });
        assert_eq!(
            aspa_neighbor(&migrating),
            Some(AspaNeighbor::new(65002, BgpRole::Provider).prepending(Some(64510)))
        );
        migrating.local_as_dual_fallback = true;
        assert_eq!(
            aspa_neighbor(&migrating),
            Some(AspaNeighbor::new(65002, BgpRole::Provider))
        );
        // Two roles that are read the same way are not two neighbors
        // that are read the same way when their ASes differ.
        assert_ne!(
            aspa_neighbor(&peer(65002, Some(BgpRole::Peer))),
            aspa_neighbor(&peer(65003, Some(BgpRole::Peer)))
        );
        assert_ne!(
            aspa_neighbor(&peer(65002, Some(BgpRole::Provider))),
            aspa_neighbor(&peer(65002, Some(BgpRole::Customer)))
        );
    }

    #[test]
    fn a_changed_customer_is_looked_for_in_every_segment_of_the_path() {
        assert!(path_has(&attr("65002 65001"), &[65001]));
        assert!(path_has(&attr("65002 65001"), &[65002]));
        assert!(path_has(&attr("65002 65003 65001"), &[65003]));
        assert!(path_has(&attr("65002 65001"), &[1, 65002, 70000]));
        assert!(!path_has(&attr("65002 65001"), &[65000, 65003]));
        assert!(path_has(&attr("65002 {65005 65006}"), &[65006]));
        assert!(!path_has(&attr("65002 65001"), &[]));
        assert!(!path_has(&attr(""), &[65001]));
        assert!(!path_has(&BgpAttr::default(), &[65001]));
    }

    /// Only the rows with a changed customer AS on their path are
    /// verified again, each path of a prefix by itself, and only a row
    /// whose outcome changed is returned. The origin validation state
    /// beside it is left alone.
    #[test]
    fn reverify_changes_the_rows_with_a_changed_customer_on_their_path() {
        use AspaState::{Invalid, Unknown, Unverified, Valid};
        let (db, view) = view(&[]);
        set_aspas(&db, &[(65099, &[65098])]);
        let mut table: AdjRibTable<In> = AdjRibTable::new();
        table.add(v4("192.0.2.0/24"), row(1, 1, "65002 65001"));
        table.add(v4("192.0.2.0/24"), row(1, 2, "65002 65011"));
        table.add(v4("198.51.100.0/24"), row(1, 0, "65002 65003 65001"));
        table.add(v4("203.0.113.0/24"), row(1, 0, "65002 65021"));
        for rows in table.0.values_mut() {
            for row in rows {
                assert_eq!(row.rpki.aspa, Unverified);
                row.rpki.origin = RpkiState::Invalid;
            }
        }

        // Every row, for `None`: nothing attests or denies a hop.
        let changed = reverify(&view, customer(), &mut table, None);
        assert_eq!(changed.len(), 4);
        assert!(changed.iter().all(|(_, row)| row.rpki.aspa == Unknown));
        assert!(outcomes(&table).iter().all(|o| o.2 == Unknown));

        // 65001 and 65011 each name 65002. The walk is told of 65001.
        set_aspas(
            &db,
            &[(65001, &[65002]), (65011, &[65002]), (65099, &[65098])],
        );
        let changed = reverify(&view, customer(), &mut table, Some(&[65001]));
        assert_eq!(
            changed
                .iter()
                .map(|(p, r)| (p.to_string(), r.remote_id, r.rpki.aspa))
                .collect::<Vec<_>>(),
            [
                ("192.0.2.0/24".to_string(), 1, Valid),
                // 65001 names 65002, and the path went to 65003.
                ("198.51.100.0/24".to_string(), 0, Invalid),
            ]
        );
        assert_eq!(
            outcomes(&table),
            [
                ("192.0.2.0/24".to_string(), 1, Valid),
                // Not on the list: as it was, though no longer right.
                ("192.0.2.0/24".to_string(), 2, Unknown),
                ("198.51.100.0/24".to_string(), 0, Invalid),
                ("203.0.113.0/24".to_string(), 0, Unknown),
            ]
        );

        // A list of several, in order. 65021 is on a path, and the row
        // comes out as it did: looked at, not returned.
        let changed = reverify(&view, customer(), &mut table, Some(&[65011, 65021]));
        assert_eq!(changed.len(), 1);
        assert_eq!(changed[0].0, v4("192.0.2.0/24"));
        assert_eq!(changed[0].1.remote_id, 2);
        assert_eq!(changed[0].1.rpki.aspa, Valid);

        // Nothing changed since: nothing is returned.
        assert!(reverify(&view, customer(), &mut table, None).is_empty());

        // The neighbor is part of the question: as a provider's, the
        // path through 65003 is no leak.
        let provider = AspaNeighbor::new(65002, bgp_packet::BgpRole::Customer);
        let changed = reverify(&view, provider, &mut table, None);
        assert_eq!(
            changed
                .iter()
                .map(|(p, r)| (p.to_string(), r.rpki.aspa))
                .collect::<Vec<_>>(),
            [
                ("198.51.100.0/24".to_string(), Unknown),
                // Two ASes make no valley, whatever is attested.
                ("203.0.113.0/24".to_string(), Valid),
            ]
        );

        // The verification goes out of use: every row is unverified.
        set_aspas(&db, &[]);
        let changed = reverify(&view, customer(), &mut table, None);
        assert_eq!(changed.len(), 4);
        assert!(outcomes(&table).iter().all(|o| o.2 == Unverified));
        for rows in table.0.values() {
            for row in rows {
                assert_eq!(row.rpki.origin, RpkiState::Invalid);
            }
        }
    }

    /// RFC 8097 §2: the community's state, the greatest of several; a
    /// value the RFC does not define is not a state, and nothing is
    /// said without the community.
    #[test]
    fn signalled_state_reads_the_community() {
        use bgp_packet::ExtCommunityValue;
        let attr = |values: &[u8]| BgpAttr {
            ecom: Some(
                values
                    .iter()
                    .map(|v| ExtCommunityValue::origin_validation_state(*v))
                    .collect(),
            ),
            ..Default::default()
        };
        assert_eq!(signalled_state(&BgpAttr::default()), None);
        assert_eq!(signalled_state(&attr(&[])), None);
        assert_eq!(signalled_state(&attr(&[0])), Some(RpkiState::Valid));
        assert_eq!(signalled_state(&attr(&[1])), Some(RpkiState::NotFound));
        assert_eq!(signalled_state(&attr(&[2])), Some(RpkiState::Invalid));
        assert_eq!(signalled_state(&attr(&[2, 0, 1])), Some(RpkiState::Invalid));
        assert_eq!(signalled_state(&attr(&[0, 1])), Some(RpkiState::NotFound));
        assert_eq!(signalled_state(&attr(&[7])), None);
        assert_eq!(signalled_state(&attr(&[2, 7])), Some(RpkiState::Invalid));
    }
}
