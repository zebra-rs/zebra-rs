//! Verification of an AS_PATH against the ASPA records
//! (draft-ietf-sidrops-aspa-verification §5).
//!
//! A route's AS_PATH, with consecutive duplicates removed, is AS(N) the
//! neighbor … AS(1) the origin. A route that has not been leaked goes up
//! from its origin, customer to provider, and then down to the router
//! that looks at it: an up-ramp from AS(1) and a down-ramp from AS(N),
//! with one hop between their tops at most. The ASPA records say, for a
//! pair of ASes, whether the second is a provider of the first, is not,
//! or that the first has made no statement; they bound the length of
//! each ramp from above and from below, and the two bounds give the
//! three outcomes.
//!
//! Which ramps a path may have depends on who sent it. A route from a
//! customer, a lateral peer, or over a route server has come up all the
//! way and may have no down-ramp ([`Procedure::Upstream`]); a route from
//! a provider may have both ([`Procedure::Downstream`]).
//!
//! This is a pure function of the table, the neighbor and the path. What
//! is done with the outcome is policy's (`match aspa`).

use bgp_packet::{AS_SEQ, As4Path, BgpRole};
use smallvec::SmallVec;

use super::aspa::AspaTable;
use super::table::RpkiState;

/// What the verification of a route's AS_PATH came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum AspaState {
    /// The path has the shape its direction allows, and every hop of it
    /// is attested.
    Valid,
    /// Nothing says that the path is wrong, and an AS on it has no
    /// record to say that it is right.
    Unknown,
    /// The records say that the path went where it should not have, or
    /// the path is not one an eBGP neighbor sends.
    Invalid,
    /// The procedures were not applied to the route: it was not received
    /// on an eBGP session whose `otc-local-role` says who the neighbor
    /// is, it is of another address family than IPv4 or IPv6 unicast, or
    /// nothing is configured to feed the ASPA table. No `match aspa`
    /// clause holds for it.
    #[default]
    Unverified,
}

impl AspaState {
    /// The spelling used in configuration, show output and JSON.
    pub fn as_str(self) -> &'static str {
        match self {
            AspaState::Valid => "valid",
            AspaState::Unknown => "unknown",
            AspaState::Invalid => "invalid",
            AspaState::Unverified => "unverified",
        }
    }

    /// The outcome [`as_str`](Self::as_str) spells `keyword`: one of the
    /// three a verification can come to. `unverified` is no outcome and
    /// no keyword.
    pub fn from_keyword(keyword: &str) -> Option<Self> {
        [AspaState::Valid, AspaState::Unknown, AspaState::Invalid]
            .into_iter()
            .find(|state| state.as_str() == keyword)
    }
}

impl std::fmt::Display for AspaState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What the RPKI says of a route: the state of its origin against the
/// VRPs (RFC 6811) and the outcome of the verification of its AS_PATH
/// against the ASPA records. The value a route nothing was looked up
/// for has is the default: not-found, unverified.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Validity {
    pub origin: RpkiState,
    pub aspa: AspaState,
    /// The state the RFC 8097 community of a route said, when the
    /// neighbor that sent it has `rpki accept-state-community`. It is
    /// the route's `origin` while this router has no VRPs of its own
    /// (`bgp::rpki::received_origin`).
    pub signalled: Option<RpkiState>,
}

/// The procedure a neighbor's routes are verified with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Procedure {
    /// §5.5: the path may have an up-ramp only. For a route from a
    /// customer, from a lateral peer, and for one a route server
    /// receives from a client.
    Upstream,
    /// §5.5 for a route a client receives from a route server: as
    /// [`Self::Upstream`], and the first AS of the path need not be the
    /// neighbor's, since a route server does not put its own there
    /// (RFC 7947 §2.2.2.1).
    UpstreamFromRouteServer,
    /// §5.6: the path may have an up-ramp and a down-ramp. For a route
    /// from a provider.
    Downstream,
}

impl Procedure {
    /// The procedure for the routes of a neighbor toward which this
    /// router has `local` as its role (RFC 9234; §6.3 recommends the
    /// role for this choice).
    pub fn of(local: BgpRole) -> Self {
        match local {
            // The neighbor is a customer, a peer, a client of this
            // route server.
            BgpRole::Provider | BgpRole::Peer | BgpRole::RouteServer => Procedure::Upstream,
            // The neighbor is a route server.
            BgpRole::RouteServerClient => Procedure::UpstreamFromRouteServer,
            // The neighbor is a provider.
            BgpRole::Customer => Procedure::Downstream,
        }
    }
}

/// A neighbor whose routes are verified: its AS, and the procedure its
/// relationship calls for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AspaNeighbor {
    pub asn: u32,
    pub procedure: Procedure,
    /// The AS this router presents to the neighbor in the place of its
    /// own (`local-as`, RFC 7705), if it does. A route of the neighbor
    /// is stored with that AS in front of its AS_PATH unless
    /// `no-prepend` was set when it came; it is this router's addition
    /// and no part of the path the neighbor sent.
    pub prepended: Option<u32>,
}

impl AspaNeighbor {
    /// The neighbor in AS `asn` toward which this router has the role
    /// `local`.
    pub fn new(asn: u32, local: BgpRole) -> Self {
        Self {
            asn,
            procedure: Procedure::of(local),
            prepended: None,
        }
    }

    /// The same neighbor, to which this router presents `local_as` in
    /// the place of its own AS.
    pub fn prepending(self, local_as: Option<u32>) -> Self {
        Self {
            prepended: local_as,
            ..self
        }
    }
}

/// §5.3: what the records say of `provider` as a provider of
/// `customer`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hop {
    /// "Provider+": the customer's record names it.
    Provider,
    /// "Not Provider+": the customer has a record, without it.
    NotProvider,
    /// "No Attestation": the customer has no record.
    NoAttestation,
}

fn authorized(table: &AspaTable, customer: u32, provider: u32) -> Hop {
    match table.get(customer) {
        None => Hop::NoAttestation,
        // AS 0 in a record says that the customer has no provider: it
        // names none, not an AS 0 on a path.
        Some(record) if provider != 0 && record.providers.binary_search(&provider).is_ok() => {
            Hop::Provider
        }
        Some(_) => Hop::NotProvider,
    }
}

/// §5.4: the bounds on the length of the ramp that starts at the first
/// of `n` ASes, `at(0)`, and goes on through `at(1)` … `at(n - 1)`: the
/// most ASes it can have and the fewest.
///
/// The ramp ends before the first hop that is not from a customer to a
/// provider. A hop the records call "Not Provider+" ends it for sure, so
/// the first such hop bounds it from above; one with "No Attestation"
/// may end it, so the first hop that is either bounds it from below.
/// With no such hop the whole path is the ramp.
fn ramp(table: &AspaTable, n: usize, at: impl Fn(usize) -> u32) -> (usize, usize) {
    let (mut most, mut fewest) = (n, n);
    for hop in 0..n.saturating_sub(1) {
        match authorized(table, at(hop), at(hop + 1)) {
            Hop::Provider => {}
            Hop::NoAttestation => fewest = fewest.min(hop + 1),
            Hop::NotProvider => {
                fewest = fewest.min(hop + 1);
                most = hop + 1;
                break;
            }
        }
    }
    (most, fewest)
}

/// The ASes of `path` as they are on the wire, the neighbor's first and
/// the origin last, without consecutive duplicates: the
/// COMPRESSED_AS_PATH of §5.2. `None` for a path with a segment that is
/// not an AS_SEQUENCE.
fn compressed(path: &As4Path) -> Option<SmallVec<[u32; 16]>> {
    let mut ases: SmallVec<[u32; 16]> = SmallVec::new();
    for segment in &path.segs {
        if segment.typ != AS_SEQ {
            return None;
        }
        for asn in &segment.asn {
            if ases.last() != Some(asn) {
                ases.push(*asn);
            }
        }
    }
    Some(ases)
}

/// Verify `path`, the AS_PATH of a route received from `neighbor`,
/// against `table` (§5.5, §5.6).
///
/// Invalid without a look at the table: no path or an empty one; a path
/// whose first AS is not the neighbor's, unless the neighbor is a route
/// server; a path with an AS_SET. The last holds for an
/// AS_CONFED_SEQUENCE and an AS_CONFED_SET as well: an eBGP neighbor
/// outside a confederation does not send one (RFC 5065 §5), and the
/// procedures have no AS to read from it.
///
/// `path` is the path as the route is stored. With `local-as` on the
/// neighbor that is the path it sent with this router's substitute AS
/// in front ([`AspaNeighbor::prepended`]): the procedures are for the
/// path the neighbor sent, so that AS is taken off first. A path
/// without it in front, received under `no-prepend`, is read as it is.
pub fn verify(table: &AspaTable, neighbor: AspaNeighbor, path: Option<&As4Path>) -> AspaState {
    let Some(mut ases) = path.and_then(compressed) else {
        return AspaState::Invalid;
    };
    if neighbor.prepended.is_some() && ases.first().copied() == neighbor.prepended {
        ases.remove(0);
    }
    let n = ases.len();
    if n == 0 {
        return AspaState::Invalid;
    }
    if neighbor.procedure != Procedure::UpstreamFromRouteServer && ases[0] != neighbor.asn {
        return AspaState::Invalid;
    }
    // From the origin, the last AS on the wire.
    let (most_up, fewest_up) = ramp(table, n, |i| ases[n - 1 - i]);
    let (most_down, fewest_down) = match neighbor.procedure {
        // "max_down_ramp and min_down_ramp are set to 0" (§5.5).
        Procedure::Upstream | Procedure::UpstreamFromRouteServer => (0, 0),
        // From the neighbor, the first AS on the wire.
        Procedure::Downstream => ramp(table, n, |i| ases[i]),
    };
    if most_up + most_down < n {
        AspaState::Invalid
    } else if fewest_up + fewest_down < n {
        AspaState::Unknown
    } else {
        AspaState::Valid
    }
}

#[cfg(test)]
mod tests {
    use super::super::table::Sources;
    use super::*;

    const CACHE: Sources = 1;

    /// A table with the records `records`: (customer AS, its providers).
    fn table(records: &[(u32, &[u32])]) -> AspaTable {
        let mut table = AspaTable::default();
        for (customer, providers) in records {
            table.set(*customer, CACHE, providers);
        }
        table
    }

    fn path(s: &str) -> As4Path {
        s.parse().unwrap()
    }

    fn from(asn: u32, local: BgpRole) -> AspaNeighbor {
        AspaNeighbor::new(asn, local)
    }

    fn check(table: &AspaTable, neighbor: AspaNeighbor, s: &str) -> AspaState {
        verify(table, neighbor, Some(&path(s)))
    }

    use AspaState::{Invalid, Unknown, Valid};

    #[test]
    fn the_keywords_are_the_three_outcomes() {
        for state in [Valid, Unknown, Invalid] {
            assert_eq!(AspaState::from_keyword(state.as_str()), Some(state));
        }
        assert_eq!(AspaState::from_keyword("unverified"), None);
        assert_eq!(AspaState::from_keyword("not-found"), None);
        assert_eq!(AspaState::Unverified.to_string(), "unverified");
        assert_eq!(AspaState::Unknown.to_string(), "unknown");
        assert_eq!(AspaState::default(), AspaState::Unverified);
        assert_eq!(
            Validity::default(),
            Validity {
                origin: RpkiState::NotFound,
                aspa: AspaState::Unverified,
                signalled: None,
            }
        );
    }

    /// §5.5 and §6.3: who the neighbor is decides the procedure.
    #[test]
    fn the_role_toward_the_neighbor_chooses_the_procedure() {
        assert_eq!(Procedure::of(BgpRole::Provider), Procedure::Upstream);
        assert_eq!(Procedure::of(BgpRole::Peer), Procedure::Upstream);
        assert_eq!(Procedure::of(BgpRole::RouteServer), Procedure::Upstream);
        assert_eq!(
            Procedure::of(BgpRole::RouteServerClient),
            Procedure::UpstreamFromRouteServer
        );
        assert_eq!(Procedure::of(BgpRole::Customer), Procedure::Downstream);
        assert_eq!(
            AspaNeighbor::new(64500, BgpRole::Customer),
            AspaNeighbor {
                asn: 64500,
                procedure: Procedure::Downstream,
                prepended: None,
            }
        );
    }

    /// §5.3, on one hop: a route from a customer that originated it and
    /// was sent on by its provider, the neighbor.
    #[test]
    fn a_hop_is_attested_denied_or_not_spoken_of() {
        let customer = from(64501, BgpRole::Provider);
        // 64502 names 64501 as a provider.
        let t = table(&[(64502, &[64501, 64509])]);
        assert_eq!(check(&t, customer, "64501 64502"), Valid);
        // It has a record, and 64501 is not in it.
        let t = table(&[(64502, &[64509])]);
        assert_eq!(check(&t, customer, "64501 64502"), Invalid);
        // It has none.
        let t = table(&[(64503, &[64501])]);
        assert_eq!(check(&t, customer, "64501 64502"), Unknown);
        // A record of AS 0 says that it has no provider at all.
        let t = table(&[(64502, &[0])]);
        assert_eq!(check(&t, customer, "64501 64502"), Invalid);
    }

    /// AS 0 in a record names no provider: not the AS 0 of a path
    /// either, which no AS has (RFC 7607).
    #[test]
    fn as_zero_on_a_path_is_nobodys_provider() {
        let t = table(&[(64502, &[0])]);
        assert_eq!(check(&t, from(0, BgpRole::Provider), "0 64502"), Invalid);
        assert_eq!(authorized(&t, 64502, 0), Hop::NotProvider);
        assert_eq!(authorized(&t, 64503, 0), Hop::NoAttestation);
    }

    /// What needs no record to be Invalid (§5.5 and §5.6, steps 1 to 3).
    #[test]
    fn a_path_no_neighbor_sends_is_invalid() {
        let t = table(&[]);
        for local in [
            BgpRole::Provider,
            BgpRole::Peer,
            BgpRole::RouteServer,
            BgpRole::RouteServerClient,
            BgpRole::Customer,
        ] {
            let neighbor = from(64501, local);
            // No AS_PATH, and one with no AS.
            assert_eq!(verify(&t, neighbor, None), Invalid, "{local:?}");
            assert_eq!(check(&t, neighbor, ""), Invalid, "{local:?}");
            // An AS_SET, wherever it is.
            assert_eq!(check(&t, neighbor, "64501 {64502}"), Invalid, "{local:?}");
            assert_eq!(check(&t, neighbor, "{64501} 64502"), Invalid, "{local:?}");
            assert_eq!(
                check(&t, neighbor, "64501 {64502 64503} 64504"),
                Invalid,
                "{local:?}"
            );
            // Segments of a confederation.
            assert_eq!(check(&t, neighbor, "(64501) 64502"), Invalid, "{local:?}");
            assert_eq!(check(&t, neighbor, "64501 [64502]"), Invalid, "{local:?}");
            // The neighbor's own AS alone is a path it sends: nothing
            // to attest.
            assert_eq!(check(&t, neighbor, "64501"), Valid, "{local:?}");
            assert_eq!(check(&t, neighbor, "64501 64501 64501"), Valid, "{local:?}");
        }
    }

    /// Step 2: the first AS is the neighbor's, except from a route
    /// server.
    #[test]
    fn the_first_as_is_the_neighbors_unless_it_is_a_route_server() {
        let t = table(&[(64502, &[64503])]);
        for local in [
            BgpRole::Provider,
            BgpRole::Peer,
            BgpRole::RouteServer,
            BgpRole::Customer,
        ] {
            assert_eq!(
                check(&t, from(64501, local), "64503 64502"),
                Invalid,
                "{local:?}"
            );
            assert_eq!(
                check(&t, from(64503, local), "64503 64502"),
                Valid,
                "{local:?}"
            );
        }
        // A route server (AS 64501) hands on the route of its client
        // 64503 without its own AS.
        let server = from(64501, BgpRole::RouteServerClient);
        assert_eq!(check(&t, server, "64503 64502"), Valid);
        // The rest of the procedure is the upstream one.
        let t = table(&[(64502, &[64509])]);
        assert_eq!(check(&t, server, "64503 64502"), Invalid);
    }

    /// `local-as`: the AS this router put in front of the path when the
    /// route came in is not the neighbor's doing. The path is verified
    /// from the AS after it, as the neighbor sent it.
    #[test]
    fn the_as_this_router_put_in_front_is_no_part_of_the_path() {
        let t = table(&[(64502, &[64503])]);
        for local in [
            BgpRole::Provider,
            BgpRole::Peer,
            BgpRole::RouteServer,
            BgpRole::Customer,
        ] {
            let plain = from(64503, local);
            let migrating = plain.prepending(Some(64510));
            // As the route is stored: 64510 is this router's.
            assert_eq!(
                check(&t, migrating, "64510 64503 64502"),
                Valid,
                "{local:?}"
            );
            // A neighbor this router presents its own AS to did not
            // get that from it.
            assert_eq!(check(&t, plain, "64510 64503 64502"), Invalid, "{local:?}");
            assert_eq!(plain.prepending(None), plain);
            // Received under `no-prepend`: nothing is in front, and
            // nothing is taken off.
            assert_eq!(check(&t, migrating, "64503 64502"), Valid, "{local:?}");
            // Another AS in front is the neighbor's path, and not one
            // a neighbor in AS 64503 sends.
            assert_eq!(
                check(&t, migrating, "64511 64503 64502"),
                Invalid,
                "{local:?}"
            );
            // The neighbor sent no path at all.
            assert_eq!(check(&t, migrating, "64510"), Invalid, "{local:?}");
        }
        // What is left is verified like any path: the hop 64502 → 64503
        // is one the record of 64502 rules out.
        let denied = table(&[(64502, &[64509])]);
        let customer = from(64503, BgpRole::Provider).prepending(Some(64510));
        assert_eq!(check(&denied, customer, "64510 64503 64502"), Invalid);
        // A route server does not put its own AS on the path: with the
        // AS in front counted, 64503 → 64510 would be a hop, and one
        // nothing attests.
        let server = from(64501, BgpRole::RouteServerClient).prepending(Some(64510));
        assert_eq!(check(&t, server, "64510 64503 64502"), Valid);
        assert_eq!(
            check(
                &t,
                from(64501, BgpRole::RouteServerClient),
                "64510 64503 64502"
            ),
            Unknown
        );
    }

    /// §5.2: prepending does not change a path's shape.
    #[test]
    fn consecutive_duplicates_count_once() {
        let t = table(&[(64502, &[64501]), (64503, &[64502])]);
        let customer = from(64501, BgpRole::Provider);
        assert_eq!(check(&t, customer, "64501 64502 64503"), Valid);
        assert_eq!(
            check(&t, customer, "64501 64501 64502 64502 64502 64503 64503"),
            Valid
        );
        // Two AS_SEQUENCE segments are one sequence.
        let mut split = path("64501 64502");
        split.segs.push_back(bgp_packet::As4Segment {
            typ: AS_SEQ,
            asn: vec![64502, 64503],
        });
        assert_eq!(verify(&t, customer, Some(&split)), Valid);
        // An AS that comes back after another is not a duplicate: the
        // hop 64503 → 64502 is one, 64502 → 64503 is another.
        assert_eq!(
            check(&t, customer, "64501 64502 64503 64502 64503"),
            Invalid
        );
    }

    /// §5.5: from a customer, a peer or a client the path only goes up.
    /// The first hop that is denied makes it Invalid, however many
    /// unattested hops come before it; with none denied, one unattested
    /// hop makes it Unknown.
    #[test]
    fn an_upstream_path_goes_up_all_the_way() {
        // 64504 → 64503 → 64502 → 64501, the neighbor.
        let up = [
            (64504, &[64503][..]),
            (64503, &[64502][..]),
            (64502, &[64501][..]),
        ];
        for local in [BgpRole::Provider, BgpRole::Peer, BgpRole::RouteServer] {
            let neighbor = from(64501, local);
            let p = "64501 64502 64503 64504";
            assert_eq!(check(&table(&up), neighbor, p), Valid, "{local:?}");
            // Each hop in turn without a record.
            for gone in 0..3 {
                let mut records = up.to_vec();
                records.remove(gone);
                assert_eq!(check(&table(&records), neighbor, p), Unknown, "{local:?}");
            }
            // Each hop in turn denied.
            for denied in 0..3 {
                let mut records = up.to_vec();
                records[denied].1 = &[64999];
                assert_eq!(check(&table(&records), neighbor, p), Invalid, "{local:?}");
                // Denied, and the others unattested.
                let only = [records[denied]];
                assert_eq!(check(&table(&only), neighbor, p), Invalid, "{local:?}");
            }
        }
        // A route that came down to the neighbor before it came here:
        // the neighbor leaked it. 64502 is a provider of the neighbor,
        // and the neighbor's record does not make it a customer.
        let leak = table(&[(64503, &[64502]), (64501, &[64502]), (64502, &[64999])]);
        assert_eq!(
            check(&leak, from(64501, BgpRole::Provider), "64501 64502 64503"),
            Invalid
        );
    }

    /// §5.6: from a provider the path goes up and may then come down.
    #[test]
    fn a_downstream_path_goes_up_and_comes_down() {
        let provider = from(64501, BgpRole::Customer);
        // Up 64505 → 64504 → 64503, down 64503 → 64502 → 64501.
        let p = "64501 64502 64503 64504 64505";
        let all = [
            (64505, &[64504][..]),
            (64504, &[64503][..]),
            (64503, &[64999][..]),
            (64502, &[64503][..]),
            (64501, &[64502][..]),
        ];
        assert_eq!(check(&table(&all), provider, p), Valid);
        // The same path from a customer is a leak.
        assert_eq!(
            check(&table(&all), from(64501, BgpRole::Provider), p),
            Invalid
        );
        // The top has no record: both ramps still reach it.
        let mut records = all.to_vec();
        records.remove(2);
        assert_eq!(check(&table(&records), provider, p), Valid);

        // The tops of the two ramps may be one hop apart (two peers at
        // the top): up 64505 → 64504, across to 64503, down to 64501.
        let across = [
            (64505, &[64504][..]),
            (64504, &[64999][..]),
            (64503, &[64999][..]),
            (64502, &[64503][..]),
            (64501, &[64502][..]),
        ];
        assert_eq!(check(&table(&across), provider, p), Valid);

        // Not two hops apart: 64504 and 64502 both deny 64503. The
        // up-ramp ends at 64504, the down-ramp at 64502.
        let valley = [
            (64505, &[64504][..]),
            (64504, &[64999][..]),
            (64503, &[64999][..]),
            (64502, &[64999][..]),
            (64501, &[64502][..]),
        ];
        assert_eq!(check(&table(&valley), provider, p), Invalid);
        // With one of the two unattested instead, the ramp may go on.
        for gone in [1, 3] {
            let mut records = valley.to_vec();
            records.remove(gone);
            assert_eq!(check(&table(&records), provider, p), Unknown);
        }
        // With no record at all nothing is denied and nothing attested.
        assert_eq!(check(&table(&[]), provider, p), Unknown);
        // Two ASes have no hop between their tops to deny.
        assert_eq!(check(&table(&[]), provider, "64501 64502"), Valid);
        let denied = table(&[(64502, &[64999]), (64501, &[64999])]);
        assert_eq!(check(&denied, provider, "64501 64502"), Valid);
        // Three have: an AS in the middle that neither end calls its
        // provider is at the bottom of a valley.
        let denied = table(&[(64503, &[64999]), (64501, &[64999])]);
        assert_eq!(check(&denied, provider, "64501 64502 64503"), Invalid);
        // One end that does is enough: the other may be its peer.
        let one = table(&[(64503, &[64502]), (64501, &[64999])]);
        assert_eq!(check(&one, provider, "64501 64502 64503"), Valid);
        let one = table(&[(64503, &[64999]), (64501, &[64502])]);
        assert_eq!(check(&one, provider, "64501 64502 64503"), Valid);
    }

    /// The outcome by the letter of §5.4 to §5.6: the indices as the
    /// draft has them, AS(1) the origin and AS(N) the neighbor, each of
    /// the four lengths found by its own search.
    fn by_the_letter(table: &AspaTable, neighbor: AspaNeighbor, wire: &[u32]) -> AspaState {
        let mut compressed: Vec<u32> = wire.to_vec();
        compressed.dedup();
        let n = compressed.len();
        if n == 0 {
            return Invalid;
        }
        if neighbor.procedure != Procedure::UpstreamFromRouteServer && wire[0] != neighbor.asn {
            return Invalid;
        }
        // AS(i), i from 1 to N.
        let as_ = |i: usize| compressed[n - i];
        let up = |i: usize| authorized(table, as_(i), as_(i + 1));
        let down = |j: usize| authorized(table, as_(j), as_(j - 1));
        let max_up_ramp = (1..n).find(|&i| up(i) == Hop::NotProvider).unwrap_or(n);
        let min_up_ramp = (1..n).find(|&i| up(i) != Hop::Provider).unwrap_or(n);
        let max_down_ramp = (2..=n)
            .rev()
            .find(|&j| down(j) == Hop::NotProvider)
            .map_or(n, |j| n - j + 1);
        let min_down_ramp = (2..=n)
            .rev()
            .find(|&j| down(j) != Hop::Provider)
            .map_or(n, |j| n - j + 1);
        match neighbor.procedure {
            Procedure::Upstream | Procedure::UpstreamFromRouteServer => {
                if max_up_ramp < n {
                    Invalid
                } else if min_up_ramp < n {
                    Unknown
                } else {
                    Valid
                }
            }
            Procedure::Downstream => {
                if max_up_ramp + max_down_ramp < n {
                    Invalid
                } else if min_up_ramp + min_down_ramp < n {
                    Unknown
                } else {
                    Valid
                }
            }
        }
    }

    /// Every path of up to five ASes out of four, against tables in
    /// which each of the four has no record, a record of AS 0, or a
    /// record of some of the other three, from each kind of neighbor:
    /// the outcome is the one the draft's own indices give.
    #[test]
    fn every_small_path_comes_out_as_the_draft_has_it() {
        const ASES: [u32; 4] = [1, 2, 3, 4];
        // What an AS can say, nine things: nothing, "no provider", or
        // one of the seven sets of the other three.
        let choices = |asn: u32| -> Vec<Option<Vec<u32>>> {
            let others: Vec<u32> = ASES.iter().copied().filter(|a| *a != asn).collect();
            let mut out = vec![None, Some(vec![0])];
            for bits in 1..8u32 {
                out.push(Some(
                    others
                        .iter()
                        .enumerate()
                        .filter(|(i, _)| bits & (1 << i) != 0)
                        .map(|(_, a)| *a)
                        .collect(),
                ));
            }
            out
        };
        let mut paths: Vec<Vec<u32>> = Vec::new();
        for len in 1..=5u32 {
            for code in 0..4u32.pow(len) {
                paths.push(
                    (0..len)
                        .map(|i| ASES[(code / 4u32.pow(i) % 4) as usize])
                        .collect(),
                );
            }
        }
        let (mut seen, mut counts) = (0u64, [0u64; 3]);
        let per_as: Vec<Vec<Option<Vec<u32>>>> = ASES.iter().map(|a| choices(*a)).collect();
        // A sample of the 6561 tables, so that the test stays short: a
        // step that has no factor in common with nine gives each AS
        // each of its choices.
        for code in (0..9usize.pow(4)).step_by(25) {
            let mut t = AspaTable::default();
            for (i, asn) in ASES.iter().enumerate() {
                if let Some(providers) = &per_as[i][code / 9usize.pow(i as u32) % 9] {
                    t.set(*asn, CACHE, providers);
                }
            }
            for wire in &paths {
                let mut p = As4Path::new();
                p.segs.push_back(bgp_packet::As4Segment {
                    typ: AS_SEQ,
                    asn: wire.clone(),
                });
                for procedure in [
                    Procedure::Upstream,
                    Procedure::UpstreamFromRouteServer,
                    Procedure::Downstream,
                ] {
                    for asn in [wire[0], 9] {
                        let neighbor = AspaNeighbor {
                            asn,
                            procedure,
                            prepended: None,
                        };
                        let got = verify(&t, neighbor, Some(&p));
                        let want = by_the_letter(&t, neighbor, wire);
                        assert_eq!(got, want, "{wire:?} from {neighbor:?}");
                        seen += 1;
                        match got {
                            Valid => counts[0] += 1,
                            Unknown => counts[1] += 1,
                            Invalid => counts[2] += 1,
                            AspaState::Unverified => panic!("no outcome for {wire:?}"),
                        }
                    }
                }
            }
        }
        assert!(seen > 1_000_000, "{seen}");
        assert!(counts.iter().all(|count| *count > 10_000), "{counts:?}");
    }
}
