//! The VRP table and origin validation (RFC 6811 §2).

use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use bgp_packet::{As4Path, OriginAs};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use prefix_trie::PrefixMap;
use smallvec::SmallVec;

use super::aspa::AspaTable;
use super::verify::{AspaNeighbor, AspaState, verify};

/// The validation state of a route (RFC 6811 §2). The discriminants are
/// the values of the origin validation state extended community
/// (RFC 8097 §2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[repr(u8)]
pub enum RpkiState {
    /// At least one VRP matches the route.
    Valid = 0,
    /// No VRP covers the route's prefix. Also the state of a route
    /// nothing was looked up for.
    #[default]
    NotFound = 1,
    /// At least one VRP covers the route's prefix, and none matches.
    Invalid = 2,
}

impl RpkiState {
    /// The spelling used in configuration, show output and JSON.
    pub fn as_str(self) -> &'static str {
        match self {
            RpkiState::Valid => "valid",
            RpkiState::NotFound => "not-found",
            RpkiState::Invalid => "invalid",
        }
    }

    /// The state [`as_str`](Self::as_str) spells `keyword`.
    pub fn from_keyword(keyword: &str) -> Option<Self> {
        [RpkiState::Valid, RpkiState::NotFound, RpkiState::Invalid]
            .into_iter()
            .find(|state| state.as_str() == keyword)
    }

    /// The one-letter code of the `show bgp` tables.
    pub fn code(self) -> char {
        match self {
            RpkiState::Valid => 'V',
            RpkiState::NotFound => 'N',
            RpkiState::Invalid => 'I',
        }
    }
}

impl fmt::Display for RpkiState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A Validated ROA Payload: `asn` may originate `prefix` and its more
/// specifics down to `max_len`.
///
/// The prefix has no host bits and `prefix length <= max_len <= 32`
/// (128 for IPv6): [`Vrp::new`] is the way to make one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Vrp {
    pub prefix: IpNet,
    pub max_len: u8,
    /// AS 0 authorizes nobody: the entry covers its space and matches no
    /// route (RFC 6811 §2: "no Route can be Matched by a VRP whose ASN
    /// is zero").
    pub asn: u32,
}

impl Vrp {
    /// The VRP, or `None` when `max_len` is shorter than the prefix or
    /// longer than its address family allows. Host bits of `prefix` are
    /// cleared.
    pub fn new(prefix: IpNet, max_len: u8, asn: u32) -> Option<Self> {
        if max_len < prefix.prefix_len() || max_len > prefix.max_prefix_len() {
            return None;
        }
        Some(Self {
            prefix: prefix.trunc(),
            max_len,
            asn,
        })
    }

    /// Whether this VRP, which must cover the route's prefix, matches a
    /// route to a prefix of `prefix_len` from `origin`; if not, why.
    pub fn matches(&self, prefix_len: u8, origin: OriginAs) -> Result<(), Mismatch> {
        matches(self.max_len, self.asn, prefix_len, origin)
    }
}

/// "Matched" of RFC 6811 §2, for a VRP (`max_len`, `asn`) known to cover
/// the route's prefix: the origin AS is the VRP's and the prefix is no
/// longer than its maximum length. A VRP for AS 0 matches nothing.
fn matches(max_len: u8, asn: u32, prefix_len: u8, origin: OriginAs) -> Result<(), Mismatch> {
    if asn == 0 {
        return Err(Mismatch::AsZero);
    }
    if origin != OriginAs::As(asn) {
        return Err(Mismatch::OriginAs);
    }
    if prefix_len > max_len {
        return Err(Mismatch::MaxLength);
    }
    Ok(())
}

/// Why a VRP that covers a route's prefix does not match the route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mismatch {
    /// The VRP names AS 0, which matches no route.
    AsZero,
    /// The route's origin is another AS, or none (an AS_SET).
    OriginAs,
    /// The route's prefix is longer than the VRP's maximum length.
    MaxLength,
}

impl Mismatch {
    pub fn as_str(self) -> &'static str {
        match self {
            Mismatch::AsZero => "AS 0 matches no route",
            Mismatch::OriginAs => "origin AS differs",
            Mismatch::MaxLength => "longer than max-length",
        }
    }
}

/// The sources a VRP is held from, one bit each. A VRP is in effect
/// while at least one source holds it.
pub type Sources = u32;

/// The local configuration (`rpki static`). The low bits are the caches'.
pub const SOURCE_STATIC: Sources = 1 << 31;

/// How many caches there can be: one bit of [`Sources`] each.
pub const MAX_CACHES: usize = 31;

/// One (max-length, origin AS) pair of a prefix. Never held with no
/// source: the last source to go removes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Entry {
    max_len: u8,
    asn: u32,
    sources: Sources,
}

/// Nearly every prefix has one entry.
type Entries = SmallVec<[Entry; 1]>;

/// Every VRP in effect, by prefix.
#[derive(Default, Clone)]
pub struct VrpTable {
    v4: PrefixMap<Ipv4Net, Entries>,
    v6: PrefixMap<Ipv6Net, Entries>,
    v4_len: usize,
    v6_len: usize,
}

/// Add `source` to the entry of `vrp`. True when there was no such entry.
fn entries_add(entries: &mut Entries, vrp: &Vrp, source: Sources) -> bool {
    let key = (vrp.max_len, vrp.asn);
    match entries.binary_search_by_key(&key, |e| (e.max_len, e.asn)) {
        Ok(at) => {
            entries[at].sources |= source;
            false
        }
        Err(at) => {
            entries.insert(
                at,
                Entry {
                    max_len: vrp.max_len,
                    asn: vrp.asn,
                    sources: source,
                },
            );
            true
        }
    }
}

/// Take `source` from the entry of `vrp`. True when that removed the
/// entry: no source holds it any more.
fn entries_remove(entries: &mut Entries, vrp: &Vrp, source: Sources) -> bool {
    let key = (vrp.max_len, vrp.asn);
    let Ok(at) = entries.binary_search_by_key(&key, |e| (e.max_len, e.asn)) else {
        return false;
    };
    entries[at].sources &= !source;
    if entries[at].sources != 0 {
        return false;
    }
    entries.remove(at);
    true
}

/// The state of a route to a prefix of `prefix_len` from `origin`, given
/// the (max-length, AS) of every VRP that covers the prefix.
fn state_of(
    covering: impl Iterator<Item = (u8, u32)>,
    prefix_len: u8,
    origin: OriginAs,
) -> RpkiState {
    let mut state = RpkiState::NotFound;
    for (max_len, asn) in covering {
        if matches(max_len, asn, prefix_len, origin).is_ok() {
            return RpkiState::Valid;
        }
        state = RpkiState::Invalid;
    }
    state
}

impl VrpTable {
    /// `source` now holds `vrp`. True when the VRP was not in effect
    /// before, that is, when the table's answers may have changed.
    pub fn insert(&mut self, vrp: Vrp, source: Sources) -> bool {
        let added = match vrp.prefix {
            IpNet::V4(prefix) => entries_add(self.v4.entry(prefix).or_default(), &vrp, source),
            IpNet::V6(prefix) => entries_add(self.v6.entry(prefix).or_default(), &vrp, source),
        };
        if added {
            match vrp.prefix {
                IpNet::V4(_) => self.v4_len += 1,
                IpNet::V6(_) => self.v6_len += 1,
            }
        }
        added
    }

    /// `source` no longer holds `vrp`. True when no other source does,
    /// so that the VRP is no longer in effect.
    pub fn remove(&mut self, vrp: &Vrp, source: Sources) -> bool {
        let removed = match vrp.prefix {
            IpNet::V4(prefix) => {
                let Some(entries) = self.v4.get_mut(&prefix) else {
                    return false;
                };
                let removed = entries_remove(entries, vrp, source);
                if entries.is_empty() {
                    self.v4.remove(&prefix);
                }
                removed
            }
            IpNet::V6(prefix) => {
                let Some(entries) = self.v6.get_mut(&prefix) else {
                    return false;
                };
                let removed = entries_remove(entries, vrp, source);
                if entries.is_empty() {
                    self.v6.remove(&prefix);
                }
                removed
            }
        };
        if removed {
            match vrp.prefix {
                IpNet::V4(_) => self.v4_len -= 1,
                IpNet::V6(_) => self.v6_len -= 1,
            }
        }
        removed
    }

    /// VRPs in effect for IPv4 prefixes.
    pub fn v4_len(&self) -> usize {
        self.v4_len
    }

    /// VRPs in effect for IPv6 prefixes.
    pub fn v6_len(&self) -> usize {
        self.v6_len
    }

    /// The validation state of a route to `prefix` from `origin`
    /// (RFC 6811 §2): NotFound when no VRP covers the prefix, Valid when
    /// one that covers it matches, Invalid otherwise.
    ///
    /// Host bits a caller left in `prefix` change nothing: the trie
    /// looks a prefix up by its network.
    pub fn validate(&self, prefix: IpNet, origin: OriginAs) -> RpkiState {
        let len = prefix.prefix_len();
        match prefix {
            IpNet::V4(p) => state_of(
                self.v4
                    .cover_values(&p)
                    .flat_map(|entries| entries.iter().map(|e| (e.max_len, e.asn))),
                len,
                origin,
            ),
            IpNet::V6(p) => state_of(
                self.v6
                    .cover_values(&p)
                    .flat_map(|entries| entries.iter().map(|e| (e.max_len, e.asn))),
                len,
                origin,
            ),
        }
    }

    /// The VRPs that cover `prefix` — those of the prefix itself and of
    /// every shorter prefix it lies in — shortest prefix first, each with
    /// the sources that hold it.
    pub fn covering(&self, prefix: IpNet) -> Vec<(Vrp, Sources)> {
        let mut out = Vec::new();
        match prefix {
            IpNet::V4(p) => {
                for (net, entries) in self.v4.cover(&p) {
                    out.extend(entries.iter().map(|e| vrp_of(IpNet::V4(net), e)));
                }
            }
            IpNet::V6(p) => {
                for (net, entries) in self.v6.cover(&p) {
                    out.extend(entries.iter().map(|e| vrp_of(IpNet::V6(net), e)));
                }
            }
        }
        out
    }

    /// Whether `source` holds `vrp`.
    pub fn holds(&self, vrp: &Vrp, source: Sources) -> bool {
        let entries = match vrp.prefix {
            IpNet::V4(prefix) => self.v4.get(&prefix),
            IpNet::V6(prefix) => self.v6.get(&prefix),
        };
        entries.is_some_and(|entries| {
            entries
                .iter()
                .any(|e| e.max_len == vrp.max_len && e.asn == vrp.asn && e.sources & source != 0)
        })
    }

    /// The VRPs `source` holds, IPv4 first, each family in prefix order.
    pub fn held_by(&self, source: Sources) -> impl Iterator<Item = Vrp> + '_ {
        self.iter_v4()
            .chain(self.iter_v6())
            .filter(move |(_, sources)| sources & source != 0)
            .map(|(vrp, _)| vrp)
    }

    /// Every IPv4 VRP in effect, in prefix order, with its sources.
    pub fn iter_v4(&self) -> impl Iterator<Item = (Vrp, Sources)> + '_ {
        self.v4
            .iter()
            .flat_map(|(net, entries)| entries.iter().map(move |e| vrp_of(IpNet::V4(net), e)))
    }

    /// Every IPv6 VRP in effect, in prefix order, with its sources.
    pub fn iter_v6(&self) -> impl Iterator<Item = (Vrp, Sources)> + '_ {
        self.v6
            .iter()
            .flat_map(|(net, entries)| entries.iter().map(move |e| vrp_of(IpNet::V6(net), e)))
    }
}

fn vrp_of(prefix: IpNet, entry: &Entry) -> (Vrp, Sources) {
    (
        Vrp {
            prefix,
            max_len: entry.max_len,
            asn: entry.asn,
        },
        entry.sources,
    )
}

/// The validation database of the daemon: the VRP table and the ASPA
/// table, written by the RPKI task alone and read by whoever validates
/// routes.
///
/// A reader holds a lock for a batch of lookups, not across an await.
/// A writer that panicked leaves a table whole (each change is one
/// entry), so a poisoned lock is read through rather than passed on.
#[derive(Default)]
pub struct RpkiDb {
    vrp: RwLock<VrpTable>,
    /// The sources configured to feed the VRP table, one bit each.
    sources: AtomicU32,
    aspa: RwLock<AspaTable>,
    /// Whether the configuration has ASPA records (`rpki aspa`).
    aspa_static: AtomicBool,
}

impl RpkiDb {
    pub fn read(&self) -> RwLockReadGuard<'_, VrpTable> {
        self.vrp.read().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn write(&self) -> RwLockWriteGuard<'_, VrpTable> {
        self.vrp.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// Put `table` in the place of the one in use. The readers wait for
    /// the exchange of the two and for nothing else: the old table is
    /// taken apart after the lock is given back.
    pub fn replace(&self, table: VrpTable) {
        let old = std::mem::replace(&mut *self.write(), table);
        drop(old);
    }

    /// The ASPA table, to read.
    pub fn aspa(&self) -> RwLockReadGuard<'_, AspaTable> {
        self.aspa.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// The ASPA table, to change.
    pub fn aspa_write(&self) -> RwLockWriteGuard<'_, AspaTable> {
        self.aspa.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether anything is configured to feed the VRP table, that is,
    /// whether origin validation is in use. While it is not, every route is
    /// NotFound without a lookup, and nothing shows a validation state.
    pub fn active(&self) -> bool {
        self.sources.load(Ordering::Relaxed) != 0
    }

    /// `source` is, or is no longer, configured to feed the table.
    pub fn set_source(&self, source: Sources, configured: bool) {
        if configured {
            self.sources.fetch_or(source, Ordering::Relaxed);
        } else {
            self.sources.fetch_and(!source, Ordering::Relaxed);
        }
    }

    /// Whether anything is configured to feed the ASPA table — a cache,
    /// which may send records, or records of the configuration — that
    /// is, whether the verification of AS_PATHs is in use. While it is
    /// not, every route is Unverified without a lookup, and nothing
    /// shows an ASPA state.
    ///
    /// By what is configured and not by what the table holds: a cache
    /// that has lost its records leaves the routes Unknown, as the
    /// procedure has them without a record, and not as they are on a
    /// router that does not verify.
    pub fn aspa_active(&self) -> bool {
        self.aspa_static.load(Ordering::Relaxed)
            || self.sources.load(Ordering::Relaxed) & !SOURCE_STATIC != 0
    }

    /// The configuration has, or no longer has, ASPA records.
    pub fn set_aspa_static(&self, configured: bool) {
        self.aspa_static.store(configured, Ordering::Relaxed);
    }

    /// The outcome of the verification of `path`, the AS_PATH of a
    /// route received from `neighbor`: under the read lock, or
    /// Unverified without it for a neighbor whose routes are not
    /// verified (`None`) and while nothing feeds the table.
    pub fn verify(&self, neighbor: Option<AspaNeighbor>, path: Option<&As4Path>) -> AspaState {
        match neighbor {
            Some(neighbor) if self.aspa_active() => verify(&self.aspa(), neighbor, path),
            _ => AspaState::Unverified,
        }
    }

    /// The state of a route to `prefix` from `origin`: one lookup under
    /// the read lock, or none while nothing feeds the table.
    pub fn validate(&self, prefix: IpNet, origin: OriginAs) -> RpkiState {
        if !self.active() {
            return RpkiState::NotFound;
        }
        self.read().validate(prefix, origin)
    }
}

impl fmt::Debug for RpkiDb {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let table = self.read();
        f.debug_struct("RpkiDb")
            .field("ipv4", &table.v4_len())
            .field("ipv6", &table.v6_len())
            .field("sources", &self.sources.load(Ordering::Relaxed))
            .field("aspa", &self.aspa().customers())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CACHE_A: Sources = 1 << 0;
    const CACHE_B: Sources = 1 << 1;

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    fn vrp(prefix: &str, max_len: u8, asn: u32) -> Vrp {
        Vrp::new(net(prefix), max_len, asn).expect("a legal VRP")
    }

    fn table(vrps: &[Vrp]) -> VrpTable {
        let mut table = VrpTable::default();
        for v in vrps {
            assert!(table.insert(*v, SOURCE_STATIC), "{v:?} is new");
        }
        table
    }

    fn state(table: &VrpTable, prefix: &str, origin: u32) -> RpkiState {
        table.validate(net(prefix), OriginAs::As(origin))
    }

    use RpkiState::{Invalid, NotFound, Valid};

    #[test]
    fn state_values_are_those_of_rfc_8097() {
        assert_eq!(Valid as u8, 0);
        assert_eq!(NotFound as u8, 1);
        assert_eq!(Invalid as u8, 2);
        assert_eq!(Valid.to_string(), "valid");
        assert_eq!(NotFound.to_string(), "not-found");
        assert_eq!(Invalid.to_string(), "invalid");
    }

    #[test]
    fn a_vrp_needs_prefix_len_le_max_len_le_family_bits() {
        assert!(Vrp::new(net("192.0.2.0/24"), 24, 1).is_some());
        assert!(Vrp::new(net("192.0.2.0/24"), 32, 1).is_some());
        assert!(Vrp::new(net("192.0.2.0/24"), 23, 1).is_none());
        assert!(Vrp::new(net("192.0.2.0/24"), 33, 1).is_none());
        assert!(Vrp::new(net("0.0.0.0/0"), 0, 1).is_some());
        assert!(Vrp::new(net("2001:db8::/32"), 32, 1).is_some());
        assert!(Vrp::new(net("2001:db8::/32"), 128, 1).is_some());
        assert!(Vrp::new(net("2001:db8::/32"), 31, 1).is_none());
        assert!(Vrp::new(net("2001:db8::/32"), 129, 1).is_none());
        // Host bits are cleared, so one VRP has one spelling.
        assert_eq!(
            Vrp::new(net("192.0.2.77/24"), 24, 1),
            Vrp::new(net("192.0.2.0/24"), 24, 1)
        );
        assert_eq!(
            Vrp::new(net("2001:db8::1/32"), 48, 1).unwrap().prefix,
            net("2001:db8::/32")
        );
    }

    /// RFC 6811 §2: the three states, on the table the RFC's own
    /// definitions walk through.
    #[test]
    fn the_rfc_6811_truth_table() {
        let t = table(&[vrp("192.0.2.0/24", 24, 65001)]);

        // No VRP covers the prefix.
        assert_eq!(state(&t, "198.51.100.0/24", 65001), NotFound);
        // A shorter prefix is not covered by a longer VRP.
        assert_eq!(state(&t, "192.0.0.0/16", 65001), NotFound);
        assert_eq!(state(&t, "192.0.2.0/23", 65001), NotFound);

        // Covered, same origin, within the maximum length.
        assert_eq!(state(&t, "192.0.2.0/24", 65001), Valid);
        // Covered, another origin.
        assert_eq!(state(&t, "192.0.2.0/24", 65002), Invalid);
        // Covered, same origin, more specific than the maximum length.
        assert_eq!(state(&t, "192.0.2.0/25", 65001), Invalid);
        assert_eq!(state(&t, "192.0.2.128/25", 65001), Invalid);
        assert_eq!(state(&t, "192.0.2.1/32", 65001), Invalid);
        // Both wrong.
        assert_eq!(state(&t, "192.0.2.0/25", 65002), Invalid);
    }

    #[test]
    fn max_length_edges() {
        let t = table(&[vrp("10.0.0.0/8", 24, 65001)]);
        assert_eq!(state(&t, "10.0.0.0/8", 65001), Valid);
        assert_eq!(state(&t, "10.1.0.0/16", 65001), Valid);
        assert_eq!(state(&t, "10.1.2.0/24", 65001), Valid);
        assert_eq!(state(&t, "10.1.2.0/25", 65001), Invalid);
        assert_eq!(state(&t, "10.1.2.3/32", 65001), Invalid);
        // One bit short of the VRP's own prefix: not covered at all.
        assert_eq!(state(&t, "10.0.0.0/7", 65001), NotFound);

        // The whole space, to the host route.
        let t = table(&[vrp("0.0.0.0/0", 32, 65001)]);
        assert_eq!(state(&t, "0.0.0.0/0", 65001), Valid);
        assert_eq!(state(&t, "203.0.113.7/32", 65001), Valid);
        assert_eq!(state(&t, "203.0.113.7/32", 65002), Invalid);
    }

    /// One matching VRP is enough, whatever else covers the prefix.
    #[test]
    fn any_matching_vrp_makes_the_route_valid() {
        let t = table(&[
            vrp("10.0.0.0/8", 8, 65001),
            vrp("10.1.0.0/16", 24, 65002),
            vrp("10.1.0.0/16", 16, 65003),
            vrp("10.1.2.0/24", 24, 65004),
        ]);
        // The /8 VRP does not reach /24, the /16 one of AS 65002 does.
        assert_eq!(state(&t, "10.1.2.0/24", 65002), Valid);
        assert_eq!(state(&t, "10.1.2.0/24", 65004), Valid);
        // AS 65003 is authorised for the /16 only, AS 65001 for the /8.
        assert_eq!(state(&t, "10.1.2.0/24", 65003), Invalid);
        assert_eq!(state(&t, "10.1.2.0/24", 65001), Invalid);
        assert_eq!(state(&t, "10.1.0.0/16", 65003), Valid);
        assert_eq!(state(&t, "10.0.0.0/8", 65001), Valid);
        // Covered by the /8 alone.
        assert_eq!(state(&t, "10.200.0.0/16", 65001), Invalid);
        assert_eq!(state(&t, "10.200.0.0/16", 65002), Invalid);
    }

    /// A VRP for AS 0 says nobody may originate the space: it covers,
    /// and matches no route — not even one whose origin reads 0.
    #[test]
    fn as_zero_covers_and_never_matches() {
        let t = table(&[vrp("203.0.113.0/24", 32, 0)]);
        assert_eq!(state(&t, "203.0.113.0/24", 65001), Invalid);
        assert_eq!(state(&t, "203.0.113.0/24", 0), Invalid);
        assert_eq!(state(&t, "203.0.113.128/25", 0), Invalid);
        assert_eq!(state(&t, "198.51.100.0/24", 0), NotFound);

        // Another VRP for the same space still makes its route valid.
        let t = table(&[
            vrp("203.0.113.0/24", 32, 0),
            vrp("203.0.113.0/24", 24, 65001),
        ]);
        assert_eq!(state(&t, "203.0.113.0/24", 65001), Valid);
        assert_eq!(state(&t, "203.0.113.0/24", 65002), Invalid);
        assert_eq!(state(&t, "203.0.113.0/25", 65001), Invalid);
    }

    /// A route whose path ends in an AS_SET has the origin NONE: Invalid
    /// where covered, NotFound elsewhere.
    #[test]
    fn origin_none_matches_no_vrp() {
        let t = table(&[vrp("192.0.2.0/24", 24, 65001), vrp("10.0.0.0/8", 32, 0)]);
        assert_eq!(t.validate(net("192.0.2.0/24"), OriginAs::None), Invalid);
        assert_eq!(t.validate(net("10.9.0.0/16"), OriginAs::None), Invalid);
        assert_eq!(t.validate(net("198.51.100.0/24"), OriginAs::None), NotFound);
    }

    /// The whole chain, from an AS_PATH to a state: the origin an empty
    /// path, a confederation tail and an AS_SET tail give.
    #[test]
    fn the_origin_a_path_gives_decides_the_state() {
        use bgp_packet::As4Path;
        use std::str::FromStr;

        const LOCAL: u32 = 64500;
        let t = table(&[
            vrp("192.0.2.0/24", 24, 65001),
            vrp("198.51.100.0/24", 24, LOCAL),
        ]);
        let state = |prefix: &str, path: &str| {
            let origin = As4Path::from_str(path).unwrap().origin_as(LOCAL);
            t.validate(net(prefix), origin)
        };
        assert_eq!(state("192.0.2.0/24", "65002 65001"), Valid);
        assert_eq!(state("192.0.2.0/24", "65001 65002"), Invalid);
        assert_eq!(state("192.0.2.0/24", "65002 {65001}"), Invalid);
        // Originated here: an empty path, or one ending inside the
        // confederation.
        assert_eq!(state("198.51.100.0/24", ""), Valid);
        assert_eq!(state("198.51.100.0/24", "(64512 64513)"), Valid);
        assert_eq!(state("192.0.2.0/24", ""), Invalid);
        assert_eq!(state("203.0.113.0/24", ""), NotFound);
    }

    #[test]
    fn ipv6_validates_as_ipv4_does() {
        let t = table(&[
            vrp("2001:db8::/32", 48, 65001),
            vrp("2001:db8:ff00::/40", 40, 0),
            vrp("::/0", 0, 65009),
        ]);
        assert_eq!(state(&t, "2001:db8::/32", 65001), Valid);
        assert_eq!(state(&t, "2001:db8:1::/48", 65001), Valid);
        assert_eq!(state(&t, "2001:db8:1:1::/64", 65001), Invalid);
        assert_eq!(state(&t, "2001:db8:1::/48", 65002), Invalid);
        assert_eq!(state(&t, "2001:db8:ff00::/40", 65001), Valid);
        assert_eq!(state(&t, "2001:db8:ff00::/48", 65001), Valid);
        assert_eq!(state(&t, "2001:db8:ff00::/49", 65001), Invalid);
        // ::/0 max 0 covers everything and matches the default alone.
        assert_eq!(state(&t, "::/0", 65009), Valid);
        assert_eq!(state(&t, "2001:db9::/32", 65009), Invalid);
        assert_eq!(state(&t, "2001:db8::1/128", 65001), Invalid);

        // An IPv6 table says nothing about IPv4, and the reverse.
        assert_eq!(state(&t, "192.0.2.0/24", 65001), NotFound);
        let t = table(&[vrp("0.0.0.0/0", 32, 65001)]);
        assert_eq!(state(&t, "2001:db8::/32", 65001), NotFound);
    }

    /// A route's prefix is taken as a network: host bits a caller left
    /// in it change nothing.
    #[test]
    fn host_bits_in_the_looked_up_prefix_are_ignored() {
        let t = table(&[
            vrp("192.0.2.0/24", 25, 65001),
            vrp("2001:db8::/32", 32, 65001),
        ]);
        // Under the VRP's prefix, and at it.
        assert_eq!(state(&t, "192.0.2.200/25", 65001), Valid);
        assert_eq!(state(&t, "192.0.2.200/24", 65001), Valid);
        assert_eq!(state(&t, "2001:db8::1/32", 65001), Valid);
        // The bits do not move the prefix under another one.
        assert_eq!(state(&t, "192.0.3.0/23", 65001), NotFound);
        assert_eq!(state(&t, "192.0.2.200/26", 65001), Invalid);
        assert_eq!(t.covering(net("192.0.2.200/24")).len(), 1);
        assert_eq!(t.covering(net("192.0.2.200/25")).len(), 1);
        assert_eq!(t.covering(net("2001:db8::1/32")).len(), 1);
        assert!(t.covering(net("192.0.3.0/23")).is_empty());
    }

    #[test]
    fn an_empty_table_finds_nothing() {
        let t = VrpTable::default();
        assert_eq!(state(&t, "192.0.2.0/24", 65001), NotFound);
        assert_eq!(state(&t, "2001:db8::/32", 65001), NotFound);
        assert_eq!(t.validate(net("0.0.0.0/0"), OriginAs::None), NotFound);
        assert_eq!((t.v4_len(), t.v6_len()), (0, 0));
        assert!(t.covering(net("192.0.2.0/24")).is_empty());
        assert_eq!(t.iter_v4().count() + t.iter_v6().count(), 0);
    }

    #[test]
    fn why_a_covering_vrp_does_not_match() {
        let v = vrp("192.0.2.0/24", 25, 65001);
        assert_eq!(v.matches(24, OriginAs::As(65001)), Ok(()));
        assert_eq!(v.matches(25, OriginAs::As(65001)), Ok(()));
        assert_eq!(v.matches(26, OriginAs::As(65001)), Err(Mismatch::MaxLength));
        assert_eq!(v.matches(24, OriginAs::As(65002)), Err(Mismatch::OriginAs));
        assert_eq!(v.matches(24, OriginAs::None), Err(Mismatch::OriginAs));
        // The origin is named before the length when both are wrong.
        assert_eq!(v.matches(32, OriginAs::As(65002)), Err(Mismatch::OriginAs));
        let zero = vrp("192.0.2.0/24", 32, 0);
        assert_eq!(zero.matches(24, OriginAs::As(0)), Err(Mismatch::AsZero));
        assert_eq!(zero.matches(24, OriginAs::As(65001)), Err(Mismatch::AsZero));
    }

    /// A VRP is in effect while any source holds it; `insert` and
    /// `remove` say when that changes, which is when routes have to be
    /// looked at again.
    #[test]
    fn a_vrp_stays_while_any_source_holds_it() {
        let v = vrp("192.0.2.0/24", 24, 65001);
        let mut t = VrpTable::default();

        assert!(t.insert(v, CACHE_A), "first source: now in effect");
        assert!(!t.insert(v, CACHE_A), "the same source again");
        assert!(!t.insert(v, CACHE_B), "a second source: no change");
        assert!(!t.insert(v, SOURCE_STATIC));
        assert_eq!(t.v4_len(), 1);
        assert_eq!(
            t.iter_v4().collect::<Vec<_>>(),
            [(v, CACHE_A | CACHE_B | SOURCE_STATIC)]
        );

        assert!(!t.remove(&v, CACHE_A), "two sources still hold it");
        assert!(!t.remove(&v, CACHE_A), "a source that does not hold it");
        assert!(!t.remove(&v, SOURCE_STATIC));
        assert_eq!(state(&t, "192.0.2.0/24", 65001), Valid);
        assert_eq!(t.iter_v4().collect::<Vec<_>>(), [(v, CACHE_B)]);

        assert!(t.remove(&v, CACHE_B), "the last source: out of effect");
        assert_eq!(state(&t, "192.0.2.0/24", 65001), NotFound);
        assert_eq!(t.v4_len(), 0);
        assert!(!t.remove(&v, CACHE_B), "already gone");
        assert_eq!(t.v4_len(), 0);
    }

    /// Entries of one prefix are separate VRPs: removing one leaves the
    /// others, and the prefix leaves the table with its last entry.
    #[test]
    fn entries_of_one_prefix_come_and_go_separately() {
        let a = vrp("192.0.2.0/24", 24, 65001);
        let b = vrp("192.0.2.0/24", 24, 65002);
        let c = vrp("192.0.2.0/24", 28, 65001);
        let mut t = table(&[c, b, a]);
        assert_eq!(t.v4_len(), 3);
        // Listed by max-length, then AS, whatever the order they came in.
        let listed: Vec<Vrp> = t.iter_v4().map(|(v, _)| v).collect();
        assert_eq!(listed, [a, b, c]);

        // Unknown entries of a known prefix, and unknown prefixes.
        assert!(!t.remove(&vrp("192.0.2.0/24", 25, 65001), SOURCE_STATIC));
        assert!(!t.remove(&vrp("192.0.2.0/24", 24, 65003), SOURCE_STATIC));
        assert!(!t.remove(&vrp("192.0.3.0/24", 24, 65001), SOURCE_STATIC));
        assert!(!t.remove(&vrp("2001:db8::/32", 32, 65001), SOURCE_STATIC));
        assert_eq!(t.v4_len(), 3);

        assert!(t.remove(&a, SOURCE_STATIC));
        assert_eq!(state(&t, "192.0.2.0/24", 65001), Valid, "by the /28 entry");
        assert_eq!(state(&t, "192.0.2.0/24", 65002), Valid);
        assert!(t.remove(&c, SOURCE_STATIC));
        assert_eq!(state(&t, "192.0.2.0/24", 65001), Invalid);
        assert!(t.remove(&b, SOURCE_STATIC));
        assert_eq!(state(&t, "192.0.2.0/24", 65001), NotFound);
        assert_eq!((t.v4_len(), t.iter_v4().count()), (0, 0));
    }

    #[test]
    fn covering_lists_shortest_prefix_first() {
        let t = table(&[
            vrp("10.1.2.0/24", 24, 65004),
            vrp("10.0.0.0/8", 8, 65001),
            vrp("10.1.0.0/16", 24, 65002),
            vrp("10.2.0.0/16", 16, 65009),
            vrp("2001:db8::/32", 32, 65001),
        ]);
        let covering: Vec<String> = t
            .covering(net("10.1.2.0/25"))
            .iter()
            .map(|(v, _)| format!("{} {} {}", v.prefix, v.max_len, v.asn))
            .collect();
        assert_eq!(
            covering,
            [
                "10.0.0.0/8 8 65001",
                "10.1.0.0/16 24 65002",
                "10.1.2.0/24 24 65004"
            ]
        );
        // A prefix shorter than every VRP is covered by none of them.
        assert!(t.covering(net("10.0.0.0/7")).is_empty());
        assert_eq!(t.covering(net("2001:db8:1::/48")).len(), 1);
        assert_eq!((t.v4_len(), t.v6_len()), (4, 1));
    }

    #[test]
    fn the_database_is_read_through_its_lock() {
        let db = RpkiDb::default();
        assert!(
            db.write()
                .insert(vrp("192.0.2.0/24", 24, 65001), SOURCE_STATIC)
        );
        assert_eq!(
            db.read().validate(net("192.0.2.0/24"), OriginAs::As(65001)),
            Valid
        );
        // Two readers at once.
        let (a, b) = (db.read(), db.read());
        assert_eq!(a.v4_len() + b.v4_len(), 2);
    }
}
