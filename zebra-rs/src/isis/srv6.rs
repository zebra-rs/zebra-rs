//! IS-IS-side SRv6 helpers — the per-instance ELIB function pool used
//! to allocate End.X (adjacency) SIDs, and the bit math that turns a
//! locator prefix + 16-bit function into a full SID address.

use std::collections::BTreeSet;
use std::net::Ipv6Addr;

use ipnet::Ipv6Net;

use super::graph::ReachTopology;

/// ELIB (Explicit allocation Locator-block Information Block) function
/// range. RFC 9352 reserves the upper half of the 16-bit function space
/// for explicit allocations; we start at 0xE000 and grow upward, which
/// leaves the lower 0x0000-0xDFFF range for static / operator-reserved
/// SIDs.
pub const ELIB_FIRST: u16 = 0xE000;
pub const ELIB_LAST: u16 = 0xFFFF;

/// First-fit allocator over the ELIB function range. Stable across
/// individual allocs and frees (same function gets reused after a free,
/// minimizing churn in show output) but not across pool resets — when
/// the underlying locator's prefix changes we deliberately throw the
/// pool away and re-seed from ELIB_FIRST.
#[derive(Debug, Default)]
pub struct ElibPool {
    used: BTreeSet<u16>,
}

impl ElibPool {
    pub fn new() -> Self {
        Self {
            used: BTreeSet::new(),
        }
    }

    /// Take the lowest free function. Returns `None` when the entire
    /// ELIB range is exhausted (8192 entries — well past any realistic
    /// adjacency count, but bounded so we never spin forever).
    pub fn allocate(&mut self) -> Option<u16> {
        let mut candidate = ELIB_FIRST;
        for &used in self.used.iter() {
            if used != candidate {
                break;
            }
            if candidate == ELIB_LAST {
                return None;
            }
            candidate += 1;
        }
        self.used.insert(candidate);
        Some(candidate)
    }

    pub fn release(&mut self, function: u16) {
        self.used.remove(&function);
    }

    /// Drop every allocation. Used when the underlying locator changes
    /// — every previously-issued End.X address is invalidated, so the
    /// pool starts fresh and waiting Hellos re-allocate.
    pub fn reset(&mut self) {
        self.used.clear();
    }

    #[cfg(test)]
    pub fn is_used(&self, function: u16) -> bool {
        self.used.contains(&function)
    }
}

/// Build a full SID address by placing the 16-bit function immediately
/// after the locator's prefix bits. Returns `None` when the prefix is
/// too long to fit a 16-bit function (prefix length > 112).
///
/// The function bits land in the hextet right after the prefix; bits
/// past the prefix length in the operator's prefix value are zeroed
/// before the OR, so a stray host bit can't shift the result.
///
/// Examples:
///   2001:db8:a::/48      + 0xE000 → 2001:db8:a:e000::
///   2001:db8:a:2::/64    + 0xE000 → 2001:db8:a:2:e000::
///   2001:db8::/32        + 0xE000 → 2001:db8:e000::
pub fn function_addr(prefix: Ipv6Net, function: u16) -> Option<Ipv6Addr> {
    let plen = prefix.prefix_len() as u32;
    if plen + 16 > 128 {
        return None;
    }
    let base: u128 = u128::from(prefix.network());
    let shift = 128 - plen - 16;
    Some(Ipv6Addr::from(base | ((function as u128) << shift)))
}

/// Build the LIB (compressed-shape) address of a uA: the 16-bit
/// function placed immediately after the locator BLOCK — no
/// locator-node bits. This is how the uA appears as the carrier's
/// active uSID after the owner's uN shift, so it's the address the
/// flavored End.X FIB twin anchors at. Returns `None` when the block
/// is too long to fit a 16-bit function.
///
/// Example: locator fcbb:bbbb:5::/48 (LB 32) + 0xE003 →
/// fcbb:bbbb:e003:: — note the node id (5) is gone.
pub fn lib_addr(prefix: Ipv6Net, lb_bits: u8, function: u16) -> Option<Ipv6Addr> {
    let lb = lb_bits as u32;
    if lb + 16 > 128 {
        return None;
    }
    let base: u128 = u128::from(prefix.network());
    let block_mask: u128 = if lb == 0 { 0 } else { u128::MAX << (128 - lb) };
    let shift = 128 - lb - 16;
    Some(Ipv6Addr::from(
        (base & block_mask) | ((function as u128) << shift),
    ))
}

/// A peer's SRv6 End SID as learned from its SRv6 Locator TLV —
/// the SID plus the endpoint behavior and SID structure needed to
/// decide NEXT-C-SID carrier membership when encoding repair lists.
#[derive(Debug, Clone, PartialEq)]
pub struct Srv6EndSidInfo {
    pub sid: Ipv6Addr,
    pub behavior: isis_packet::Behavior,
    pub structure: Option<isis_packet::IsisSub2SidStructure>,
}

/// A peer's algorithm-0 node End SID in each topology: an End SID is of
/// the topology of the SRv6 Locator TLV it is in (RFC 9352 §7.2). Each is
/// the first one advertised in its topology.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Srv6EndSids {
    /// From the TLVs with MTID 0.
    pub base: Option<Srv6EndSidInfo>,
    /// From the TLVs with MTID 2 (IPv6 unicast).
    pub mt2: Option<Srv6EndSidInfo>,
    /// Base locators excluded from base SPF may still have a covering
    /// MT 2 prefix. Keep these candidates separate from usable base SIDs.
    pub excluded_base: Vec<Srv6EndSidInfo>,
}

impl Srv6EndSids {
    pub fn get(&self, topology: ReachTopology) -> Option<&Srv6EndSidInfo> {
        match topology {
            ReachTopology::Base => self.base.as_ref(),
            ReachTopology::Mt2 => self.mt2.as_ref(),
        }
    }

    /// Records the End SID of one more SRv6 Locator TLV entry, in a TLV
    /// with `mtid`. One of a topology we do not compute is left out.
    pub fn learn(&mut self, mtid: u16, end: Option<Srv6EndSidInfo>) {
        let slot = match mtid {
            0 => &mut self.base,
            2 => &mut self.mt2,
            _ => return,
        };
        if slot.is_none() {
            *slot = end;
        }
    }

    pub fn is_empty(&self) -> bool {
        self.base.is_none() && self.mt2.is_none() && self.excluded_base.is_empty()
    }
}

/// A peer's per-Flexible-Algorithm SRv6 locators as learned from its
/// SRv6 Locator TLVs (RFC 9352 §7.1) with Algorithm in 128..=255: every
/// locator prefix of the algorithm (each a destination the per-algo IPv6
/// RIB routes to over the algo-N constrained topology, RFC 9352 §5), plus
/// the first node End SID advertised under them (for colour / SR-policy
/// headend encapsulation), if any.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Srv6AlgoLoc {
    pub locators: Vec<Ipv6Net>,
    pub end: Option<Srv6EndSidInfo>,
}

impl Srv6AlgoLoc {
    /// Records one more SRv6 Locator TLV entry of the algorithm: `locator`
    /// joins `locators` unless already there, and `end` becomes the node
    /// End SID unless an earlier entry gave one.
    pub fn learn(&mut self, locator: Ipv6Net, end: Option<Srv6EndSidInfo>) {
        if !self.locators.contains(&locator) {
            self.locators.push(locator);
        }
        if self.end.is_none() {
            self.end = end;
        }
    }
}

/// A peer's locators of one Flexible Algorithm in each topology. RFC 9350
/// §14.2: "the paths to the locator prefix MUST be calculated using the
/// specified Flex-Algorithm in the associated topology."
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Srv6AlgoLocs {
    /// From the TLVs with MTID 0.
    pub base: Srv6AlgoLoc,
    /// From the TLVs with MTID 2 (IPv6 unicast).
    pub mt2: Srv6AlgoLoc,
}

impl Srv6AlgoLocs {
    pub fn get(&self, topology: ReachTopology) -> &Srv6AlgoLoc {
        match topology {
            ReachTopology::Base => &self.base,
            ReachTopology::Mt2 => &self.mt2,
        }
    }

    pub fn get_mut(&mut self, topology: ReachTopology) -> &mut Srv6AlgoLoc {
        match topology {
            ReachTopology::Base => &mut self.base,
            ReachTopology::Mt2 => &mut self.mt2,
        }
    }

    /// The locators this router routes in `topology`, with the End SID to
    /// use there. `mt2_enabled` says whether it computes the algorithm in
    /// MT 2: a locator that is in both topologies is then routed in MT 2,
    /// as every IPv6 prefix is, and not in the base topology.
    pub fn routed(&self, topology: ReachTopology, mt2_enabled: bool) -> Srv6AlgoLoc {
        let mut loc = self.get(topology).clone();
        if topology == ReachTopology::Base && mt2_enabled {
            loc.locators.retain(|l| !self.mt2.locators.contains(l));
            loc.end = loc
                .end
                .filter(|end| loc.locators.iter().any(|l| l.contains(&end.sid)));
        }
        loc
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocator_starts_at_elib_first() {
        let mut pool = ElibPool::new();
        assert_eq!(pool.allocate(), Some(0xE000));
    }

    #[test]
    fn allocator_returns_lowest_free_after_release() {
        // Releasing the bottom hole should not skip it on the next
        // alloc — the show table values stay stable across short
        // up/down churn.
        let mut pool = ElibPool::new();
        let a = pool.allocate().unwrap();
        let b = pool.allocate().unwrap();
        let c = pool.allocate().unwrap();
        assert_eq!((a, b, c), (0xE000, 0xE001, 0xE002));
        pool.release(b);
        assert_eq!(pool.allocate(), Some(0xE001));
    }

    #[test]
    fn allocator_reset_returns_to_elib_first() {
        let mut pool = ElibPool::new();
        let _ = pool.allocate();
        let _ = pool.allocate();
        pool.reset();
        assert_eq!(pool.allocate(), Some(0xE000));
        assert!(!pool.is_used(0xE001));
    }

    // The LIB form drops the locator-node bits: function right after
    // the block, exactly where a carrier exposes it post-uN-shift.
    #[test]
    fn lib_addr_places_function_after_block() {
        let prefix: Ipv6Net = "fcbb:bbbb:5::/48".parse().unwrap();
        let sid = lib_addr(prefix, 32, 0xE003).unwrap();
        assert_eq!(sid, "fcbb:bbbb:e003::".parse::<Ipv6Addr>().unwrap());
    }

    // Host bits beyond the block must not leak into the LIB address.
    #[test]
    fn lib_addr_masks_node_bits_out_of_the_block() {
        let prefix: Ipv6Net = "fcbb:bbbb:ffff::/48".parse().unwrap();
        let sid = lib_addr(prefix, 32, 0x0001).unwrap();
        assert_eq!(sid, "fcbb:bbbb:1::".parse::<Ipv6Addr>().unwrap());
    }

    #[test]
    fn lib_addr_rejects_block_too_long_for_function() {
        let prefix: Ipv6Net = "fcbb::/128".parse().unwrap();
        assert_eq!(lib_addr(prefix, 120, 0xE000), None);
    }

    #[test]
    fn function_addr_places_function_after_48_bit_prefix() {
        let prefix: Ipv6Net = "2001:db8:a::/48".parse().unwrap();
        let sid = function_addr(prefix, 0xE000).unwrap();
        assert_eq!(sid, "2001:db8:a:e000::".parse::<Ipv6Addr>().unwrap());
    }

    #[test]
    fn function_addr_places_function_after_64_bit_prefix() {
        // /64 puts function bits in the 5th hextet, so 0xE000 lands
        // right where operators expect it for a typical "::E000" SID.
        let prefix: Ipv6Net = "2001:db8:a:2::/64".parse().unwrap();
        let sid = function_addr(prefix, 0xE000).unwrap();
        assert_eq!(sid, "2001:db8:a:2:e000::".parse::<Ipv6Addr>().unwrap());
    }

    #[test]
    fn function_addr_zeros_host_bits_in_prefix() {
        // Even if an operator typoed the prefix with host bits set, the
        // SID computation should reduce to the network address first.
        // /48 zeros every hextet from the 4th onward — including the
        // ":2" the operator wrote — so function 0x0001 lands at the
        // 4th hextet of the canonical network address.
        let prefix: Ipv6Net = "2001:db8:a:2::/48".parse().unwrap();
        let sid = function_addr(prefix, 0x0001).unwrap();
        assert_eq!(sid, "2001:db8:a:1::".parse::<Ipv6Addr>().unwrap());
    }

    #[test]
    fn function_addr_rejects_prefix_too_long_for_function() {
        let prefix: Ipv6Net = "2001:db8::/120".parse().unwrap();
        assert_eq!(function_addr(prefix, 0xE000), None);
    }
}
