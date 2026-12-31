//! BGP-side SRv6 SID function pool for per-VRF End.DT46 service SIDs.
//!
//! Mirrors [`crate::isis::srv6::ElibPool`] but carves from a
//! BGP-specific function band *below* the IS-IS ELIB range. If BGP and
//! IS-IS happen to draw SIDs from the same locator, a BGP per-VRF
//! End.DT46 function can then never collide with an IS-IS End.X
//! adjacency function (those start at `0xE000`). Function 0 is the
//! locator's node-SID address, so we start at `0x0040` and leave
//! `0x0001..0x003F` for operators.
//!
//! An operator can fix a VRF's function (`router bgp vrf <name>
//! segment-routing srv6 function <n>`), to anything from
//! [`BGP_SID_FIXED_FIRST`] up to the end of the band. The configured ones
//! are reserved: the pool gives them to nobody who does not ask by number.

use std::collections::BTreeSet;
use std::net::Ipv6Addr;

pub const BGP_SID_FIRST: u16 = 0x0040;
pub const BGP_SID_LAST: u16 = 0xDFFF;

/// The lowest function a VRF can be configured with: 0 is the node SID.
/// The highest is [`BGP_SID_LAST`], as in the YANG range of the leaf.
pub const BGP_SID_FIXED_FIRST: u16 = 1;

// Compile-time invariant: the BGP service-SID band must stay below the
// IS-IS ELIB range (and above function 0, the node SID) so a shared
// locator can never collide a BGP End.DT46 function with an IS-IS
// End.X function. A runtime `assert!` over consts would just be
// `clippy::assertions_on_constants`, so guard it at compile time.
#[allow(clippy::assertions_on_constants)]
const _: () = assert!(BGP_SID_FIRST > 0 && BGP_SID_LAST < crate::isis::srv6::ELIB_FIRST);

/// First-fit allocator over the BGP service-SID function band. Stable
/// across individual allocs / frees (a freed function is reused,
/// keeping `show` output steady) but reset wholesale when the
/// underlying locator prefix changes — every prior SID address is then
/// invalid.
#[derive(Debug, Default)]
pub struct BgpSidPool {
    used: BTreeSet<u16>,
    /// The functions the configuration gives to VRFs. Kept over a reset.
    reserved: BTreeSet<u16>,
}

impl BgpSidPool {
    pub fn new() -> Self {
        Self::default()
    }

    /// Take the lowest free function that is not reserved. `None` when the
    /// band is exhausted (`0xDFFF - 0x0040` entries — far past any
    /// realistic VRF count).
    pub fn allocate(&mut self) -> Option<u16> {
        let function = (BGP_SID_FIRST..=BGP_SID_LAST)
            .find(|f| !self.used.contains(f) && !self.reserved.contains(f))?;
        self.used.insert(function);
        Some(function)
    }

    /// Take `function` itself. `false` when it is in use.
    pub fn claim(&mut self, function: u16) -> bool {
        self.used.insert(function)
    }

    /// The functions the configuration gives to VRFs. One that is in use
    /// stays so: its holder has to be moved off it.
    pub fn set_reserved(&mut self, reserved: BTreeSet<u16>) {
        self.reserved = reserved;
    }

    pub fn is_reserved(&self, function: u16) -> bool {
        self.reserved.contains(&function)
    }

    pub fn release(&mut self, function: u16) {
        self.used.remove(&function);
    }

    /// Drop every allocation. Used when the locator prefix changes —
    /// every previously-issued End.DT46 address is invalidated, so the
    /// pool starts fresh and each VRF re-allocates under the new prefix.
    pub fn reset(&mut self) {
        self.used.clear();
    }

    pub fn is_used(&self, function: u16) -> bool {
        self.used.contains(&function)
    }
}

/// SRv6 egress-decap inputs threaded into a per-VRF spawn for an
/// `encapsulation srv6` VRF: the allocated End.DT46 SID address, the
/// locator function that produced it (preserved across kernel-ctx /
/// relabel respawns, freed back to [`BgpSidPool`] at despawn), and the
/// source locator name for the RIB SID-registry row. `None` (the whole
/// option) means MPLS mode, or an srv6 VRF spawned before its locator
/// resolved.
#[derive(Debug, Clone)]
pub struct Srv6VrfSid {
    pub addr: Ipv6Addr,
    pub function: u16,
    pub locator: String,
    /// The function is the one the VRF is configured with.
    pub fixed: bool,
}

impl Srv6VrfSid {
    /// The SID as the RIB installs it: a seg6local `End.DT46 vrftable`
    /// that looks the inner packet up in the VRF's table. The 16-byte SID
    /// is the full address (no transposition); `ifindex: 0` lets the RIB
    /// resolve a loopback oif, the same as IS-IS End / uN.
    pub fn rib_sid(&self, table_id: u32) -> crate::rib::Sid {
        use crate::rib::{SidAllocationType, SidBehavior, SidContext, SidOwner};
        crate::rib::Sid {
            addr: self.addr,
            behavior: SidBehavior::EndDT46,
            context: SidContext::None,
            owner: SidOwner::new("bgp", 0),
            locator: self.locator.clone(),
            allocation_type: if self.fixed {
                SidAllocationType::Explicit
            } else {
                SidAllocationType::Dynamic
            },
            ifindex: 0,
            nh6: None,
            structure: None,
            table_id,
            segs: Vec::new(),
            flavors: 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocate_starts_at_first_and_is_stable() {
        let mut pool = BgpSidPool::new();
        assert_eq!(pool.allocate(), Some(BGP_SID_FIRST));
        assert_eq!(pool.allocate(), Some(BGP_SID_FIRST + 1));
        assert_eq!(pool.allocate(), Some(BGP_SID_FIRST + 2));
    }

    #[test]
    fn release_lets_the_function_be_reused() {
        let mut pool = BgpSidPool::new();
        let a = pool.allocate().unwrap();
        let b = pool.allocate().unwrap();
        pool.release(a);
        // Lowest-free returns the just-freed `a`, not a third value.
        assert_eq!(pool.allocate(), Some(a));
        assert!(pool.is_used(b));
    }

    #[test]
    fn reset_clears_all_allocations() {
        let mut pool = BgpSidPool::new();
        let _ = pool.allocate();
        let _ = pool.allocate();
        pool.reset();
        assert_eq!(pool.allocate(), Some(BGP_SID_FIRST));
    }

    /// A reserved function is taken by number alone, below the band of the
    /// others too, and stays reserved over a reset.
    #[test]
    fn a_reserved_function_is_taken_by_number_alone() {
        let mut pool = BgpSidPool::new();
        pool.set_reserved([BGP_SID_FIXED_FIRST, BGP_SID_FIRST + 1].into());
        assert!(pool.claim(BGP_SID_FIXED_FIRST));
        assert!(!pool.claim(BGP_SID_FIXED_FIRST), "it is in use");
        assert_eq!(pool.allocate(), Some(BGP_SID_FIRST));
        assert_eq!(pool.allocate(), Some(BGP_SID_FIRST + 2));
        assert!(pool.claim(BGP_SID_FIRST + 1));

        pool.reset();
        assert_eq!(pool.allocate(), Some(BGP_SID_FIRST));
        assert_eq!(pool.allocate(), Some(BGP_SID_FIRST + 2));
    }
}
