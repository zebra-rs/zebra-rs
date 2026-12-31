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
//!
//! A function that is released is held for [`BGP_SID_HOLD`]: remote PEs
//! still send to the SID until they have the new routes, and what they send
//! must be dropped, not decapsulated for somebody else. Only the one that
//! had it can have it back before.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv6Addr;
use std::time::{Duration, Instant};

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

/// How long a released function is given to nobody else. The routes with the
/// new SID can take an advertisement interval (30 seconds by default toward
/// an eBGP neighbor) at each router on the way to the remote PE: this is
/// four of them.
pub const BGP_SID_HOLD: Duration = Duration::from_secs(120);

/// Whom a function is for, i.e. where the traffic for the SID ends up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SidUser {
    /// End.DT46 of a VRF.
    Vrf(String),
    /// End.DT2U of a VNI.
    Dt2u(u32),
    /// End.DT2M of a VNI.
    Dt2m(u32),
    /// End.DX2 or End.DX2V of a VPWS service.
    Vpws(String),
    /// End.DT6 of the global IPv6 unicast table.
    Ipv6Unicast,
}

#[derive(Debug)]
struct Held {
    user: SidUser,
    until: Instant,
}

/// First-fit allocator over the BGP service-SID function band. Stable
/// across individual allocs / frees (a freed function is reused once its
/// hold is over, keeping `show` output steady) but reset wholesale when the
/// underlying locator prefix changes — every prior SID address is then
/// invalid.
#[derive(Debug, Default)]
pub struct BgpSidPool {
    used: BTreeMap<u16, SidUser>,
    /// Released, and not over their hold.
    held: BTreeMap<u16, Held>,
    /// The functions the configuration gives to VRFs. Kept over a reset.
    reserved: BTreeSet<u16>,
}

impl BgpSidPool {
    pub fn new() -> Self {
        Self::default()
    }

    /// Take the lowest free function that is not reserved, for `user`.
    /// `None` when the band is exhausted (`0xDFFF - 0x0040` entries — far
    /// past any realistic VRF count).
    pub fn allocate(&mut self, user: SidUser) -> Option<u16> {
        let function = (BGP_SID_FIRST..=BGP_SID_LAST)
            .find(|f| !self.reserved.contains(f) && self.is_free_for(*f, &user))?;
        self.take(function, user);
        Some(function)
    }

    /// Take `function` itself, for `user`. `false` when it is in use, or
    /// held for another.
    pub fn claim(&mut self, function: u16, user: SidUser) -> bool {
        let free = self.is_free_for(function, &user);
        if free {
            self.take(function, user);
        }
        free
    }

    fn take(&mut self, function: u16, user: SidUser) {
        self.held.remove(&function);
        self.used.insert(function, user);
    }

    pub fn is_free_for(&self, function: u16, user: &SidUser) -> bool {
        !self.used.contains_key(&function)
            && self.held.get(&function).is_none_or(|h| h.user == *user)
    }

    /// The functions the configuration gives to VRFs. One that is in use
    /// stays so: its holder has to be moved off it.
    pub fn set_reserved(&mut self, reserved: BTreeSet<u16>) {
        self.reserved = reserved;
    }

    pub fn is_reserved(&self, function: u16) -> bool {
        self.reserved.contains(&function)
    }

    /// The SID is gone: hold its function.
    pub fn release(&mut self, function: u16) {
        if let Some(user) = self.used.remove(&function) {
            self.hold(function, user);
        }
    }

    /// Give back a function that no SID came of.
    pub fn cancel(&mut self, function: u16) {
        self.used.remove(&function);
    }

    fn hold(&mut self, function: u16, user: SidUser) {
        let until = Instant::now() + BGP_SID_HOLD;
        self.held.insert(function, Held { user, until });
    }

    /// Release every function. Used when the locator prefix changes —
    /// every previously-issued End.DT46 address is invalidated, so the
    /// pool starts fresh and each VRF re-allocates under the new prefix.
    /// They are held like any other: the old prefix can come back, when
    /// the locator was only away for a moment.
    pub fn reset(&mut self) {
        for (function, user) in std::mem::take(&mut self.used) {
            self.hold(function, user);
        }
    }

    /// Whether a hold is over at `now`.
    pub fn has_hold_over(&self, now: Instant) -> bool {
        self.held.values().any(|h| h.until <= now)
    }

    /// End the holds that are over at `now`.
    pub fn end_holds(&mut self, now: Instant) {
        self.held.retain(|_, h| h.until > now);
    }

    #[cfg(test)]
    pub fn is_used(&self, function: u16) -> bool {
        self.used.contains_key(&function)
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

    fn vrf(name: &str) -> SidUser {
        SidUser::Vrf(name.to_string())
    }

    #[test]
    fn allocate_starts_at_first_and_is_stable() {
        let mut pool = BgpSidPool::new();
        assert_eq!(pool.allocate(vrf("a")), Some(BGP_SID_FIRST));
        assert_eq!(pool.allocate(vrf("b")), Some(BGP_SID_FIRST + 1));
        assert_eq!(pool.allocate(vrf("c")), Some(BGP_SID_FIRST + 2));
    }

    /// Traffic for the SID of `a` still comes in: nobody else gets its
    /// function, by allocation or by number, until the hold is over.
    #[test]
    fn a_released_function_is_held_for_its_last_user() {
        let mut pool = BgpSidPool::new();
        let a = pool.allocate(vrf("a")).unwrap();
        let b = pool.allocate(vrf("b")).unwrap();
        pool.release(a);
        assert!(!pool.is_used(a));
        assert!(!pool.claim(a, vrf("c")));
        assert_eq!(pool.allocate(vrf("c")), Some(b + 1));

        assert_eq!(pool.allocate(vrf("a")), Some(a), "it can have it back");
        pool.release(a);
        assert!(pool.claim(a, vrf("a")));
        pool.release(a);

        let now = Instant::now();
        assert!(!pool.has_hold_over(now));
        pool.end_holds(now);
        assert!(!pool.is_free_for(a, &vrf("d")));
        let later = now + BGP_SID_HOLD;
        assert!(pool.has_hold_over(later));
        pool.end_holds(later);
        assert!(!pool.has_hold_over(later));
        assert_eq!(pool.allocate(vrf("d")), Some(a));
        assert!(pool.is_used(b));
    }

    /// The same number for a VRF and for two kinds of a VNI's SIDs is not
    /// the same user.
    #[test]
    fn users_of_another_kind_are_others() {
        for user in [SidUser::Dt2m(7), SidUser::Vpws("7".into()), vrf("7")] {
            let mut pool = BgpSidPool::new();
            let function = pool.allocate(SidUser::Dt2u(7)).unwrap();
            pool.release(function);
            assert!(!pool.claim(function, user));
        }
    }

    #[test]
    fn a_function_that_became_no_sid_is_not_held() {
        let mut pool = BgpSidPool::new();
        let a = pool.allocate(vrf("a")).unwrap();
        pool.cancel(a);
        assert_eq!(pool.allocate(vrf("b")), Some(a));
    }

    /// Whatever the order they ask in after a reset, each gets its own.
    #[test]
    fn a_reset_releases_all_and_mixes_nothing_up() {
        let mut pool = BgpSidPool::new();
        let a = pool.allocate(vrf("a")).unwrap();
        let b = pool.allocate(vrf("b")).unwrap();
        pool.reset();
        assert!(!pool.is_used(a) && !pool.is_used(b));
        assert_eq!(pool.allocate(vrf("c")), Some(b + 1));
        assert_eq!(pool.allocate(vrf("b")), Some(b));
        assert_eq!(pool.allocate(vrf("a")), Some(a));
    }

    /// A reserved function is taken by number alone, below the band of the
    /// others too, and stays reserved over a reset.
    #[test]
    fn a_reserved_function_is_taken_by_number_alone() {
        let mut pool = BgpSidPool::new();
        pool.set_reserved([BGP_SID_FIXED_FIRST, BGP_SID_FIRST + 1].into());
        assert!(pool.claim(BGP_SID_FIXED_FIRST, vrf("a")));
        assert!(!pool.claim(BGP_SID_FIXED_FIRST, vrf("a")), "it is in use");
        assert_eq!(pool.allocate(vrf("a")), Some(BGP_SID_FIRST));
        assert_eq!(pool.allocate(vrf("a")), Some(BGP_SID_FIRST + 2));
        assert!(pool.claim(BGP_SID_FIRST + 1, vrf("a")));

        pool.reset();
        assert_eq!(pool.allocate(vrf("a")), Some(BGP_SID_FIRST));
        assert_eq!(pool.allocate(vrf("a")), Some(BGP_SID_FIRST + 2));
    }
}
