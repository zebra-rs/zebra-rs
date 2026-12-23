use std::cmp::Ordering;
use std::time::Instant;

use crate::fib::FibHandle;

use super::nexthop::{Group, GroupTrait, NexthopUni};
use super::{Nexthop, NexthopMap, NexthopMember, NexthopMulti, RibSubType, RibType};

pub type RibEntries = Vec<RibEntry>;

#[derive(Debug, Clone, serde::Serialize)]
pub struct RibEntry {
    pub rtype: RibType,
    pub rsubtype: RibSubType,
    pub selected: bool,
    pub fib: bool,
    /// The forwarding plane confirmed this route is programmed.
    ///
    /// Distinct from `fib`, which means "we installed it in the kernel".
    /// On SONiC the kernel is not the forwarding plane — the ASIC is —
    /// and the two can disagree: a route can be in the kernel while
    /// orchagent has not yet programmed it, which is exactly the window
    /// `bgp suppress-fib-pending` exists to cover. Set from
    /// `FibMessage::RouteOffload`; always false where no forwarding
    /// agent reports back.
    pub offloaded: bool,
    pub valid: bool,
    /// A route an earlier run of zebra-rs left in the kernel, found by
    /// the startup dump (a graceful restart or a crash stopped it without
    /// withdrawing it). It keeps its protocol's `rtype`, so the protocol's
    /// own route for the prefix replaces it, but it is already in the
    /// kernel and is never programmed: it is no `is_protocol` route. It
    /// leaves the kernel by `FibHandle::route_del_leftover`, when
    /// replaced, outranked or swept (`Message::SweepStale`).
    pub stale: bool,
    /// A kernel route that joins the routes already at its priority
    /// instead of replacing them: an IPv4 `NLM_F_APPEND`, or any IPv4
    /// route the startup dump lists (the kernel keeps same-priority IPv4
    /// routes side by side; only the first forwards). Set by the FIB
    /// decoder; meaningless on any other entry.
    #[serde(skip)]
    pub kernel_append: bool,
    /// A kernel route that goes through a next-hop object (`ip route add
    /// ... nhid`), which outlives other losses of an interface than one
    /// with next hops of its own (`rib::link_loss`). Set by the FIB
    /// decoder; meaningless on any other entry.
    #[serde(skip)]
    pub kernel_object: bool,
    pub distance: u8,
    pub metric: u32,
    pub nexthop: Nexthop,

    // Connected RIB's ifindex.
    pub ifindex: u32,

    /// Wall-clock-ish stamp of when this entry was first created in
    /// the RIB. Used by the show callback to render the "uptime"
    /// column (`02:41:03` / `2d18h29m`). Replacing the entry resets
    /// it; in-place mutation does not. `Instant` is monotonic, so we
    /// don't claim it survives suspend/resume — that's an acceptable
    /// approximation for operator-facing route ages.
    #[serde(skip)]
    pub time: Instant,
}

impl RibEntry {
    pub fn new(rtype: RibType) -> Self {
        Self {
            rtype,
            rsubtype: RibSubType::Default,
            selected: false,
            fib: false,
            offloaded: false,
            valid: false,
            stale: false,
            kernel_append: false,
            kernel_object: false,
            distance: 0,
            metric: 0,
            nexthop: Nexthop::default(),
            ifindex: 0,
            time: Instant::now(),
        }
    }

    pub fn is_connected(&self) -> bool {
        self.rtype == RibType::Connected
    }

    /// The interface whose link this route's destinations are on: they are
    /// neighbors there, and a next hop among them needs no further route.
    ///
    /// That is a connected route, and a route another program added out of
    /// an interface with no gateway (`ip route add 10.244.0.12 dev lxc0`),
    /// for which the FIB decoder names the interface in `Nexthop::Link`.
    pub fn on_link(&self) -> Option<u32> {
        let ifindex = match (self.rtype, &self.nexthop) {
            (RibType::Connected, _) => self.ifindex,
            (RibType::Kernel | RibType::Dhcp, Nexthop::Link(ifindex)) if !self.stale => *ifindex,
            _ => 0,
        };
        (ifindex != 0).then_some(ifindex)
    }

    pub fn set_valid(&mut self, valid: bool) {
        self.valid = valid;
    }

    pub fn is_valid(&self) -> bool {
        self.valid
    }

    pub fn is_protocol(&self) -> bool {
        matches!(
            self.rtype,
            RibType::Static
                | RibType::Ospf
                | RibType::Isis
                | RibType::Bgp
                | RibType::DhcpClient
                | RibType::Ra
        ) && !self.stale
    }

    pub fn is_fib(&self) -> bool {
        self.fib
    }

    pub fn set_fib(&mut self, fib: bool) {
        self.fib = fib;
    }

    pub fn is_selected(&self) -> bool {
        self.selected
    }

    /// The order the RIB prefers routes at one prefix in: distance, then
    /// metric, then protocol. Selection takes the least
    /// (`route::rib_next`), and nexthop resolution tries them in it, so
    /// that a gateway resolves through the route the RIB installed.
    ///
    /// A kernel route comes before the connected one, except one with no
    /// gateway: a program that adds the subnet of an interface once more
    /// (`ip route append`) does not take the prefix from the interface.
    pub fn preference(&self, other: &Self) -> Ordering {
        let protocol = |e: &Self| match e.rtype {
            RibType::Kernel if e.on_link().is_some() => (RibType::Connected.u8(), 1),
            rtype => (rtype.u8(), 0),
        };
        self.distance
            .cmp(&other.distance)
            .then(self.metric.cmp(&other.metric))
            .then(protocol(self).cmp(&protocol(other)))
    }

    pub fn set_selected(&mut self, selected: bool) {
        self.selected = selected;
    }

    pub fn selected(&self) -> String {
        let selected = if self.selected { '>' } else { ' ' };
        let fib = if self.fib { '*' } else { ' ' };
        format!("{}{}", fib, selected)
    }

    pub fn is_valid_nexthop(&self, nmap: &NexthopMap) -> bool {
        match &self.nexthop {
            Nexthop::Uni(uni) => nmap.get(uni.gid).is_some_and(|group| group.is_valid()),
            Nexthop::Multi(multi) => multi
                .nexthops
                .iter()
                .any(|nhop| nmap.get(nhop.gid).is_some_and(|group| group.is_valid())),
            Nexthop::List(pro) => pro
                .iter_unis()
                .any(|nhop| nmap.get(nhop.gid).is_some_and(|group| group.is_valid())),
            Nexthop::Protect(pro) => pro
                .iter_unis()
                .any(|nhop| nmap.get(nhop.gid).is_some_and(|group| group.is_valid())),
            // A discard route is self-contained — no gateway to
            // resolve, so it is always installable.
            Nexthop::Blackhole(_) => true,
            _ => false,
        }
    }

    pub async fn nexthop_sync(&mut self, nmap: &mut NexthopMap, fib: &FibHandle) {
        if let Nexthop::Uni(uni) = &mut self.nexthop {
            uni_group_sync(uni, nmap, fib).await;
        }
        if let Nexthop::Multi(multi) = &mut self.nexthop {
            for uni in multi.nexthops.iter_mut() {
                uni_group_sync(uni, nmap, fib).await;
            }
            multi_group_sync(multi, nmap, fib).await;
        }
        if let Nexthop::List(pro) = &mut self.nexthop {
            for member in pro.nexthops.iter_mut() {
                member_group_sync(member, nmap, fib).await;
            }
        }
        if let Nexthop::Protect(pro) = &mut self.nexthop {
            for member in pro.members_mut() {
                member_group_sync(member, nmap, fib).await;
            }
            // The indirection group references the primary member's
            // kernel object, so it must install after the members.
            protect_group_sync(pro.gid, nmap, fib).await;
        }
    }

    pub async fn nexthop_unsync(&mut self, nmap: &mut NexthopMap, fib: &FibHandle) {
        if !self.is_protocol() {
            return;
        }
        match &self.nexthop {
            // No kernel nexthop group backs a Link or Blackhole route,
            // so there is nothing to unsync.
            Nexthop::Link(_) | Nexthop::Blackhole(_) => {}
            Nexthop::Uni(uni) => {
                // println!(" uni {}", uni.addr);
                self.handle_nexthop_group(nmap, fib, uni.gid).await;
            }
            Nexthop::Multi(multi) => {
                // println!(" multi");
                self.handle_nexthop_group(nmap, fib, multi.gid).await;
                for uni in &multi.nexthops {
                    // println!(" multi {}", uni.addr);
                    self.handle_nexthop_group(nmap, fib, uni.gid).await;
                }
            }
            Nexthop::List(pro) => {
                for member in &pro.nexthops {
                    self.member_nexthop_unsync(member, nmap, fib).await;
                }
            }
            Nexthop::Protect(pro) => {
                // Drop the indirection group before its members so
                // member deletion can't cascade-empty it in the
                // kernel out from under the explicit delete.
                if pro.gid != 0 {
                    self.handle_nexthop_group(nmap, fib, pro.gid).await;
                }
                for member in pro.members() {
                    self.member_nexthop_unsync(member, nmap, fib).await;
                }
            }
        }
    }

    async fn member_nexthop_unsync(
        &self,
        member: &NexthopMember,
        nmap: &mut NexthopMap,
        fib: &FibHandle,
    ) {
        match member {
            NexthopMember::Uni(uni) => {
                self.handle_nexthop_group(nmap, fib, uni.gid).await;
            }
            NexthopMember::Multi(multi) => {
                self.handle_nexthop_group(nmap, fib, multi.gid).await;
                for uni in &multi.nexthops {
                    self.handle_nexthop_group(nmap, fib, uni.gid).await;
                }
            }
        }
    }

    async fn handle_nexthop_group(&self, nmap: &mut NexthopMap, fib: &FibHandle, gid: usize) {
        if let Some(group) = nmap.get_mut(gid) {
            // println!(" refcnt {} -> {}", group.refcnt(), group.refcnt() - 1);
            group.refcnt_dec();
            if group.refcnt() == 0 {
                // If ref count is zero and the nexthop is installed, remove it from FIB
                if group.is_installed() {
                    fib.nexthop_del(group).await;
                }
                // Remove nexthop group since it's no longer referenced
                nmap.remove(gid);
            }
        }
    }
}

async fn uni_group_sync(uni: &NexthopUni, nmap: &mut NexthopMap, fib: &FibHandle) {
    let Some(group) = nmap.get_mut(uni.gid) else {
        return;
    };
    if !group.is_valid() || group.is_installed() {
        return;
    }
    let installed = fib.nexthop_add(group).await;
    group.set_installed(installed);
    // The deferred resolve sends a gateway again when it is on another
    // link than this, so record the link it went on.
    if installed && let Group::Uni(g) = group {
        g.ifindex_sent = g.ifindex();
    }
}

/// Install the protection indirection group once it's valid — same
/// gate as the Uni/Multi sync helpers. `gid == 0` means no
/// indirection was allocated (Multi primary).
async fn protect_group_sync(gid: usize, nmap: &mut NexthopMap, fib: &FibHandle) {
    if gid == 0 {
        return;
    }
    let Some(group) = nmap.get_mut(gid) else {
        return;
    };
    if !group.is_valid() || group.is_installed() {
        return;
    }
    let installed = fib.nexthop_add(group).await;
    group.set_installed(installed);
}

async fn member_group_sync(member: &mut NexthopMember, nmap: &mut NexthopMap, fib: &FibHandle) {
    match member {
        NexthopMember::Uni(uni) => uni_group_sync(uni, nmap, fib).await,
        NexthopMember::Multi(multi) => {
            for uni in multi.nexthops.iter_mut() {
                uni_group_sync(uni, nmap, fib).await;
            }
            multi_group_sync(multi, nmap, fib).await;
        }
    }
}

async fn multi_group_sync(multi: &NexthopMulti, nmap: &mut NexthopMap, fib: &FibHandle) {
    let Some(group) = nmap.get_mut(multi.gid) else {
        return;
    };
    if !group.is_valid() || group.is_installed() {
        return;
    }
    let installed = fib.nexthop_add(group).await;
    group.set_installed(installed);
}

impl PartialEq for RibEntry {
    fn eq(&self, other: &Self) -> bool {
        self.distance == other.distance && self.metric == other.metric
    }
}

impl PartialOrd for RibEntry {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        self.distance.partial_cmp(&other.distance).and_then(|ord| {
            if ord == Ordering::Equal {
                self.metric.partial_cmp(&other.metric)
            } else {
                Some(ord)
            }
        })
    }
}

/// Apply a forwarding-plane verdict to a prefix's entries.
///
/// Only *selected* entries are marked. A prefix can hold several
/// entries — one per protocol, at different administrative distances —
/// but only the selected one was ever installed, so it is the only one
/// the verdict describes. Marking the others would claim the ASIC
/// programmed a route it never saw.
pub fn mark_selected_offloaded(entries: &mut RibEntries, success: bool) {
    for entry in entries.iter_mut().filter(|e| e.is_selected()) {
        entry.offloaded = success;
    }
}

#[cfg(test)]
mod offload_tests {
    use super::*;

    fn entry(rtype: RibType, selected: bool) -> RibEntry {
        let mut e = RibEntry::new(rtype);
        e.selected = selected;
        e
    }

    #[test]
    fn marks_only_the_selected_entry() {
        let mut entries: RibEntries = vec![
            entry(RibType::Bgp, true),
            entry(RibType::Static, false),
            entry(RibType::Ospf, false),
        ];
        mark_selected_offloaded(&mut entries, true);
        assert!(entries[0].offloaded, "selected entry should be marked");
        assert!(!entries[1].offloaded, "unselected entry must not be marked");
        assert!(!entries[2].offloaded, "unselected entry must not be marked");
    }

    /// A failure verdict clears the flag rather than leaving a stale
    /// success behind — otherwise a prefix that stopped being programmed
    /// would still look advertisable.
    #[test]
    fn failure_clears_a_previous_success() {
        let mut entries: RibEntries = vec![entry(RibType::Bgp, true)];
        mark_selected_offloaded(&mut entries, true);
        assert!(entries[0].offloaded);
        mark_selected_offloaded(&mut entries, false);
        assert!(!entries[0].offloaded);
    }

    #[test]
    fn no_selected_entry_is_a_no_op() {
        let mut entries: RibEntries = vec![entry(RibType::Bgp, false)];
        mark_selected_offloaded(&mut entries, true);
        assert!(!entries[0].offloaded);
    }
}
