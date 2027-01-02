use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use prefix_trie::PrefixMap;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ops::RangeInclusive;
use std::time::{Duration, Instant};

use crate::fib::FibHandle;
use crate::rib::resolve::{ResolveOpt, rib_on_link, rib_on_link_v6, rib_resolve, rib_resolve_v6};
use crate::rib::util::IpNetExt;
use crate::rib::{Link, LinkFlagsExt, Nexthop};

use super::entry::RibEntry;
use super::inst::{IlmEntry, IlmType, RT_TABLE_MAIN, Rib};
use super::nexthop::NexthopUni;
use super::{
    Group, GroupTrait, NexthopList, NexthopMap, NexthopMember, NexthopMulti, NexthopProtect,
    ProtectActive, RibEntries, RibType,
};
use std::net::IpAddr;

/// Hold-down policy for kernel-driven address recovery.
///
/// If a configured address is deleted by an external actor (NetworkManager,
/// dhcpcd, an operator script, …) zebra-rs re-installs it from
/// `FibMessage::DelAddr`. To avoid an infinite delete/re-install loop with
/// a misbehaving peer, we track recent deletions per (ifindex, prefix) and
/// suppress recovery for `RECOVERY_COOLDOWN` once we see
/// `RECOVERY_BURST_THRESHOLD` events within `RECOVERY_WINDOW`.
pub const RECOVERY_WINDOW: Duration = Duration::from_secs(60);
pub const RECOVERY_BURST_THRESHOLD: usize = 3;
pub const RECOVERY_COOLDOWN: Duration = Duration::from_secs(600);

#[derive(Debug, Default)]
pub struct AddrRecoveryState {
    /// Timestamps of recent kernel DelAddr events for this address.
    /// Only entries within `RECOVERY_WINDOW` of the current call are kept.
    pub history: VecDeque<Instant>,
    /// When set, recovery is suspended until this instant. Cleared on the
    /// next decision after expiry.
    pub suppressed_until: Option<Instant>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum RecoveryDecision {
    /// Proceed with re-installing this address to the kernel.
    Recover,
    /// Skip recovery. The reason carries why so the caller can log it.
    Suppress(SuppressReason),
}

#[derive(Debug, PartialEq, Eq)]
pub enum SuppressReason {
    /// Cool-down was already active when this call arrived.
    AlreadySuppressed,
    /// This call pushed the history past `RECOVERY_BURST_THRESHOLD`;
    /// cool-down has just started.
    JustTripped,
}

/// Pure decision: would we recover this address right now? Mutates
/// `state` to record the event and may set `suppressed_until`. Pulled
/// out of the `Rib` so unit tests don't need a `FibHandle`.
pub fn addr_recover_decide(state: &mut AddrRecoveryState, now: Instant) -> RecoveryDecision {
    // Already in cool-down.
    if let Some(until) = state.suppressed_until {
        if until > now {
            return RecoveryDecision::Suppress(SuppressReason::AlreadySuppressed);
        }
        // Cool-down expired — reset and treat this call like a fresh
        // first event after silence.
        state.suppressed_until = None;
        state.history.clear();
    }

    // Drop events outside the rolling window.
    let cutoff = now.checked_sub(RECOVERY_WINDOW).unwrap_or(now);
    while let Some(front) = state.history.front() {
        if *front < cutoff {
            state.history.pop_front();
        } else {
            break;
        }
    }

    state.history.push_back(now);

    if state.history.len() >= RECOVERY_BURST_THRESHOLD {
        state.suppressed_until = Some(now + RECOVERY_COOLDOWN);
        return RecoveryDecision::Suppress(SuppressReason::JustTripped);
    }

    RecoveryDecision::Recover
}

impl Rib {
    /// Upgrade path: zebra-rs once installed statics as `RTPROT_STATIC`.
    /// When the static config installs a route the startup dump found in
    /// that form (same table, prefix and priority), the kernel route is
    /// that earlier static: drop its kernel entry, so the static's install
    /// takes it over in place (`NLM_F_REPLACE`) as `RTPROT_ZEBRA`. Only
    /// until the leftover sweep; after that such a route is an operator's.
    ///
    /// Returns what the install does not replace, for
    /// [`Self::legacy_statics_del`]: in the table of a VRF the earlier run
    /// put the static at its metric, and this one may not
    /// ([`kernel_priorities`]).
    #[must_use]
    pub(super) fn adopt_legacy_static(
        &mut self,
        table_id: u32,
        prefix: IpNet,
        entry: &RibEntry,
    ) -> Vec<RibEntry> {
        let mut moved = Vec::new();
        if entry.rtype != RibType::Static || self.legacy_statics.is_empty() {
            return moved;
        }
        let v6 = matches!(prefix, IpNet::V6(_));
        let replaced = kernel_priorities(entry, v6, table_id);
        let mut earlier = entry.clone();
        earlier.stale = true;
        let mut priorities = kernel_priorities(&earlier, v6, table_id);
        priorities.extend(&replaced);
        for priority in priorities {
            if !self.legacy_statics.remove(&(table_id, prefix, priority)) {
                continue;
            }
            let entries = match prefix {
                IpNet::V4(p) if table_id == RT_TABLE_MAIN => self.table.get_mut(&p),
                IpNet::V6(p) if table_id == RT_TABLE_MAIN => self.table_v6.get_mut(&p),
                IpNet::V4(p) => self
                    .vrf_tables
                    .get_mut(&table_id)
                    .and_then(|t| t.table.get_mut(&p)),
                IpNet::V6(p) => self
                    .vrf_tables
                    .get_mut(&table_id)
                    .and_then(|t| t.table_v6.get_mut(&p)),
            };
            if let Some(entries) = entries {
                let legacy =
                    entries.extract_if(.., |e| e.rtype == RibType::Kernel && e.metric == priority);
                if replaced.contains(&priority) {
                    legacy.for_each(drop);
                } else {
                    moved.extend(legacy);
                }
            }
        }
        moved
    }

    /// Delete an earlier run's statics the install of the static did not
    /// replace ([`Self::adopt_legacy_static`]).
    async fn legacy_statics_del(&self, table_id: u32, prefix: IpNet, moved: Vec<RibEntry>) {
        for mut legacy in moved {
            legacy.stale = true;
            self.fib_handle
                .route_del_legacy_static(prefix, &legacy, table_id)
                .await;
        }
    }

    /// A route our DHCP client or RA host hands over takes the place of
    /// a learned route under its kernel protocol at the same table, prefix
    /// and priority: `RTPROT_DHCP` for the client, `RTPROT_RA` for the RA
    /// host. The install replaces that kernel route in place
    /// (`NLM_F_REPLACE` keys on prefix and priority, not on who added the
    /// route), so its learned entry must go: left behind, it would outrank
    /// the protocol's own route at distance 0 and keep it out of the
    /// kernel.
    ///
    /// This is how a lease's or an RA's routes are taken back after a
    /// restart: the earlier run left them in the kernel, and the startup
    /// dump read them as learned. Unlike a static's leftovers they are not
    /// swept, because neither protocol number is ours alone (insomnia's
    /// delegated-prefix routes use `RTPROT_DHCP`, the kernel's own RA
    /// processing `RTPROT_RA`); only a route claimed again is taken over.
    pub(super) fn adopt_learned(&mut self, table_id: u32, prefix: IpNet, entry: &RibEntry) {
        let priorities = kernel_priorities(entry, matches!(prefix, IpNet::V6(_)), table_id);
        let learned: Vec<(RibType, u32)> = match entry.rtype {
            RibType::DhcpClient => priorities.into_iter().map(|p| (RibType::Dhcp, p)).collect(),
            // A learned `RTPROT_RA` route is a plain `Kernel` entry; only
            // the ones `learned_ra` recorded are the RA host's to take.
            RibType::Ra => priorities
                .into_iter()
                .filter(|&p| self.learned_ra.remove(&(table_id, prefix, p)))
                .map(|p| (RibType::Kernel, p))
                .collect(),
            _ => return,
        };
        if learned.is_empty() {
            return;
        }
        let entries = match prefix {
            IpNet::V4(p) if table_id == RT_TABLE_MAIN => self.table.get_mut(&p),
            IpNet::V6(p) if table_id == RT_TABLE_MAIN => self.table_v6.get_mut(&p),
            IpNet::V4(p) => self
                .vrf_tables
                .get_mut(&table_id)
                .and_then(|t| t.table.get_mut(&p)),
            IpNet::V6(p) => self
                .vrf_tables
                .get_mut(&table_id)
                .and_then(|t| t.table_v6.get_mut(&p)),
        };
        if let Some(entries) = entries {
            entries.retain(|e| !learned.contains(&(e.rtype, e.metric)));
        }
    }

    /// Keep the on-disk record of the DHCP client's and the RA host's
    /// routes current (`route_record`), so a restart can tell its own
    /// leftovers from other programs' routes under the same protocol
    /// number. A leftover itself is already recorded.
    fn record_route(&mut self, table_id: u32, prefix: IpNet, entry: &RibEntry) {
        if entry.stale {
            return;
        }
        let priorities = kernel_priorities(entry, matches!(prefix, IpNet::V6(_)), table_id);
        self.route_record
            .add(entry.rtype, table_id, prefix, priorities, entry.distance);
    }

    /// Take a VRF's tables out of the RIB and what zebra-rs installed in
    /// them out of the kernel, ahead of the VRF device itself.
    ///
    /// The kernel removes the routes through a VRF's own interfaces with
    /// the device, and no others. A route with no interface (a discard
    /// route) or through an interface outside the VRF (an imported VPN
    /// route, by way of the core) stays in the table, where the next VRF
    /// given that table id would find it. So each installed route is
    /// deleted here, as a selection change deletes one it replaces, and
    /// the next-hop objects the routes held are let go: the RIB entries
    /// that counted on them go with the tables.
    ///
    /// What others put in the table (the kernel's own routes, an
    /// operator's) is not touched.
    pub(super) async fn vrf_table_withdraw(&mut self, table_id: u32) {
        let Some(tables) = self.vrf_tables.remove(&table_id) else {
            return;
        };
        let (mut routes, mut leftovers) = (0usize, 0usize);
        let v4 = tables
            .table
            .iter()
            .map(|(prefix, entries)| (IpNet::V4(prefix), entries));
        let v6 = tables
            .table_v6
            .iter()
            .map(|(prefix, entries)| (IpNet::V6(prefix), entries));
        for (prefix, entries) in v4.chain(v6) {
            for entry in entries.iter() {
                self.route_record.del(entry.rtype, table_id, prefix);
                if entry.stale {
                    self.fib_handle
                        .route_del_leftover(prefix, entry, table_id)
                        .await;
                    leftovers += 1;
                }
                if !entry.is_protocol() {
                    continue;
                }
                if entry.is_fib() {
                    match prefix {
                        IpNet::V4(p) => self.fib_handle.route_ipv4_del(&p, entry, table_id).await,
                        IpNet::V6(p) => self.fib_handle.route_ipv6_del(&p, entry, table_id).await,
                    }
                    routes += 1;
                } else if is_bridge_type5(entry) {
                    // Its failed install is still tracked for recovery.
                    self.fib_handle.evpn_prefix_withdraw(table_id, prefix).await;
                }
                let mut entry = entry.clone();
                entry.nexthop_unsync(&mut self.nmap, &self.fib_handle).await;
            }
        }
        self.legacy_statics.retain(|(table, ..)| *table != table_id);
        self.learned_ra.retain(|(table, ..)| *table != table_id);
        if routes > 0 || leftovers > 0 {
            tracing::info!(
                "vrf table {table_id}: withdrew {routes} route(s) and {leftovers} leftover(s)"
            );
        }
    }

    /// Withdraw every leftover from an earlier run that its owner has not
    /// replaced by now: statics, IS-IS, and VRF BGP, plus SRv6 routes under
    /// any of our protocols that nothing reinstalled, and the next-hop
    /// objects nothing forwards through now. OSPF sweeps its own RIB
    /// leftovers once it has converged (graceful restart, RFC 3623).
    /// Afterwards an `RTPROT_STATIC` route is only ever an operator's.
    pub(super) async fn sweep_leftovers(&mut self) {
        let tables: Vec<u32> = std::iter::once(RT_TABLE_MAIN)
            .chain(self.vrf_tables.keys().copied())
            .collect();
        for table_id in tables {
            // The DHCP client's and the RA host's, only those the route
            // record named (`route_record`): their protocol numbers are
            // not zebra-rs's alone.
            for rtype in [
                RibType::Static,
                RibType::Isis,
                RibType::Bgp,
                RibType::DhcpClient,
                RibType::Ra,
            ] {
                for v6 in [false, true] {
                    self.sweep_stale(rtype, v6, table_id).await;
                }
            }
        }
        self.legacy_statics.clear();
        self.route_record.sweep_done();
        // And the leftover ILMs nobody replaced, but OSPF's, which it
        // sweeps itself, as it does its routes: a graceful restart's grace
        // period can outlast this one.
        self.ilm_sweep_leftovers(|e| e.rtype != RibType::Ospf).await;
        let srv6 = self.fib_handle.sweep_srv6_leftovers().await;
        if srv6 > 0 {
            tracing::info!("removed {srv6} SRv6 route(s) an earlier run left");
        }
        self.sweep_nexthop_leftovers().await;
    }

    /// Delete the next-hop objects an earlier run left that no route
    /// forwards through any more, now the leftover routes are swept. Those
    /// an OSPF route kept through a graceful restart still names wait for
    /// OSPF's own sweep (`Message::SweepStale`).
    pub(super) async fn sweep_nexthop_leftovers(&self) {
        let nexthops = self.fib_handle.sweep_nexthop_leftovers().await;
        if nexthops > 0 {
            tracing::info!("removed {nexthops} next-hop object(s) an earlier run left");
        }
    }

    /// `kernel-route-exchange` changed at runtime: move every selected
    /// EVPN overlay route between the ordinary install and the install
    /// through its L3-VNI bridge. Removal follows what was installed (the
    /// FIB tracks bridge routes, including failed installs it keeps for
    /// recovery), so it runs before the knob flips and the re-install
    /// after.
    pub(super) async fn kernel_route_exchange_set(&mut self, enabled: bool) {
        if self.fib_handle.kernel_route_exchange == enabled {
            return;
        }
        let overlay = |entries: &RibEntries| {
            entries
                .iter()
                .position(|e| e.is_selected() && e.is_protocol() && is_bridge_type5(e))
        };
        let mut routes: Vec<(u32, IpNet)> = Vec::new();
        let tables = std::iter::once((RT_TABLE_MAIN, &self.table, &self.table_v6)).chain(
            self.vrf_tables
                .iter()
                .map(|(id, t)| (*id, &t.table, &t.table_v6)),
        );
        for (table_id, v4, v6) in tables {
            routes.extend(
                v4.iter()
                    .filter(|(_, entries)| overlay(entries).is_some())
                    .map(|(prefix, _)| (table_id, IpNet::V4(prefix))),
            );
            routes.extend(
                v6.iter()
                    .filter(|(_, entries)| overlay(entries).is_some())
                    .map(|(prefix, _)| (table_id, IpNet::V6(prefix))),
            );
        }
        for (table_id, prefix) in &routes {
            let Some(entry) = self.overlay_entry(*table_id, *prefix, overlay).cloned() else {
                continue;
            };
            match prefix {
                IpNet::V4(p) if entry.is_fib() => {
                    self.fib_handle.route_ipv4_del(p, &entry, *table_id).await
                }
                IpNet::V6(p) if entry.is_fib() => {
                    self.fib_handle.route_ipv6_del(p, &entry, *table_id).await
                }
                _ => {
                    self.fib_handle
                        .evpn_prefix_withdraw(*table_id, *prefix)
                        .await
                }
            }
        }
        self.fib_handle.kernel_route_exchange = enabled;
        // Installed as selection installs: its nexthop first, and on a
        // failure the nexthop recreated and the route retried by the next
        // resolve, which re-adds a selected route the FIB lacks.
        let mut retry = false;
        for (table_id, prefix) in routes {
            let Some(mut entry) = self.overlay_entry(table_id, prefix, overlay).cloned() else {
                continue;
            };
            entry.nexthop_sync(&mut self.nmap, &self.fib_handle).await;
            let ok = match prefix {
                IpNet::V4(p) => self.fib_handle.route_ipv4_add(&p, &entry, table_id).await,
                IpNet::V6(p) => self.fib_handle.route_ipv6_add(&p, &entry, table_id).await,
            };
            if !ok {
                nexthop_force_reinstall(&entry.nexthop, &mut self.nmap);
                retry = true;
            }
            if let Some(entry) = self.overlay_entry_mut(table_id, prefix, overlay) {
                entry.set_fib(ok);
            }
        }
        if retry {
            self.schedule_rib_sync();
        }
    }

    fn overlay_entry(
        &self,
        table_id: u32,
        prefix: IpNet,
        overlay: impl Fn(&RibEntries) -> Option<usize>,
    ) -> Option<&RibEntry> {
        let entries = match prefix {
            IpNet::V4(p) if table_id == RT_TABLE_MAIN => self.table.get(&p),
            IpNet::V6(p) if table_id == RT_TABLE_MAIN => self.table_v6.get(&p),
            IpNet::V4(p) => self.vrf_tables.get(&table_id)?.table.get(&p),
            IpNet::V6(p) => self.vrf_tables.get(&table_id)?.table_v6.get(&p),
        }?;
        entries.get(overlay(entries)?)
    }

    fn overlay_entry_mut(
        &mut self,
        table_id: u32,
        prefix: IpNet,
        overlay: impl Fn(&RibEntries) -> Option<usize>,
    ) -> Option<&mut RibEntry> {
        let entries = match prefix {
            IpNet::V4(p) if table_id == RT_TABLE_MAIN => self.table.get_mut(&p),
            IpNet::V6(p) if table_id == RT_TABLE_MAIN => self.table_v6.get_mut(&p),
            IpNet::V4(p) => self.vrf_tables.get_mut(&table_id)?.table.get_mut(&p),
            IpNet::V6(p) => self.vrf_tables.get_mut(&table_id)?.table_v6.get_mut(&p),
        }?;
        let index = overlay(entries)?;
        entries.get_mut(index)
    }

    /// A kernel event for a route this RIB already installed must not
    /// become a distance-0 competitor to its owning protocol. External
    /// routes using the same protocol number remain eligible when their
    /// prefix, table or priority differs, or no installed owner exists.
    pub(super) fn is_kernel_route_echo(&self, route: &crate::fib::FibRoute) -> bool {
        if !matches!(route.entry.rtype, RibType::Kernel | RibType::Dhcp) {
            return false;
        }
        let Some(protocol) = route.kernel_protocol else {
            return false;
        };
        let entries = match route.prefix {
            IpNet::V4(prefix) if route.table_id == RT_TABLE_MAIN => self.table.get(&prefix),
            IpNet::V6(prefix) if route.table_id == RT_TABLE_MAIN => self.table_v6.get(&prefix),
            IpNet::V4(prefix) => self
                .vrf_tables
                .get(&route.table_id)
                .and_then(|table| table.table.get(&prefix)),
            IpNet::V6(prefix) => self
                .vrf_tables
                .get(&route.table_id)
                .and_then(|table| table.table_v6.get(&prefix)),
        };
        let v6 = matches!(route.prefix, IpNet::V6(_));
        entries.is_some_and(|entries| {
            entries.iter().any(|entry| {
                entry.rtype == protocol
                    && entry.is_protocol()
                    && entry.is_selected()
                    && entry.is_fib()
                    && kernel_priorities(entry, v6, route.table_id).contains(&route.entry.metric)
            })
        })
    }

    /// Push a configured address back to the kernel. Used by both
    /// `link_up` (when the kernel dropped a configured address while
    /// the link was down) and the kernel-driven DelAddr recovery
    /// path. Caller is responsible for the recovery decision; this
    /// helper just performs the netlink call and logs the outcome.
    async fn addr_reinstall(&mut self, ifindex: u32, link_name: &str, addr: &IpNet) {
        match addr {
            IpNet::V4(net) => {
                crate::rib_trace!(
                    RibInterface,
                    "addr_reinstall: {} re-installing IPv4 {} to kernel",
                    link_name,
                    net
                );
                if let Err(e) = self.fib_handle.addr_add_ipv4(ifindex, net).await {
                    tracing::warn!(
                        "addr_reinstall: {} failed to re-install IPv4 {}: {}",
                        link_name,
                        net,
                        e
                    );
                    return;
                }
            }
            IpNet::V6(net) => {
                crate::rib_trace!(
                    RibInterface,
                    "addr_reinstall: {} re-installing IPv6 {} to kernel",
                    link_name,
                    net
                );
                if let Err(e) = self.fib_handle.addr_add_ipv6(ifindex, net).await {
                    tracing::warn!(
                        "addr_reinstall: {} failed to re-install IPv6 {}: {}",
                        link_name,
                        net,
                        e
                    );
                    return;
                }
            }
        }
        // The kernel does not report our own IPv4 address to us, as it does
        // an IPv6 one: it is held from here on.
        if matches!(addr, IpNet::V4(_)) {
            if let Some(link) = self.links.get_mut(&ifindex)
                && let Some(held) = link.addr4.iter_mut().find(|a| a.addr == *addr)
            {
                held.fib = true;
            }
            self.ipv4_unaddressed.remove(&ifindex);
        }
    }

    /// Decide whether the kernel-deleted address `osaddr` corresponds
    /// to a configured `LinkAddr`, and if so push it back to the
    /// kernel — unless the per-address recovery state is in
    /// hold-down cool-down.
    ///
    /// Returns `true` when the caller should *skip* the normal
    /// `addr_del` teardown path: either we re-installed the address
    /// (an IPv6 one is `fib` again when the kernel reports it) or the
    /// suppression policy decided to leave it absent. Returns `false`
    /// when the address was kernel-only — caller falls through to the
    /// existing `addr_del` flow.
    pub async fn addr_recover_if_configured(&mut self, osaddr: &crate::fib::FibAddr) -> bool {
        let ifindex = osaddr.link_index;
        let prefix = osaddr.addr;

        let Some(link) = self.links.get(&ifindex) else {
            return false;
        };
        let bucket = if matches!(prefix, IpNet::V4(_)) {
            &link.addr4
        } else {
            &link.addr6
        };
        let Some(existing) = bucket.iter().find(|x| x.addr == prefix) else {
            return false;
        };
        if !existing.config {
            return false;
        }
        let link_name = link.name.clone();

        // Suppression decision and event recording.
        let now = Instant::now();
        let state = self.addr_recovery.entry((ifindex, prefix)).or_default();
        let decision = addr_recover_decide(state, now);

        match decision {
            RecoveryDecision::Suppress(reason) => {
                let cooldown_remaining = state
                    .suppressed_until
                    .and_then(|until| until.checked_duration_since(now))
                    .unwrap_or_default();
                match reason {
                    SuppressReason::JustTripped => {
                        tracing::warn!(
                            "addr_recover: {} {} deleted {} times in {}s; \
                             suppressing recovery for {}s — investigate \
                             external actor (NetworkManager? dhcpcd? operator script?)",
                            link_name,
                            prefix,
                            RECOVERY_BURST_THRESHOLD,
                            RECOVERY_WINDOW.as_secs(),
                            RECOVERY_COOLDOWN.as_secs(),
                        );
                    }
                    SuppressReason::AlreadySuppressed => {
                        tracing::info!(
                            "addr_recover: {} {} kernel-delete ignored, \
                             still in cool-down ({}s remaining)",
                            link_name,
                            prefix,
                            cooldown_remaining.as_secs(),
                        );
                    }
                }
                // We still flip the LinkAddr's fib flag to false so the
                // RIB matches reality (kernel doesn't have it). The
                // `config = true` row stays — link_up will retry on
                // the next bounce after the cool-down expires.
                if let Some(link) = self.links.get_mut(&ifindex) {
                    let bucket = if matches!(prefix, IpNet::V4(_)) {
                        &mut link.addr4
                    } else {
                        &mut link.addr6
                    };
                    if let Some(e) = bucket.iter_mut().find(|x| x.addr == prefix) {
                        e.fib = false;
                    }
                }
                true
            }
            RecoveryDecision::Recover => {
                crate::rib_trace!(
                    RibInterface,
                    "addr_recover: {} {} kernel-deleted, still in config — \
                         re-installing (history len now {})",
                    link_name,
                    prefix,
                    state.history.len(),
                );
                // Not held until it is back.
                if let Some(link) = self.links.get_mut(&ifindex) {
                    let bucket = if matches!(prefix, IpNet::V4(_)) {
                        &mut link.addr4
                    } else {
                        &mut link.addr6
                    };
                    if let Some(e) = bucket.iter_mut().find(|x| x.addr == prefix) {
                        e.fib = false;
                    }
                }
                self.addr_reinstall(ifindex, &link_name, &prefix).await;
                true
            }
        }
    }

    pub async fn link_down(&mut self, ifindex: u32) {
        // Own a snapshot — `connected_route_del` borrows `&mut self`.
        let Some(link) = self.links.get(&ifindex).cloned() else {
            return;
        };

        // Notify protocol daemons.
        self.api_link_down(ifindex);

        // Remove the interface's connected routes from the table of the
        // VRF it belongs to (default table when not enslaved). The route
        // currently sits in the interface's *current* VRF, so derive the
        // table id from `link.master` via `ifindex_vrf_id`.
        let vrf_id = self.ifindex_vrf_id(ifindex);
        for addr in link
            .addr4
            .iter()
            .chain(link.addr6.iter())
            .filter(|a| a.has_connected_route())
        {
            self.connected_route_del(ifindex, addr.addr, vrf_id).await;
        }
        // The routes other programs put on the link are not looked at here:
        // the kernel keeps them when only the carrier is gone, and those it
        // drops are taken out as it says why (`rib::link_loss`).

        // Resolve RIB. The first sync pass invalidates groups whose
        // egress link just went down; recursive groups (a static via
        // an IS-IS route, say) need a *second* pass once those IS-IS
        // entries have been deselected, otherwise rib_resolve_v6
        // happily walks the still-present-but-now-invalid entries.
        // The debounced Resolve scheduled below handles that.
        ipv4_nexthop_sync(
            &mut self.nmap,
            &self.table,
            &self.vrf_tables,
            &self.links,
            &self.fib_handle,
        )
        .await;
        self.ipv4_default_sync(true).await;
        ipv6_nexthop_sync(
            &mut self.nmap,
            &self.table_v6,
            &self.vrf_tables,
            &self.links,
            &self.fib_handle,
        )
        .await;
        self.ipv6_default_sync().await;
        // A PE-CE link going down may leave a protected egress VRF unable
        // to deliver — redirect its End.DT46 service SID to the Mirror SID.
        self.reconcile_egress_redirects().await;
        self.reconcile_egress_mpls_redirects().await;
        // `segment-routing sid-interface` went down: the kernel dropped
        // the SID routes that were on it, and they go to sr0.
        self.sid_device_link_event(&link.name).await;
        self.schedule_rib_sync();
    }

    /// Install the connected route for an interface address into the
    /// routing table of the VRF the interface currently belongs to —
    /// the default table (`RT_TABLE_MAIN`) when it isn't enslaved.
    ///
    /// Every connected-route producer (link up, VRF re-home) funnels
    /// through here so table placement honours VRF membership exactly
    /// the way `route_table_for` does for the internal message path.
    /// The VRF is derived from `link.master`, so callers must invoke
    /// this only once that reflects the interface's *current* VRF.
    /// Connected routes are non-protocol, so the FIB layer treats the
    /// resulting add as a no-op (the kernel owns connected routes) —
    /// this is pure RIB-table bookkeeping plus redistribution notify.
    pub(crate) async fn connected_route_add(&mut self, ifindex: u32, addr: IpNet) {
        let vrf_id = self.ifindex_vrf_id(ifindex);
        match addr {
            IpNet::V4(net) => {
                let prefix = net.apply_mask();
                let mut entry = RibEntry::new(RibType::Connected);
                entry.ifindex = ifindex;
                entry.set_valid(true);
                if vrf_id == 0 {
                    self.ipv4_route_add(&prefix, entry, RT_TABLE_MAIN).await;
                } else {
                    self.ipv4_route_add_vrf(vrf_id, &prefix, entry).await;
                }
            }
            IpNet::V6(net) => {
                let prefix = net.apply_mask();
                let mut entry = RibEntry::new(RibType::Connected);
                entry.ifindex = ifindex;
                entry.set_valid(true);
                if vrf_id == 0 {
                    self.ipv6_route_add(&prefix, entry, RT_TABLE_MAIN).await;
                } else {
                    self.ipv6_route_add_vrf(vrf_id, &prefix, entry).await;
                }
            }
        }
    }

    /// Withdraw the connected route for an interface address from the
    /// table identified by `vrf_id` (0 == default / `RT_TABLE_MAIN`).
    ///
    /// `vrf_id` is passed explicitly rather than re-derived from
    /// `link.master`: on a VRF boundary cross the route must be pulled
    /// from the table it sat in *before* the master changed, which the
    /// caller alone knows. As with the add side this is a no-op at the
    /// FIB layer for connected (non-protocol) routes.
    pub(crate) async fn connected_route_del(&mut self, ifindex: u32, addr: IpNet, vrf_id: u32) {
        match addr {
            IpNet::V4(net) => {
                let prefix = net.apply_mask();
                let mut entry = RibEntry::new(RibType::Connected);
                entry.ifindex = ifindex;
                if vrf_id == 0 {
                    self.ipv4_route_del(&prefix, entry, RT_TABLE_MAIN).await;
                } else {
                    self.ipv4_route_del_vrf(vrf_id, &prefix, entry).await;
                }
            }
            IpNet::V6(net) => {
                let prefix = net.apply_mask();
                let mut entry = RibEntry::new(RibType::Connected);
                entry.ifindex = ifindex;
                if vrf_id == 0 {
                    self.ipv6_route_del(&prefix, entry, RT_TABLE_MAIN).await;
                } else {
                    self.ipv6_route_del_vrf(vrf_id, &prefix, entry).await;
                }
            }
        }
    }

    pub async fn link_up(&mut self, ifindex: u32) {
        // Own a snapshot of the link: the connected-route recovery below
        // calls `&mut self` helpers, so we can't keep an immutable borrow
        // of `self.links` alive across them.
        let Some(link) = self.links.get(&ifindex).cloned() else {
            crate::rib_trace!(
                RibInterface,
                "link_up: ifindex {} not found in link table; skipping connected route recovery",
                ifindex
            );
            return;
        };
        let link_name = link.name.clone();

        crate::rib_trace!(
            RibInterface,
            "link_up: {} (ifindex {}) recovering {} IPv4 + {} IPv6 connected addresses",
            link_name,
            ifindex,
            link.addr4.len(),
            link.addr6.len()
        );

        // Notify protocol daemons.
        self.api_link_up(ifindex);

        // Re-add connected routes when the link comes up, into the
        // table of the VRF the interface belongs to (default table when
        // not enslaved) — `connected_route_add` derives that from
        // `link.master`, so a VRF interface's connected prefix lands in
        // its VRF table rather than polluting the default one.
        for addr in link
            .addr4
            .iter()
            .chain(link.addr6.iter())
            .filter(|a| a.has_connected_route())
        {
            crate::rib_trace!(
                RibInterface,
                "link_up: {} re-adding connected prefix {}",
                link_name,
                addr.addr
            );
            self.connected_route_add(ifindex, addr.addr).await;
        }

        // Re-install configured addresses that the kernel removed while the
        // link was down (config=true, fib=false). The kernel will respond
        // with NewAddr, which goes through addr_add(_, false) and merges
        // fib=true on the existing LinkAddr without producing a duplicate.
        // This must run before route_sync so the kernel has the address by
        // the time protocol routes (e.g. static routes via this nexthop)
        // are installed to the FIB.
        //
        // Suppression policy is shared with the kernel-driven DelAddr
        // recovery path: if a misbehaving external actor has already
        // triggered the cool-down for an address, link_up respects it.
        let recover: Vec<IpNet> = link
            .addr4
            .iter()
            .chain(link.addr6.iter())
            .filter(|a| a.config && !a.fib)
            .map(|a| a.addr)
            .collect();
        for prefix in recover {
            let now = Instant::now();
            let state = self.addr_recovery.entry((ifindex, prefix)).or_default();
            // Don't record a "delete event" here — link_up isn't the
            // kernel saying "deleted", it's us recovering after a
            // bounce. Just consult the existing suppression state.
            let suppressed = matches!(
                state.suppressed_until,
                Some(until) if until > now
            );
            if suppressed {
                let remaining = state
                    .suppressed_until
                    .and_then(|until| until.checked_duration_since(now))
                    .unwrap_or_default();
                tracing::info!(
                    "link_up: {} skipping re-install of {} ({}s cool-down remaining)",
                    link_name,
                    prefix,
                    remaining.as_secs(),
                );
                continue;
            }
            self.addr_reinstall(ifindex, &link_name, &prefix).await;
        }

        ipv4_nexthop_sync(
            &mut self.nmap,
            &self.table,
            &self.vrf_tables,
            &self.links,
            &self.fib_handle,
        )
        .await;
        self.ipv4_default_sync(true).await;
        ipv6_nexthop_sync(
            &mut self.nmap,
            &self.table_v6,
            &self.vrf_tables,
            &self.links,
            &self.fib_handle,
        )
        .await;
        self.ipv6_default_sync().await;
        // A recovered PE-CE link can deliver again — restore any protected
        // End.DT46 service SID from its Mirror SID redirect form.
        self.reconcile_egress_redirects().await;
        self.reconcile_egress_mpls_redirects().await;
        // `segment-routing sid-interface` came up: the SIDs that waited
        // on sr0 move to it.
        self.sid_device_link_event(&link_name).await;
        // Mirror link_down: schedule a deferred Resolve so recursive
        // groups (e.g. a static whose first segment was unreachable
        // while the link was down) re-evaluate now that the IS-IS
        // routes are back and selectable.
        self.schedule_rib_sync();
    }

    /// Per-VRF dispatcher: install an `Ipv4Add` into the VRF's routing
    /// table with best-path selection and FIB install. Nexthops resolve
    /// against the VRF's own table (a CE gateway is reachable via the
    /// VRF's connected routes), and the selected protocol route is
    /// programmed into the kernel VRF table (`table_id`). Connected
    /// routes are already in the kernel (created on enslave), so
    /// selection marks them installed without re-programming — see
    /// `ipv4_entry_selection`'s non-protocol arm.
    pub async fn ipv4_route_add_vrf(
        &mut self,
        table_id: u32,
        prefix: &Ipv4Net,
        mut entry: RibEntry,
    ) {
        let before = self
            .vrf_tables
            .get(&table_id)
            .and_then(|t| selected_v4(&t.table, prefix))
            .cloned();
        let moved = self.adopt_legacy_static(table_id, (*prefix).into(), &entry);
        self.adopt_learned(table_id, (*prefix).into(), &entry);
        self.record_route(table_id, (*prefix).into(), &entry);
        let replace = {
            let Some(t) = self.vrf_tables.get_mut(&table_id) else {
                tracing::warn!(
                    table_id,
                    %prefix,
                    "ipv4_route_add_vrf: vrf table not present; dropping install",
                );
                return;
            };
            if entry.is_protocol() {
                let replace = rib_replace(&mut t.table, prefix, entry.rtype);
                attach_nexthops(table_id, (*prefix).into(), &mut entry, &self.nht);
                rib_resolve_nexthop(&mut entry, &t.table, &mut self.nmap, table_id);
                rib_add(&mut t.table, prefix, entry);
                replace
            } else {
                rib_add_system(&mut t.table, prefix, entry);
                Vec::new()
            }
        };
        self.vrf_rib_selection(table_id, prefix, replace).await;
        self.legacy_statics_del(table_id, (*prefix).into(), moved)
            .await;
        let after = self
            .vrf_tables
            .get(&table_id)
            .and_then(|t| selected_v4(&t.table, prefix))
            .cloned();
        super::redist::notify_v4_delta(
            &self.redist_filters,
            &self.redist_default_watch,
            &self.client_registry,
            prefix,
            before.as_ref(),
            after.as_ref(),
            table_id,
        );
        // VRF-aware NHT: a VRF route change can move tracked
        // resolutions (PIM RPF in a VRF etc.).
        self.nht_recompute_and_notify();
    }

    pub async fn ipv4_route_del_vrf(&mut self, table_id: u32, prefix: &Ipv4Net, entry: RibEntry) {
        self.route_record
            .del(entry.rtype, table_id, (*prefix).into());
        let before = self
            .vrf_tables
            .get(&table_id)
            .and_then(|t| selected_v4(&t.table, prefix))
            .cloned();
        let replace = {
            let Some(t) = self.vrf_tables.get_mut(&table_id) else {
                return;
            };
            if entry.is_protocol() {
                rib_replace(&mut t.table, prefix, entry.rtype)
            } else {
                rib_replace_system(&mut t.table, prefix, entry)
            }
        };
        self.vrf_rib_selection(table_id, prefix, replace).await;
        let after = self
            .vrf_tables
            .get(&table_id)
            .and_then(|t| selected_v4(&t.table, prefix))
            .cloned();
        super::redist::notify_v4_delta(
            &self.redist_filters,
            &self.redist_default_watch,
            &self.client_registry,
            prefix,
            before.as_ref(),
            after.as_ref(),
            table_id,
        );
        // VRF-aware NHT: a VRF route change can move tracked
        // resolutions (PIM RPF in a VRF etc.).
        self.nht_recompute_and_notify();
    }

    pub async fn ipv6_route_add_vrf(
        &mut self,
        table_id: u32,
        prefix: &Ipv6Net,
        mut entry: RibEntry,
    ) {
        let before = self
            .vrf_tables
            .get(&table_id)
            .and_then(|t| selected_v6(&t.table_v6, prefix))
            .cloned();
        let moved = self.adopt_legacy_static(table_id, (*prefix).into(), &entry);
        self.adopt_learned(table_id, (*prefix).into(), &entry);
        self.record_route(table_id, (*prefix).into(), &entry);
        let replace = {
            let Some(t) = self.vrf_tables.get_mut(&table_id) else {
                tracing::warn!(
                    table_id,
                    %prefix,
                    "ipv6_route_add_vrf: vrf table not present; dropping install",
                );
                return;
            };
            if entry.is_protocol() {
                let replace = rib_replace_v6(&mut t.table_v6, prefix, entry.rtype);
                attach_nexthops(table_id, (*prefix).into(), &mut entry, &self.nht);
                rib_resolve_nexthop_v6(&mut entry, &t.table_v6, &mut self.nmap, table_id);
                rib_add_v6(&mut t.table_v6, prefix, entry);
                replace
            } else {
                rib_add_system_v6(&mut t.table_v6, prefix, entry);
                Vec::new()
            }
        };
        self.vrf_rib_selection_v6(table_id, prefix, replace).await;
        self.legacy_statics_del(table_id, (*prefix).into(), moved)
            .await;
        let after = self
            .vrf_tables
            .get(&table_id)
            .and_then(|t| selected_v6(&t.table_v6, prefix))
            .cloned();
        super::redist::notify_v6_delta(
            &self.redist_filters,
            &self.redist_default_watch,
            &self.client_registry,
            prefix,
            before.as_ref(),
            after.as_ref(),
            table_id,
        );
        // VRF-aware NHT: a VRF route change can move tracked
        // resolutions (PIM RPF in a VRF etc.).
        self.nht_recompute_and_notify();
    }

    pub async fn ipv6_route_del_vrf(&mut self, table_id: u32, prefix: &Ipv6Net, entry: RibEntry) {
        self.route_record
            .del(entry.rtype, table_id, (*prefix).into());
        let before = self
            .vrf_tables
            .get(&table_id)
            .and_then(|t| selected_v6(&t.table_v6, prefix))
            .cloned();
        let replace = {
            let Some(t) = self.vrf_tables.get_mut(&table_id) else {
                return;
            };
            if entry.is_protocol() {
                rib_replace_v6(&mut t.table_v6, prefix, entry.rtype)
            } else {
                rib_replace_system_v6(&mut t.table_v6, prefix, entry)
            }
        };
        self.vrf_rib_selection_v6(table_id, prefix, replace).await;
        let after = self
            .vrf_tables
            .get(&table_id)
            .and_then(|t| selected_v6(&t.table_v6, prefix))
            .cloned();
        super::redist::notify_v6_delta(
            &self.redist_filters,
            &self.redist_default_watch,
            &self.client_registry,
            prefix,
            before.as_ref(),
            after.as_ref(),
            table_id,
        );
        // VRF-aware NHT: a VRF route change can move tracked
        // resolutions (PIM RPF in a VRF etc.).
        self.nht_recompute_and_notify();
    }

    /// Best-path selection + FIB reconcile for one VRF prefix. Mirrors
    /// [`Self::rib_selection`] but on `vrf_tables[table_id]`, passing
    /// `table_id` so the install/withdraw targets the kernel VRF table.
    async fn vrf_rib_selection(&mut self, table_id: u32, prefix: &Ipv4Net, replace: Vec<RibEntry>) {
        let retry = {
            let Some(t) = self.vrf_tables.get_mut(&table_id) else {
                return;
            };
            // `rib_replace` leaves an empty `Vec` at a drained prefix
            // (it doesn't remove the key), so the selector still runs
            // and processes `replace`'s FIB withdraw.
            let Some(entries) = t.table.get_mut(prefix) else {
                return;
            };
            let retry = ipv4_entry_selection(
                prefix,
                entries,
                replace,
                &mut self.nmap,
                &self.fib_handle,
                table_id,
                false,
            )
            .await;
            forget_drained(&mut t.table, prefix);
            retry
        };
        if retry {
            self.schedule_rib_sync();
        }
    }

    async fn vrf_rib_selection_v6(
        &mut self,
        table_id: u32,
        prefix: &Ipv6Net,
        replace: Vec<RibEntry>,
    ) {
        let retry = {
            let Some(t) = self.vrf_tables.get_mut(&table_id) else {
                return;
            };
            let Some(entries) = t.table_v6.get_mut(prefix) else {
                return;
            };
            let retry = ipv6_entry_selection(
                prefix,
                entries,
                replace,
                &mut self.nmap,
                &self.fib_handle,
                table_id,
            )
            .await;
            forget_drained(&mut t.table_v6, prefix);
            retry
        };
        if retry {
            self.schedule_rib_sync();
        }
    }

    pub async fn ipv4_route_add(&mut self, prefix: &Ipv4Net, mut entry: RibEntry, table_id: u32) {
        let before = selected_v4(&self.table, prefix).cloned();
        let _ = self.adopt_legacy_static(table_id, (*prefix).into(), &entry);
        self.adopt_learned(table_id, (*prefix).into(), &entry);
        self.record_route(table_id, (*prefix).into(), &entry);
        if entry.is_protocol() {
            let replace = rib_replace(&mut self.table, prefix, entry.rtype);
            attach_nexthops(0, (*prefix).into(), &mut entry, &self.nht);
            rib_resolve_nexthop(&mut entry, &self.table, &mut self.nmap, table_id);
            rib_add(&mut self.table, prefix, entry);
            self.rib_selection(prefix, replace, table_id).await;
        } else {
            rib_add_system(&mut self.table, prefix, entry);
            self.rib_selection(prefix, Vec::new(), table_id).await;
        }
        let after = selected_v4(&self.table, prefix).cloned();
        super::redist::notify_v4_delta(
            &self.redist_filters,
            &self.redist_default_watch,
            &self.client_registry,
            prefix,
            before.as_ref(),
            after.as_ref(),
            0,
        );

        // Any RIB add can shift the FIB — debounced resolve catches static /
        // SRv6 nexthops that were unreachable before and are now covered by
        // a freshly-installed underlay route (IS-IS, OSPF, connected, ...).
        self.schedule_rib_sync();
    }

    pub async fn ipv4_route_del(&mut self, prefix: &Ipv4Net, entry: RibEntry, table_id: u32) {
        self.route_record
            .del(entry.rtype, table_id, (*prefix).into());
        let before = selected_v4(&self.table, prefix).cloned();
        if entry.is_protocol() {
            let replace = rib_replace(&mut self.table, prefix, entry.rtype);
            self.rib_selection(prefix, replace, table_id).await;
        } else {
            // println!("System route remove");
            let replace = rib_replace_system(&mut self.table, prefix, entry);
            self.rib_selection(prefix, replace, table_id).await;
        }
        let after = selected_v4(&self.table, prefix).cloned();
        super::redist::notify_v4_delta(
            &self.redist_filters,
            &self.redist_default_watch,
            &self.client_registry,
            prefix,
            before.as_ref(),
            after.as_ref(),
            0,
        );

        self.schedule_rib_sync();
    }

    /// MPLS ILM is a single global kernel table — `AF_MPLS` routes
    /// live outside the IPv4/IPv6 per-table namespace, and `RT_TABLE`
    /// has no meaning here. The per-VRF aspect of a VPN decap lives
    /// inside the ILM action (Oif pointing at the VRF master, or a
    /// table pointer on the inner lookup), not in a separate MPLS
    /// table per VRF. So `ilm_add` / `ilm_del` don't take a
    /// `table_id` parameter, and the inbound dispatcher doesn't pass
    /// one for these variants.
    pub async fn ilm_add(&mut self, label: u32, mut ilm: IlmEntry) {
        // Resolve an explicitly named egress interface (`mpls label ...
        // nexthop <gw> interface <name>`) to its ifindex. Deliberately
        // opt-in, never inferred from connected prefixes: a resolved oif
        // moves the eBPF pop onto the XDP fast path, whose redirect only
        // delivers toward XDP-attached ports — naming the interface is
        // the operator asserting this is a core-facing transit hop. An
        // unnamed nexthop stays oif-less and pops via the FIB-assisted
        // path, which reaches any device.
        if let Some(name) = ilm.nexthop_ifname.clone()
            && let Nexthop::Uni(u) = &mut ilm.nexthop
            && u.ifindex().is_none()
        {
            u.ifindex_resolved = self.link_by_name(&name).map(|l| l.index);
        }
        // Stamp the local-delivery pops (see `IlmEntry::local_pop`): a
        // nexthop egressing a loopback means the label's owner is this
        // node — every producer's self prefix-SID entry has this shape.
        // So does a nexthop which is an address of the interface it
        // names: a loopback of an external engine is no loopback of
        // Linux (VPP's `loop0` is a tap), and its node SID is installed
        // through its own address all the same.
        ilm.local_pop = match &ilm.nexthop {
            Nexthop::Uni(u) => u.ifindex().is_some_and(|i| {
                self.links.get(&i).is_some_and(|l| {
                    l.flags.is_loopback()
                        || l.addr4
                            .iter()
                            .chain(l.addr6.iter())
                            .any(|a| a.addr.addr() == u.addr)
                })
            }),
            _ => false,
        };
        let prev = self.ilm_installed(label);
        let entries = self.ilm.entry(label).or_default();
        // An earlier run's leftover at the label gives way to any live
        // entry: the kernel holds one route per label, and the winner
        // replaces it there.
        let had_leftover = entries.iter().any(|e| e.stale);
        entries.retain(|e| !e.stale);
        // One candidate per protocol instance: drop this owner's previous
        // entry before pushing the new one (mirrors `rib_replace`). Keyed
        // by owner as well as rtype: OSPFv2 and OSPFv3 both install as
        // `Ospf`, and one must not replace the other's candidate.
        entries.retain(|e| !(e.rtype == ilm.rtype && e.owner == ilm.owner));
        entries.push(ilm);
        if had_leftover {
            self.label_space.lock().unstale(label);
        }
        self.ilm_select_sync(label, prev).await;
    }

    /// The startup dump found an ILM at `label` under the protocol number
    /// of `rtype`, which an earlier run of zebra-rs left (a crash, or a
    /// graceful restart, which keeps forwarding). It enters the table as
    /// already installed, and the label space keeps the label from being
    /// handed out, until a live entry replaces it or a sweep removes it
    /// (`ilm_sweep_leftovers`). `gateway` is its first next hop's, which
    /// tells OSPFv2's from OSPFv3's.
    pub fn ilm_leftover(&mut self, label: u32, rtype: RibType, gateway: Option<std::net::IpAddr>) {
        if self.ilm.contains_key(&label) {
            return;
        }
        let nexthop = gateway.map_or_else(Nexthop::default, |addr| {
            Nexthop::Uni(NexthopUni::new(addr, 0, Vec::new()))
        });
        let entry = IlmEntry {
            nexthop,
            selected: true,
            stale: true,
            ..IlmEntry::new(rtype)
        };
        self.ilm.insert(label, vec![entry]);
        self.label_space
            .lock()
            .add_stale(label, leftover_proto_name(rtype));
    }

    pub async fn ilm_del(&mut self, label: u32, ilm: IlmEntry) {
        let prev = self.ilm_installed(label);
        if let Some(entries) = self.ilm.get_mut(&label) {
            // Only this owner's candidate: a stale withdrawal from one
            // instance must not remove another's entry at the label.
            entries.retain(|e| !(e.rtype == ilm.rtype && e.owner == ilm.owner));
            if entries.is_empty() {
                self.ilm.remove(&label);
                // The last entry in a retired SRGB whose hold is over may
                // be all that kept the SRGB reserved.
                let now = tokio::time::Instant::now();
                if self
                    .retired_srgbs
                    .iter()
                    .any(|(b, until)| *until <= now && (b.start..b.end).contains(&label))
                {
                    self.reserve_sr_blocks();
                }
            }
        }
        // The owner's entry is gone, so a label its pool gave back, and
        // whose release the RIB has handled, is free.
        if let Some(owner) = ilm.owner {
            let freed = self.label_space.lock().entry_withdrawn(owner, label);
            if freed {
                self.notify_label_events();
            }
        }
        self.ilm_select_sync(label, prev).await;
    }

    /// The candidate currently installed in the kernel LFIB for
    /// `label` (the `selected` one), cloned so it can be handed to the
    /// FIB delete after the in-memory Vec has been mutated.
    fn ilm_installed(&self, label: u32) -> Option<IlmEntry> {
        self.ilm.get(&label)?.iter().find(|e| e.selected).cloned()
    }

    /// Re-run ILM selection for `label` and reconcile the kernel LFIB.
    /// `prev` is the entry installed before the Vec was mutated. The
    /// kernel holds one AF_MPLS route per label, so we delete the old
    /// install (keyed on the label) and add the new winner. Always
    /// del+add when a winner exists so a same-protocol content change
    /// (e.g. OSPF nexthop churn) reaches the kernel.
    async fn ilm_select_sync(&mut self, label: u32, prev: Option<IlmEntry>) {
        let winner = if let Some(entries) = self.ilm.get_mut(&label) {
            let best = ilm_next(entries);
            for (i, e) in entries.iter_mut().enumerate() {
                e.selected = best == Some(i);
            }
            best.map(|i| entries[i].clone())
        } else {
            None
        };

        // The winner replaces what the kernel holds at the label
        // (`NLM_F_REPLACE`), so a same-protocol content change reaches it
        // with no gap, and an earlier run's leftover there cannot fail the
        // install with EEXIST. Only the cradle tee of the old entry goes
        // first, as before; the kernel route goes too when no winner is
        // left, or when the winner never reaches the kernel (cradle-only
        // EVPN decap) and the old one did.
        if let Some(prev) = &prev {
            let replaced = winner
                .as_ref()
                .is_some_and(|win| ilm_in_kernel(win) || !ilm_in_kernel(prev));
            if replaced {
                self.fib_handle.ilm_untee(label).await;
            } else {
                self.fib_handle.ilm_del(label, prev).await;
            }
        }
        if let Some(win) = &winner {
            self.fib_handle.ilm_replace(label, win).await;
        }
    }

    /// Bring up a link the kernel has announced down, as every new link
    /// is. A refusal to expect is said at debug
    /// ([`Link::expected_up_failure`]); any other is a warning that names
    /// the link. It was one line for both, at info and with no name:
    /// `link_set_up error: Cannot assign requested address (os error
    /// 99)`, twice at every start on a host with the `ip_gre` module.
    pub async fn make_link_up(&mut self, ifindex: u32) {
        let Some(link) = self.links.get(&ifindex) else {
            return;
        };
        let Err(err) = self.fib_handle.link_set_up(ifindex).await else {
            return;
        };
        match link.expected_up_failure(&err) {
            Some(why) => tracing::debug!("rib: {} {}, not brought up", link.name, why),
            None => tracing::warn!("rib: failed to bring {} up: {}", link.name, err),
        }
    }

    pub async fn ipv6_route_add(&mut self, prefix: &Ipv6Net, mut entry: RibEntry, table_id: u32) {
        crate::rib_trace!(
            RibRoute,
            "[ipv6_route_add] prefix={} rtype={:?} is_protocol={} is_connected={} valid_in={}",
            prefix,
            entry.rtype,
            entry.is_protocol(),
            entry.is_connected(),
            entry.is_valid(),
        );

        // Static seg6local routes (action End.DT6 / End.DT4 / End / uN
        // configured on a prefix) arrive without an ifindex — the
        // config callback doesn't have access to the link table. Pin
        // the install to sr0 here so resolve_v6 short-circuits and
        // the FIB layer emits the right Oif.
        if let Nexthop::Uni(uni) = &mut entry.nexthop
            && let Some(action) = uni.seg6local_action
            && uni.ifindex_origin.is_none()
            && let Some(ifindex) = self.resolve_sid_ifindex(action, uni.addr)
        {
            uni.ifindex_origin = Some(ifindex);
        }
        // Such a route follows its device (`Rib::sid_device_sync`).
        if entry.rtype == RibType::Static {
            if super::inst::is_static_sid_route(&entry) {
                self.static_sid_routes.insert(*prefix);
            } else {
                self.static_sid_routes.remove(prefix);
            }
        }

        let before = selected_v6(&self.table_v6, prefix).cloned();
        let _ = self.adopt_legacy_static(table_id, (*prefix).into(), &entry);
        self.adopt_learned(table_id, (*prefix).into(), &entry);
        self.record_route(table_id, (*prefix).into(), &entry);
        if entry.is_protocol() {
            let replace = rib_replace_v6(&mut self.table_v6, prefix, entry.rtype);
            attach_nexthops(0, (*prefix).into(), &mut entry, &self.nht);
            rib_resolve_nexthop_v6(&mut entry, &self.table_v6, &mut self.nmap, table_id);
            crate::rib_trace!(
                RibRoute,
                "[ipv6_route_add] after resolve: entry.valid={} nexthop={:?}",
                entry.is_valid(),
                entry.nexthop
            );
            rib_add_v6(&mut self.table_v6, prefix, entry);
            self.rib_selection_v6(prefix, replace, table_id).await;
        } else {
            rib_add_system_v6(&mut self.table_v6, prefix, entry);
            self.rib_selection_v6(prefix, Vec::new(), table_id).await;
        }
        let after = selected_v6(&self.table_v6, prefix).cloned();
        super::redist::notify_v6_delta(
            &self.redist_filters,
            &self.redist_default_watch,
            &self.client_registry,
            prefix,
            before.as_ref(),
            after.as_ref(),
            0,
        );

        // Any RIB add can shift the FIB — debounced resolve catches static /
        // SRv6 nexthops that were unreachable before and are now covered by
        // a freshly-installed underlay route (IS-IS, OSPF, connected, ...).
        self.schedule_rib_sync();
    }

    pub async fn ipv6_route_del(&mut self, prefix: &Ipv6Net, entry: RibEntry, table_id: u32) {
        self.route_record
            .del(entry.rtype, table_id, (*prefix).into());
        if entry.rtype == RibType::Static {
            self.static_sid_routes.remove(prefix);
        }
        let before = selected_v6(&self.table_v6, prefix).cloned();
        if entry.is_protocol() {
            let replace = rib_replace_v6(&mut self.table_v6, prefix, entry.rtype);
            self.rib_selection_v6(prefix, replace, table_id).await;
        } else {
            // println!("IPv6 System route remove");
            let replace = rib_replace_system_v6(&mut self.table_v6, prefix, entry);
            self.rib_selection_v6(prefix, replace, table_id).await;
        }
        let after = selected_v6(&self.table_v6, prefix).cloned();
        super::redist::notify_v6_delta(
            &self.redist_filters,
            &self.redist_default_watch,
            &self.client_registry,
            prefix,
            before.as_ref(),
            after.as_ref(),
            0,
        );

        self.schedule_rib_sync();
    }

    /// Sync the default IPv4 table, then push any selected-entry
    /// transitions to redistribute subscribers. This is the steady-state
    /// hook that closes the resolve-path gap: selection changes driven by
    /// nexthop resolution / topology churn (link up/down, address add/del,
    /// the debounced resolve) flow to subscribers, not just explicit
    /// route add/del. When no subscriber is registered the plain sync runs
    /// with zero snapshot overhead.
    pub(super) async fn ipv4_default_sync(&mut self, ifdown: bool) -> bool {
        if self.redist_filters.is_empty() {
            return ipv4_route_sync(
                &mut self.table,
                &mut self.nmap,
                &self.fib_handle,
                RT_TABLE_MAIN,
                ifdown,
            )
            .await;
        }
        let (retry, deltas) = ipv4_route_sync_collect(
            &mut self.table,
            &mut self.nmap,
            &self.fib_handle,
            RT_TABLE_MAIN,
            ifdown,
        )
        .await;
        for (prefix, before, after) in deltas {
            super::redist::notify_v4_delta(
                &self.redist_filters,
                &self.redist_default_watch,
                &self.client_registry,
                &prefix,
                before.as_ref(),
                after.as_ref(),
                0,
            );
        }
        retry
    }

    /// IPv6 sibling of `ipv4_default_sync`.
    pub(super) async fn ipv6_default_sync(&mut self) -> bool {
        if self.redist_filters.is_empty() {
            return ipv6_route_sync(
                &mut self.table_v6,
                &mut self.nmap,
                &self.fib_handle,
                RT_TABLE_MAIN,
            )
            .await;
        }
        let (retry, deltas) = ipv6_route_sync_collect(
            &mut self.table_v6,
            &mut self.nmap,
            &self.fib_handle,
            RT_TABLE_MAIN,
        )
        .await;
        for (prefix, before, after) in deltas {
            super::redist::notify_v6_delta(
                &self.redist_filters,
                &self.redist_default_watch,
                &self.client_registry,
                &prefix,
                before.as_ref(),
                after.as_ref(),
                0,
            );
        }
        retry
    }

    /// Per-VRF sibling of [`Self::ipv4_default_sync`]: re-resolve the
    /// VRF table at `table_id` and, when redistribute subscribers are
    /// registered, push the resulting selected-entry deltas to those
    /// bound to this VRF (`target_vrf_id = table_id`). With no
    /// subscribers it falls back to the plain sync with zero snapshot
    /// overhead, matching the default path.
    pub(super) async fn ipv4_vrf_sync(&mut self, table_id: u32, ifdown: bool) -> bool {
        let Some(t) = self.vrf_tables.get_mut(&table_id) else {
            return false;
        };
        if self.redist_filters.is_empty() {
            return ipv4_route_sync(
                &mut t.table,
                &mut self.nmap,
                &self.fib_handle,
                table_id,
                ifdown,
            )
            .await;
        }
        let (retry, deltas) = ipv4_route_sync_collect(
            &mut t.table,
            &mut self.nmap,
            &self.fib_handle,
            table_id,
            ifdown,
        )
        .await;
        for (prefix, before, after) in deltas {
            super::redist::notify_v4_delta(
                &self.redist_filters,
                &self.redist_default_watch,
                &self.client_registry,
                &prefix,
                before.as_ref(),
                after.as_ref(),
                table_id,
            );
        }
        retry
    }

    /// IPv6 sibling of [`Self::ipv4_vrf_sync`].
    pub(super) async fn ipv6_vrf_sync(&mut self, table_id: u32) -> bool {
        let Some(t) = self.vrf_tables.get_mut(&table_id) else {
            return false;
        };
        if self.redist_filters.is_empty() {
            return ipv6_route_sync(&mut t.table_v6, &mut self.nmap, &self.fib_handle, table_id)
                .await;
        }
        let (retry, deltas) =
            ipv6_route_sync_collect(&mut t.table_v6, &mut self.nmap, &self.fib_handle, table_id)
                .await;
        for (prefix, before, after) in deltas {
            super::redist::notify_v6_delta(
                &self.redist_filters,
                &self.redist_default_watch,
                &self.client_registry,
                &prefix,
                before.as_ref(),
                after.as_ref(),
                table_id,
            );
        }
        retry
    }
}

/// Re-resolve one recursive static nexthop. Returns `true` when the
/// resolution moved — a different egress gateway, transport label
/// stack, SRv6 segment list, or nexthop group than before.
fn static_reresolve_uni_v4(
    uni: &mut NexthopUni,
    nmap: &mut NexthopMap,
    table: &PrefixMap<Ipv4Net, RibEntries>,
    table_id: u32,
) -> bool {
    if uni.addr_origin.is_none() {
        return false;
    }
    let before = (uni.gid, uni.addr, uni.mpls_label.clone(), uni.segs.clone());
    super::r#static::resolve::release_nexthop_gid(uni, nmap);
    let _ = resolve_nexthop_uni(uni, nmap, table, table_id);
    before != (uni.gid, uni.addr, uni.mpls_label.clone(), uni.segs.clone())
}

/// Re-resolve every gateway of a static entry against `table`.
///
/// Returns the members of a floating route (`Nexthop::List`) that stopped
/// resolving while their route was in the kernel, as they were installed.
/// The entry stays selected on its other members, so nothing withdraws
/// such a member's route, and unlike on a link down the kernel does not
/// either: with the gateway's connected route gone but its link up, the
/// nexthop object lives on and the kernel goes on forwarding through the
/// member it prefers. The caller deletes these routes by the nexthop id
/// they name, which the nexthop itself no longer has.
fn static_reresolve_entry_v4(
    entry: &mut RibEntry,
    table: &PrefixMap<Ipv4Net, RibEntries>,
    nmap: &mut NexthopMap,
    table_id: u32,
) -> Vec<NexthopUni> {
    let mut lost = Vec::new();
    if entry.rtype != RibType::Static {
        return lost;
    }
    let installed = entry.is_selected() && entry.is_fib();
    // Not always the members' metrics, in the table of a VRF.
    let priorities = kernel_priorities(entry, false, table_id);
    let mut changed = false;
    match &mut entry.nexthop {
        Nexthop::Uni(uni) => changed |= static_reresolve_uni_v4(uni, nmap, table, table_id),
        Nexthop::Multi(multi) => {
            for uni in multi.nexthops.iter_mut() {
                changed |= static_reresolve_uni_v4(uni, nmap, table, table_id);
            }
        }
        Nexthop::List(list) => {
            for (member, priority) in list.nexthops.iter_mut().zip(priorities) {
                if let NexthopMember::Uni(uni) = member {
                    let was = (installed && uni.valid).then_some(uni.gid);
                    changed |= static_reresolve_uni_v4(uni, nmap, table, table_id);
                    if !uni.valid
                        && let Some(gid) = was
                    {
                        // A failed resolve leaves the nexthop as it was
                        // but for the id it gave up.
                        lost.push(NexthopUni {
                            gid,
                            metric: priority,
                            ..uni.clone()
                        });
                    }
                }
            }
        }
        Nexthop::Protect(pro) => {
            for member in pro.members_mut() {
                if let NexthopMember::Uni(uni) = member {
                    changed |= static_reresolve_uni_v4(uni, nmap, table, table_id);
                }
            }
        }
        _ => {}
    }
    static_reinstall_on_change(entry, changed);
    lost
}

/// The re-resolve above rewrites the entry's nexthop in place, but the
/// kernel route still references the *previous* nexthop group — which
/// can stay alive when another route shares its `(addr, labels)`
/// dedupe key (e.g. the demoted member of an IS-IS `Protect` after a
/// `backup-as-primary` flip). Drop the installed belief so the sync
/// pass that follows re-pushes the route (a netlink upsert) at the new
/// group.
fn static_reinstall_on_change(entry: &mut RibEntry, changed: bool) {
    if changed && entry.is_selected() && entry.is_fib() {
        entry.set_fib(false);
    }
}

/// IPv6 sibling of [`static_reresolve_uni_v4`].
fn static_reresolve_uni_v6(
    uni: &mut NexthopUni,
    nmap: &mut NexthopMap,
    table: &PrefixMap<Ipv6Net, RibEntries>,
    table_id: u32,
) -> bool {
    if uni.addr_origin.is_none() {
        return false;
    }
    let before = (uni.gid, uni.addr, uni.mpls_label.clone(), uni.segs.clone());
    super::r#static::resolve::release_nexthop_gid(uni, nmap);
    let _ = resolve_nexthop_uni_v6(uni, nmap, table, table_id);
    before != (uni.gid, uni.addr, uni.mpls_label.clone(), uni.segs.clone())
}

/// IPv6 sibling of [`static_reresolve_entry_v4`].
fn static_reresolve_entry_v6(
    entry: &mut RibEntry,
    table: &PrefixMap<Ipv6Net, RibEntries>,
    nmap: &mut NexthopMap,
    table_id: u32,
) -> Vec<NexthopUni> {
    let mut lost = Vec::new();
    if entry.rtype != RibType::Static {
        return lost;
    }
    let installed = entry.is_selected() && entry.is_fib();
    // Not always the members' metrics, for IPv6.
    let priorities = kernel_priorities(entry, true, table_id);
    let mut changed = false;
    match &mut entry.nexthop {
        Nexthop::Uni(uni) => changed |= static_reresolve_uni_v6(uni, nmap, table, table_id),
        Nexthop::Multi(multi) => {
            for uni in multi.nexthops.iter_mut() {
                changed |= static_reresolve_uni_v6(uni, nmap, table, table_id);
            }
        }
        Nexthop::List(list) => {
            for (member, priority) in list.nexthops.iter_mut().zip(priorities) {
                if let NexthopMember::Uni(uni) = member {
                    let was = (installed && uni.valid).then_some(uni.gid);
                    changed |= static_reresolve_uni_v6(uni, nmap, table, table_id);
                    if !uni.valid
                        && let Some(gid) = was
                    {
                        // A failed resolve leaves the nexthop as it was
                        // but for the id it gave up.
                        lost.push(NexthopUni {
                            gid,
                            metric: priority,
                            ..uni.clone()
                        });
                    }
                }
            }
        }
        Nexthop::Protect(pro) => {
            for member in pro.members_mut() {
                if let NexthopMember::Uni(uni) = member {
                    changed |= static_reresolve_uni_v6(uni, nmap, table, table_id);
                }
            }
        }
        _ => {}
    }
    static_reinstall_on_change(entry, changed);
    lost
}

/// Cheap, allocation-free gate for the static-NHT re-resolve pass.
///
/// `refresh_static_nht_*` clones the whole table so each static
/// nexthop can be re-resolved against a stable snapshot. That clone is
/// pure overhead on every resolve cycle for any table with no static
/// routes — i.e. the common case (OSPF/IS-IS/BGP topologies). Loading
/// the RIB event loop with it widened the pre-existing cross-channel
/// `redistribute table` origination race (`@ospfv2_redist_table`), so
/// skip the clone entirely unless a static route is actually present.
fn table_has_static_v4(table: &PrefixMap<Ipv4Net, RibEntries>) -> bool {
    table
        .iter()
        .any(|(_, entries)| entries.iter().any(|e| e.rtype == RibType::Static))
}

fn table_has_static_v6(table: &PrefixMap<Ipv6Net, RibEntries>) -> bool {
    table
        .iter()
        .any(|(_, entries)| entries.iter().any(|e| e.rtype == RibType::Static))
}

impl Rib {
    fn refresh_static_nht_v4(&mut self) -> Vec<(u32, Ipv4Net, NexthopUni)> {
        let mut lost = Vec::new();
        if table_has_static_v4(&self.table) {
            let snapshot = self.table.clone();
            for (prefix, entries) in self.table.iter_mut() {
                for entry in entries.iter_mut() {
                    let gone =
                        static_reresolve_entry_v4(entry, &snapshot, &mut self.nmap, RT_TABLE_MAIN);
                    lost.extend(gone.into_iter().map(|uni| (RT_TABLE_MAIN, prefix, uni)));
                }
            }
        }
        let vrf_ids: Vec<u32> = self.vrf_tables.keys().copied().collect();
        for table_id in vrf_ids {
            let Some(vrf) = self.vrf_tables.get_mut(&table_id) else {
                continue;
            };
            if !table_has_static_v4(&vrf.table) {
                continue;
            }
            let snapshot = vrf.table.clone();
            for (prefix, entries) in vrf.table.iter_mut() {
                for entry in entries.iter_mut() {
                    let gone =
                        static_reresolve_entry_v4(entry, &snapshot, &mut self.nmap, table_id);
                    lost.extend(gone.into_iter().map(|uni| (table_id, prefix, uni)));
                }
            }
        }
        lost
    }

    fn refresh_static_nht_v6(&mut self) -> Vec<(u32, Ipv6Net, NexthopUni)> {
        let mut lost = Vec::new();
        if table_has_static_v6(&self.table_v6) {
            let snapshot = self.table_v6.clone();
            for (prefix, entries) in self.table_v6.iter_mut() {
                for entry in entries.iter_mut() {
                    let gone =
                        static_reresolve_entry_v6(entry, &snapshot, &mut self.nmap, RT_TABLE_MAIN);
                    lost.extend(gone.into_iter().map(|uni| (RT_TABLE_MAIN, prefix, uni)));
                }
            }
        }
        let vrf_ids: Vec<u32> = self.vrf_tables.keys().copied().collect();
        for table_id in vrf_ids {
            let Some(vrf) = self.vrf_tables.get_mut(&table_id) else {
                continue;
            };
            if !table_has_static_v6(&vrf.table_v6) {
                continue;
            }
            let snapshot = vrf.table_v6.clone();
            for (prefix, entries) in vrf.table_v6.iter_mut() {
                for entry in entries.iter_mut() {
                    let gone =
                        static_reresolve_entry_v6(entry, &snapshot, &mut self.nmap, table_id);
                    lost.extend(gone.into_iter().map(|uni| (table_id, prefix, uni)));
                }
            }
        }
        lost
    }

    pub async fn ipv6_route_resolve(&mut self) {
        // As in `ipv4_route_resolve`.
        let owner = RibEntry::new(RibType::Static);
        for (table_id, prefix, uni) in self.refresh_static_nht_v6() {
            self.fib_handle
                .route_ipv6_del_uni(&prefix, &owner, &Nexthop::Uni(uni), table_id)
                .await;
        }
        ipv6_nexthop_sync(
            &mut self.nmap,
            &self.table_v6,
            &self.vrf_tables,
            &self.links,
            &self.fib_handle,
        )
        .await;
        let mut retry = self.ipv6_default_sync().await;
        let table_ids: Vec<u32> = self.vrf_tables.keys().copied().collect();
        for table_id in table_ids {
            retry |= self.ipv6_vrf_sync(table_id).await;
        }
        if retry {
            self.schedule_rib_sync();
        }
    }

    pub async fn ipv4_route_resolve(&mut self) {
        // A floating static's member that just stopped resolving leaves
        // the kernel here, by the nexthop id its route names; the sync
        // below then pushes the entry again on the members it has left.
        let owner = RibEntry::new(RibType::Static);
        for (table_id, prefix, uni) in self.refresh_static_nht_v4() {
            self.fib_handle
                .route_ipv4_del_uni(&prefix, &owner, &Nexthop::Uni(uni), table_id)
                .await;
        }
        // One nexthop sync handles every table: each group resolves
        // against the table its `table_id` names (default or a VRF).
        ipv4_nexthop_sync(
            &mut self.nmap,
            &self.table,
            &self.vrf_tables,
            &self.links,
            &self.fib_handle,
        )
        .await;
        // `false` = not an ifdown sweep; this resolve cycle is for FIB-update
        // re-resolution, not link-down recovery.
        let mut retry = self.ipv4_default_sync(false).await;
        // Re-sync each VRF table against its own kernel table id so a
        // VRF route whose nexthop only just became resolvable gets
        // installed.
        let table_ids: Vec<u32> = self.vrf_tables.keys().copied().collect();
        for table_id in table_ids {
            retry |= self.ipv4_vrf_sync(table_id, false).await;
        }
        // A failed install forced a nexthop recreation; arm another
        // pass so the recreated nexthop and the pending route both land.
        if retry {
            self.schedule_rib_sync();
        }
    }

    pub async fn rib_selection(&mut self, prefix: &Ipv4Net, replace: Vec<RibEntry>, table_id: u32) {
        let Some(entries) = self.table.get_mut(prefix) else {
            return;
        };
        let retry = ipv4_entry_selection(
            prefix,
            entries,
            replace,
            &mut self.nmap,
            &self.fib_handle,
            table_id,
            false,
        )
        .await;
        forget_drained(&mut self.table, prefix);
        if retry {
            self.schedule_rib_sync();
        }
    }

    pub async fn rib_selection_v6(
        &mut self,
        prefix: &Ipv6Net,
        replace: Vec<RibEntry>,
        table_id: u32,
    ) {
        let Some(entries) = self.table_v6.get_mut(prefix) else {
            return;
        };
        let retry = ipv6_entry_selection(
            prefix,
            entries,
            replace,
            &mut self.nmap,
            &self.fib_handle,
            table_id,
        )
        .await;
        forget_drained(&mut self.table_v6, prefix);
        if retry {
            self.schedule_rib_sync();
        }
    }
}

/// Take `prefix` out of `table` when its last route is gone. An empty slot
/// left behind would be the longest match of the addresses in it, and a next
/// hop there would not resolve by the shorter route that covers it.
pub(super) fn forget_drained<P: prefix_trie::Prefix>(
    table: &mut PrefixMap<P, RibEntries>,
    prefix: &P,
) {
    if table.get(prefix).is_some_and(|entries| entries.is_empty()) {
        table.remove(prefix);
    }
}

pub async fn ipv4_nexthop_sync(
    nmap: &mut NexthopMap,
    table: &PrefixMap<Ipv4Net, RibEntries>,
    vrf_tables: &BTreeMap<u32, VrfRibTables>,
    links: &BTreeMap<u32, Link>,
    fib: &FibHandle,
) {
    // Update Group::Uni first, then check Group::Multi.
    for nhop in nmap.iter_mut() {
        if let Group::Uni(uni) = nhop {
            // Origin shortcut: when the source pinned an egress link
            // (IGP adjacency, seg6local install, connected, configured
            // static) we trust it as long as that link is still up.
            // When it goes down the kernel auto-removes the routes
            // that point at it; sync our view so the next route_sync
            // pass deselects + drops the FIB entries instead of
            // happily marking them installed.
            if let Some(ifindex) = uni.ifindex_origin {
                let link_up = links
                    .get(&ifindex)
                    .is_some_and(|l| l.flags.is_up() && l.flags.is_lower_up());
                if link_up {
                    uni.set_valid(true);
                    if !uni.is_installed() {
                        let installed = fib.nexthop_add(&Group::Uni(uni.clone())).await;
                        uni.set_installed(installed);
                    }
                } else {
                    uni.set_valid(false);
                    uni.set_installed(false);
                }
                continue;
            }
            let ipv4_addr = match uni.addr {
                std::net::IpAddr::V4(a) => a,
                std::net::IpAddr::V6(_) => {
                    // IPv6 addresses should be handled by ipv6_nexthop_sync
                    continue;
                }
            };
            // Resolve each gateway against the table its VRF names —
            // a VRF nexthop's gateway lives in the VRF's connected
            // routes, not the default table. A missing VRF table
            // (torn down) leaves the nexthop unresolved.
            let resolve_table = if uni.table_id == RT_TABLE_MAIN {
                Some(table)
            } else {
                vrf_tables.get(&uni.table_id).map(|t| &t.table)
            };
            let ifindex = match resolve_table {
                Some(rt) => rib_resolve(rt, ipv4_addr, &ResolveOpt::default()).is_valid(),
                None => 0,
            };
            if ifindex == 0 {
                uni.ifindex_resolved = None;
                uni.set_valid(false);
                // Keep `installed`: the kernel nexthop object still
                // exists. `nexthop_orphan_gc` removes it *after*
                // `ipv4_route_sync` has withdrawn the routes that
                // referenced it — deleting a still-referenced nexthop
                // would cascade-remove those routes out from under the
                // route sync.
            } else {
                uni.ifindex_resolved = Some(ifindex);
                uni.set_valid(true);
                // Also when it is installed on another link than its own:
                // the kernel object keeps the link it was sent on, and
                // every route on it would keep leaving by that link.
                let on_link =
                    || resolve_table.is_some_and(|rt| rib_on_link(rt, ipv4_addr, ifindex));
                if uni.needs_send(ifindex, on_link) {
                    let ok = fib.nexthop_add(&Group::Uni(uni.clone())).await;
                    uni.sent(ifindex, ok);
                }
            }
        }
    }

    let mut multi_cache: BTreeMap<usize, BTreeSet<(usize, u8)>> = BTreeMap::new();

    for nhop in nmap.iter() {
        if let Group::Multi(multi) = nhop {
            let mut set = BTreeSet::<(usize, u8)>::new();
            for (m, v) in multi.set.iter() {
                if let Some(group) = nmap.get(*m)
                    && group.is_valid()
                {
                    set.insert((*m, *v));
                }
            }
            multi_cache.insert(multi.gid(), set);
        }
    }

    for (idx, set) in multi_cache {
        if let Some(Group::Multi(multi)) = nmap.get_mut(idx) {
            if set.is_empty() {
                if multi.is_valid() {
                    // Uninstall.
                    // XXX fib.nexthop_del(&Group::Multi(multi.clone())).await;
                }
                multi.valid = set;
                multi.set_valid(false);
            } else {
                if !multi.is_valid() {
                    // Install.
                    multi.valid = set;
                    fib.nexthop_add(&Group::Multi(multi.clone())).await;
                } else if multi.valid != set {
                    // Update.
                    tracing::debug!(
                        "NexthopMulti update gid={} {:?} -> {:?}",
                        multi.gid(),
                        multi.valid,
                        set
                    );
                    multi.valid = set;
                    fib.nexthop_add(&Group::Multi(multi.clone())).await;
                } else {
                    multi.valid = set;
                }
                multi.set_valid(true);
            }
        }
    }

    protect_groups_sync(nmap, fib).await;
}

/// Re-derive each protection indirection group's validity from its
/// primary member and (re)install on the valid transition. Family-
/// agnostic, but called from BOTH the v4 and v6 nexthop syncs: the v4
/// pass runs before v6 Uni groups revalidate, so a v6-primaried
/// protect group synced only there would lag a cycle behind.
async fn protect_groups_sync(nmap: &mut NexthopMap, fib: &FibHandle) {
    let mut cache: Vec<(usize, bool)> = Vec::new();
    for nhop in nmap.iter() {
        if let Group::Protect(pro) = nhop {
            // Validity follows whichever member the kernel group
            // holds — after a switchover that's the repair.
            let valid = nmap.get(pro.active_gid()).is_some_and(|g| g.is_valid());
            cache.push((pro.gid(), valid));
        }
    }
    for (idx, valid) in cache {
        if let Some(Group::Protect(pro)) = nmap.get_mut(idx) {
            if valid {
                pro.set_valid(true);
                if !pro.is_installed() {
                    let installed = fib.nexthop_add(&Group::Protect(pro.clone())).await;
                    pro.set_installed(installed);
                }
            } else {
                // The member died (link down) — the kernel flushed it,
                // the emptied group, and the routes referencing it
                // (probe 4 in the design doc); sync our view so the
                // next valid transition re-creates the object.
                pro.set_valid(false);
                pro.set_installed(false);
            }
        }
    }
}

/// Per-prefix selected-entry transition produced by a sync pass:
/// `(prefix, before, after)`. Fed to the redistribute steady-state
/// delta hook so resolution/topology-driven selection changes reach
/// subscribers, not just explicit route add/del.
pub type RedistDeltaV4 = (Ipv4Net, Option<RibEntry>, Option<RibEntry>);
pub type RedistDeltaV6 = (Ipv6Net, Option<RibEntry>, Option<RibEntry>);

pub async fn ipv4_route_sync(
    table: &mut PrefixMap<Ipv4Net, RibEntries>,
    nmap: &mut NexthopMap,
    fib: &FibHandle,
    table_id: u32,
    ifdown: bool,
) -> bool {
    ipv4_route_sync_inner(table, nmap, fib, table_id, ifdown, false)
        .await
        .0
}

/// Like `ipv4_route_sync` but also returns the per-prefix selected-entry
/// transitions (so the caller can notify redistribute subscribers about
/// resolution/topology-driven selection changes). The default table
/// (`ipv4_default_sync`) and each VRF table (`ipv4_vrf_sync`) both
/// collect; the caller scopes delivery by passing the matching
/// `target_vrf_id` to `notify_v4_delta` (0 for the default table, the
/// kernel table id for a VRF).
pub async fn ipv4_route_sync_collect(
    table: &mut PrefixMap<Ipv4Net, RibEntries>,
    nmap: &mut NexthopMap,
    fib: &FibHandle,
    table_id: u32,
    ifdown: bool,
) -> (bool, Vec<RedistDeltaV4>) {
    ipv4_route_sync_inner(table, nmap, fib, table_id, ifdown, true).await
}

async fn ipv4_route_sync_inner(
    table: &mut PrefixMap<Ipv4Net, RibEntries>,
    nmap: &mut NexthopMap,
    fib: &FibHandle,
    table_id: u32,
    ifdown: bool,
    collect: bool,
) -> (bool, Vec<RedistDeltaV4>) {
    // Collect prefixes first so we don't hold the !Send `IterMut`
    // across the `ipv4_entry_selection` await.
    let prefixes: Vec<Ipv4Net> = table.iter().map(|(p, _)| p).collect();
    let mut retry = false;
    let mut deltas: Vec<RedistDeltaV4> = Vec::new();
    for p in prefixes {
        let Some(entries) = table.get_mut(&p) else {
            continue;
        };
        let before = collect
            .then(|| entries.iter().find(|e| e.is_selected()).cloned())
            .flatten();
        ipv4_entry_resolve(entries, nmap, ifdown);
        retry |= ipv4_entry_selection(&p, entries, Vec::new(), nmap, fib, table_id, ifdown).await;
        if collect {
            let after = entries.iter().find(|e| e.is_selected()).cloned();
            if super::redist::selected_changed_v4(&p, before.as_ref(), after.as_ref()) {
                deltas.push((p, before, after));
            }
        }
    }
    (retry, deltas)
}

fn ipv4_entry_resolve(entries: &mut RibEntries, nmap: &NexthopMap, ifdown: bool) {
    for entry in entries.iter_mut() {
        if entry.is_protocol() {
            entry_resolve(entry, nmap, ifdown);
        }
    }
}

/// The selection for `prefix` is done, and the routes it replaced are out
/// of the kernel: let go the throw routes to the SIDs only those sent to.
/// Here and not where a route is deleted, because the kernel drops a
/// route itself when its link goes down, and the RIB then deletes none.
async fn sid_throws_settle(prefix: IpNet, entries: &RibEntries, fib: &FibHandle, table_id: u32) {
    let nexthop = entries
        .iter()
        .find(|e| e.is_selected() && e.is_protocol())
        .map(|e| &e.nexthop);
    fib.sid_throws_settle(table_id, prefix, nexthop).await;
}

/// Returns `true` when a route install came back from the kernel as a
/// failure and we forced a nexthop recreation — the caller should
/// schedule another resolve pass so the recreated nexthop and the
/// pending route both land.
async fn ipv4_entry_selection(
    prefix: &Ipv4Net,
    entries: &mut RibEntries,
    replace: Vec<RibEntry>,
    nmap: &mut NexthopMap,
    fib: &FibHandle,
    table_id: u32,
    ifdown: bool,
) -> bool {
    let retry = ipv4_entry_select(prefix, entries, replace, nmap, fib, table_id, ifdown).await;
    sid_throws_settle((*prefix).into(), entries, fib, table_id).await;
    retry
}

/// [`ipv4_entry_selection`] but for the throw routes.
async fn ipv4_entry_select(
    prefix: &Ipv4Net,
    entries: &mut RibEntries,
    replace: Vec<RibEntry>,
    nmap: &mut NexthopMap,
    fib: &FibHandle,
    table_id: u32,
    ifdown: bool,
) -> bool {
    // Selected.
    let prev = rib_prev(entries);
    let next = rib_next(entries);
    let after = make_before_break(entries, prev, next) && !ifdown;
    // The routes the protocol's own replaced, or the sweep withdrew. An
    // earlier run's leaves the kernel before the new one goes in; with
    // `after`, the others wait for it.
    let mut replaced = Vec::new();
    for mut replace in replace {
        if replace.stale && !ifdown {
            fib.route_del_leftover((*prefix).into(), &replace, table_id)
                .await;
        }
        if replace.is_protocol() {
            if replace.is_fib() {
                if after && goes_after(&replace) {
                    replaced.push(replace);
                    continue;
                }
                fib.route_ipv4_del(prefix, &replace, table_id).await;
            } else if is_bridge_type5(&replace) {
                // Its failed install is still tracked for recovery.
                fib.evpn_prefix_withdraw(table_id, (*prefix).into()).await;
            }
            replace.nexthop_unsync(nmap, fib).await;
        }
    }

    if prev == next {
        // No selection change. The selected route may still be missing
        // from the FIB — the kernel drops routes (and their nexthops)
        // on link down without an RTM_DELROUTE, leaving it selected but
        // `fib == false`. Re-add it once its nexthop is resolvable.
        // Skip during an ifdown sweep (the route is on its way out).
        if !ifdown && let Some(idx) = next {
            let e = entries.get_mut(idx).unwrap();
            if e.is_protocol() && e.is_valid() && !e.is_fib() {
                e.nexthop_sync(nmap, fib).await;
                let ok = fib.route_ipv4_add(prefix, e, table_id).await;
                e.set_fib(ok);
                if !ok {
                    nexthop_force_reinstall(&e.nexthop, nmap);
                    return true;
                }
            }
        }
        return false;
    }
    let mut outranked = None;
    if let Some(idx) = prev {
        // Dump order must not withdraw a backup while both candidates
        // are leftovers waiting for their owners to converge.
        let keep_leftover = entries[idx].stale && next.is_some_and(|i| entries[i].stale);
        let prev = entries.get_mut(idx).unwrap();
        prev.set_selected(false);
        if !keep_leftover {
            if !ifdown && prev.stale {
                // An earlier run's route, outranked: out of the kernel.
                fib.route_del_leftover((*prefix).into(), prev, table_id)
                    .await;
            } else if after && goes_after(prev) {
                outranked = Some(idx);
            } else if !ifdown {
                fib.route_ipv4_del(prefix, prev, table_id).await;
            }
            prev.set_fib(false);
        }
    }
    let mut retry = false;
    if let Some(idx) = next {
        let next = entries.get_mut(idx).unwrap();
        next.set_selected(true);

        if next.is_protocol() {
            next.nexthop_sync(nmap, fib).await;
            let ok = fib.route_ipv4_add(prefix, next, table_id).await;
            next.set_fib(ok);
            if !ok {
                nexthop_force_reinstall(&next.nexthop, nmap);
                retry = true;
            }
            // Only now do the routes it replaces leave.
            let next = &entries[idx];
            for mut old in replaced {
                fib.route_ipv4_replaced(prefix, &old, next, ok, table_id)
                    .await;
                old.nexthop_unsync(nmap, fib).await;
            }
            if let Some(old) = outranked {
                fib.route_ipv4_replaced(prefix, &entries[old], next, ok, table_id)
                    .await;
            }
        } else {
            // Connected / kernel routes need no netlink install — the
            // kernel owns their FIB entries — but the FPM tee still
            // wants the on-link ones: FRR sends subnet routes to
            // APPL_DB, and without them the ASIC cannot deliver to
            // directly-attached hosts (`fpm_prepare` keeps the
            // kernel-learned routes with a gateway out).
            fib.fpm_tee_add(ipnet::IpNet::V4(*prefix), next, table_id)
                .await;
            next.set_fib(true);
        }
    }
    retry
}

/// An EVPN Type-5 route installed through its L3-VNI bridge: one VXLAN
/// next hop, or underlay ECMP whose legs share one overlay adjacency
/// (`evpn_overlay`). The FIB tracks it as desired state even when the
/// kernel rejected it.
fn is_bridge_type5(entry: &RibEntry) -> bool {
    crate::fib::netlink::handle::evpn_overlay(&entry.nexthop).is_some()
}

/// Make before break: whether the routes this selection change replaces
/// leave the FIB only once the new selection is in, so the prefix always
/// has a route. That holds when a protocol route is about to be
/// installed, unless it is an EVPN Type-5 bridge route: the FIB tracks
/// those by prefix alone, so one never takes over another route in place.
/// Which replaced routes may wait is [`goes_after`].
fn make_before_break(entries: &RibEntries, prev: Option<usize>, next: Option<usize>) -> bool {
    prev != next && next.is_some_and(|i| entries[i].is_protocol() && !is_bridge_type5(&entries[i]))
}

/// Whether a replaced route can leave after its replacement is in: not
/// an earlier run's route (`route_del_leftover` matches on priority
/// alone, so it would delete the replacement) nor an EVPN Type-5 bridge
/// route.
fn goes_after(entry: &RibEntry) -> bool {
    !entry.stale && !is_bridge_type5(entry)
}

/// Drop our "installed" belief for an entry's nexthop so the next
/// `*_nexthop_sync` recreates it in the kernel. Used when a route
/// install comes back as an error — the most common cause is the
/// kernel having silently dropped the nexthop object on link down, so
/// the route's `Nhid` now points at nothing. A Uni group is
/// reinstalled while `!installed`; a Multi group while `!valid`, so
/// clear the flag the relevant sync loop watches.
fn nexthop_force_reinstall(nexthop: &Nexthop, nmap: &mut NexthopMap) {
    fn force(nmap: &mut NexthopMap, gid: usize) {
        if let Some(group) = nmap.get_mut(gid) {
            match group {
                Group::Uni(_) => group.set_installed(false),
                Group::Multi(_) | Group::Protect(_) => {
                    group.set_valid(false);
                    group.set_installed(false);
                }
            }
        }
    }
    match nexthop {
        Nexthop::Uni(uni) => force(nmap, uni.gid),
        Nexthop::Multi(multi) => {
            force(nmap, multi.gid);
            for uni in &multi.nexthops {
                force(nmap, uni.gid);
            }
        }
        Nexthop::List(list) => {
            for member in &list.nexthops {
                member_force_reinstall(member, nmap);
            }
        }
        Nexthop::Protect(pro) => {
            force(nmap, pro.gid);
            for member in pro.members() {
                member_force_reinstall(member, nmap);
            }
        }
        _ => {}
    }

    fn member_force_reinstall(member: &NexthopMember, nmap: &mut NexthopMap) {
        match member {
            NexthopMember::Uni(uni) => force(nmap, uni.gid),
            NexthopMember::Multi(multi) => {
                force(nmap, multi.gid);
                for uni in &multi.nexthops {
                    force(nmap, uni.gid);
                }
            }
        }
    }
}

fn nexthop_uni_resolve(nhop: &mut NexthopUni, nmap: &NexthopMap) {
    if let Some(grp) = nmap.get_uni(nhop.gid) {
        nhop.valid = grp.is_valid();
        // Group carries both halves; copy them through unchanged.
        // Origin must never be lost — that's the whole point of the
        // split, so the show path can name the IGP-supplied link
        // even when the table walk would have picked something else.
        nhop.ifindex_origin = grp.ifindex_origin;
        nhop.ifindex_resolved = grp.ifindex_resolved;
    }
}

fn entry_resolve(entry: &mut RibEntry, nmap: &NexthopMap, _ifdown: bool) {
    match &mut entry.nexthop {
        Nexthop::Link(iflink) => {
            tracing::info!("Nexthop::Link({}): this won't happen", iflink);
        }
        // A discard route needs no gateway resolution — it is always
        // valid and forwards nothing.
        Nexthop::Blackhole(_) => {
            entry.valid = true;
            entry.fib = true;
        }
        Nexthop::Uni(uni) => {
            nexthop_uni_resolve(uni, nmap);
            entry.valid = uni.valid;
            entry.metric = uni.metric;
        }
        Nexthop::Multi(multi) => {
            for uni in multi.nexthops.iter_mut() {
                nexthop_uni_resolve(uni, nmap);
            }
            for uni in multi.nexthops.iter() {
                if uni.valid {
                    entry.metric = uni.metric;
                    entry.valid = uni.valid;
                    return;
                }
            }
            entry.metric = 0;
            entry.valid = false;
        }
        Nexthop::List(list) => {
            // A member that came back has no route in the kernel: the
            // route went with its link, or was never installed. The entry
            // stayed installed on its other members meanwhile, so nothing
            // else puts it back; forget the install, and selection pushes
            // the entry again (as `static_reinstall_on_change` does for a
            // gateway that resolves differently).
            let mut back = false;
            for member in list.nexthops.iter_mut() {
                let was = member.is_valid();
                for uni in member.iter_unis_mut() {
                    nexthop_uni_resolve(uni, nmap);
                }
                back |= member.is_valid() && !was;
            }
            if back {
                entry.fib = false;
            }
            for uni in list.iter_unis() {
                if uni.valid {
                    entry.metric = uni.metric;
                    entry.valid = uni.valid;
                    return;
                }
            }
            entry.metric = 0;
            entry.valid = false;
        }
        // Primary first, then the repair — the first valid leaf wins,
        // so the entry stays at the primary's metric while the
        // primary's group is alive and falls back to the repair's
        // when it is not.
        Nexthop::Protect(pro) => {
            for uni in pro.iter_unis_mut() {
                nexthop_uni_resolve(uni, nmap);
            }
            for uni in pro.iter_unis() {
                if uni.valid {
                    entry.metric = uni.metric;
                    entry.valid = uni.valid;
                    return;
                }
            }
            entry.metric = 0;
            entry.valid = false;
        }
    }
}

fn resolve_nexthop_uni(
    uni: &mut NexthopUni,
    nmap: &mut NexthopMap,
    table: &PrefixMap<Ipv4Net, RibEntries>,
    table_id: u32,
) -> bool {
    if uni.addr_origin.is_some() && !super::r#static::resolve::apply_nht_v4(uni, table) {
        uni.valid = false;
        return false;
    }
    fetch_nexthop_uni(uni, nmap, table, table_id)
}

/// Install a BGP route through the attached next hop its next hop resolves
/// to, in the table of `vrf_id` (0: the main table).
///
/// BGP names the next hop of the path, which for iBGP between loopbacks
/// is on no link of this router. Each next hop of `entry` that is not on
/// a link is pointed at the attached next hop that reaches it
/// ([`NexthopUni::attach`]) before `rib_resolve_nexthop` gives it a
/// nexthop group, so the kernel, FPM and the cradle engine all get a
/// next hop they can resolve on the link.
///
/// Only a next hop BGP tracks (`rib::nht`) is touched, and by the
/// resolution BGP was last told: when that changes BGP sends the route
/// again (`nht_reinstall_transport`), which is when it is attached
/// anew, and when it is gone BGP withdraws the route (or, for a next hop
/// a `table-map` set, sends it again to stay out of the kernel). A next
/// hop nobody tracks goes on as it came: with the nexthop group that
/// resolves its interface and is looked at again on every sync.
///
/// A VRF's BGP task (`bgp::vrf::nht`) sends the route again too, but does
/// not withdraw it when the next hop is gone.
///
/// A route at the `prefix` its next hop resolves through is attached to
/// the egress of the IGP route there, if there is one, and not to the
/// resolution, which may be that of the route itself
/// ([`super::nht::NhtRegistry::attached`]).
///
/// BGP gives a route one next hop or an ECMP set of them, so these two
/// are the shapes that attach.
fn attach_nexthops(
    vrf_id: u32,
    prefix: IpNet,
    entry: &mut RibEntry,
    nht: &super::nht::NhtRegistry,
) {
    if entry.rtype != RibType::Bgp {
        return;
    }
    let attach = |uni: &mut NexthopUni| {
        // A link-local address is on the link by definition.
        let link_local = matches!(uni.addr, IpAddr::V6(a) if a.is_unicast_link_local());
        if uni.attachable()
            && !link_local
            && let Some((addr, ifindex)) = nht.attached(vrf_id, prefix, uni.addr)
        {
            uni.attach(addr, ifindex);
        }
    };
    match &mut entry.nexthop {
        Nexthop::Uni(uni) => attach(uni),
        Nexthop::Multi(multi) => multi.nexthops.iter_mut().for_each(attach),
        _ => {}
    }
}

/// The per-next-hop step of `rib_resolve_nexthop` for `entry`. A BGP
/// route skips the resolution of a static gateway in
/// [`resolve_nexthop_uni`]: what its next hop has in `addr_origin` was
/// put there by [`attach_nexthops`], with the labels BGP gave and none
/// of the transport a static route inherits.
fn uni_resolver(
    entry: &RibEntry,
) -> fn(&mut NexthopUni, &mut NexthopMap, &PrefixMap<Ipv4Net, RibEntries>, u32) -> bool {
    if entry.rtype == RibType::Bgp {
        fetch_nexthop_uni
    } else {
        resolve_nexthop_uni
    }
}

/// Take the next hop's place in its nexthop group, which resolves the
/// interface of a gateway that came without one.
fn fetch_nexthop_uni(
    uni: &mut NexthopUni,
    nmap: &mut NexthopMap,
    table: &PrefixMap<Ipv4Net, RibEntries>,
    table_id: u32,
) -> bool {
    let Some(Group::Uni(group)) = nmap.fetch(uni, table_id) else {
        uni.valid = false;
        return false;
    };
    if group.refcnt() == 0 {
        group.resolve(table);
    }
    group.refcnt_inc();

    uni.gid = group.gid();
    // Origin came from the caller, must not be overwritten;
    // resolution may have populated `ifindex_resolved`.
    uni.ifindex_origin = group.ifindex_origin;
    uni.ifindex_resolved = group.ifindex_resolved;

    // Kept on the nexthop too: a floating route installs its members one
    // by one on this flag, the first time before any sync pass has copied
    // it over from the group (`nexthop_uni_resolve`).
    uni.valid = group.is_valid();
    uni.valid
}

fn resolve_nexthop_multi(
    multi: &mut NexthopMulti,
    nmap: &mut NexthopMap,
    valid: BTreeSet<(usize, u8)>,
) {
    // Create set with gid:u32 and weight:u8.
    let mut set: BTreeSet<(usize, u8)> = BTreeSet::new();

    for nhop in multi.nexthops.iter() {
        set.insert((nhop.gid, nhop.weight));
    }

    let Some(Group::Multi(group)) = nmap.fetch_multi(&set) else {
        return;
    };

    group.set_valid(!valid.is_empty());
    group.valid = valid;

    // Reference counter increment.
    group.refcnt_inc();

    // Set the nexthop group id to the nexthop.
    multi.gid = group.gid();
}

// Function is called when rib is added.
fn rib_resolve_nexthop(
    entry: &mut RibEntry,
    table: &PrefixMap<Ipv4Net, RibEntries>,
    nmap: &mut NexthopMap,
    table_id: u32,
) {
    // Only protocol entry.
    if !entry.is_protocol() {
        return;
    }
    let resolve = uni_resolver(entry);
    if let Nexthop::Uni(uni) = &mut entry.nexthop {
        let _ = resolve(uni, nmap, table, table_id);
    }
    if let Nexthop::Multi(multi) = &mut entry.nexthop {
        let mut set = BTreeSet::<(usize, u8)>::new();
        for uni in multi.nexthops.iter_mut() {
            let valid = resolve(uni, nmap, table, table_id);
            if valid {
                set.insert((uni.gid, uni.weight));
            }
        }
        resolve_nexthop_multi(multi, nmap, set);
    }
    if let Nexthop::List(pro) = &mut entry.nexthop {
        // Walk members explicitly (not via `iter_unis_mut`) so each
        // `NexthopMember::Multi` gets a kernel-side group allocated
        // via `resolve_nexthop_multi` — the iter-unis version
        // flattens the structure and leaves the Multi wrapper's
        // `gid` at 0, which makes the FIB install fail with ENODEV
        // (Nhid(0)) at RTM_NEWROUTE time.
        for member in pro.nexthops.iter_mut() {
            resolve_nexthop_member(member, nmap, table, table_id);
        }
    }
    if let Nexthop::Protect(pro) = &mut entry.nexthop {
        // Same member-wise walk as List, for the same Nhid(0) reason.
        for member in pro.members_mut() {
            resolve_nexthop_member(member, nmap, table, table_id);
        }
        resolve_nexthop_protect(pro, nmap);
    }
    // If one of nexthop is valid, the entry is valid.
    entry.set_valid(entry.is_valid_nexthop(nmap));
}

/// Allocate (or refetch) the kernel indirection group for a protected
/// primary and stamp its id into `pro.gid`. Only a Uni primary gets
/// one — kernel groups can't nest, so a Multi primary's ECMP group is
/// itself the future switch point and `pro.gid` stays 0 (routes then
/// reference the member gids directly, exactly as without protection).
fn resolve_nexthop_protect(pro: &mut NexthopProtect, nmap: &mut NexthopMap) {
    let NexthopMember::Uni(primary) = &pro.primary else {
        return;
    };
    if primary.gid == 0 {
        return;
    }
    let backup_gid = match &pro.backup {
        NexthopMember::Uni(u) => u.gid,
        NexthopMember::Multi(m) => m.gid,
    };
    let primary_gid = primary.gid;
    // The indirection group is installable exactly when its sole
    // member is — the sync passes keep this in step afterwards.
    let primary_valid = nmap.get(primary_gid).is_some_and(|g| g.is_valid());
    let Some(group) = nmap.fetch_protect(primary_gid, backup_gid) else {
        return;
    };
    if let Group::Protect(gp) = &mut *group
        && gp.active == ProtectActive::Switched
    {
        // The producer re-asserted this pair, so it believes the
        // primary is healthy again (post-flap SPF). Revert: clearing
        // `installed` makes the next protect_group_sync re-send the
        // group with the primary as member — NLM_F_REPLACE makes
        // that the atomic swap back. (A pre-failure route add racing
        // the switchover can revert early; the SPF output right
        // behind it settles the question either way.)
        gp.active = ProtectActive::Primary;
        gp.set_installed(false);
    }
    group.set_valid(primary_valid);
    group.refcnt_inc();
    pro.gid = group.gid();
}

/// Fast-reroute switchover in the kernel-failover design:
/// rewire every protection indirection group whose primary rides the
/// failed `(table_id, addr)` adjacency onto its repair — one atomic
/// `RTM_NEWNEXTHOP` replace per group, O(protected adjacencies) and
/// independent of how many prefixes reference each group. SPF
/// reconvergence then replaces the routes at its own pace; a re-add
/// of the same (primary, backup) pair reverts the group (see
/// `resolve_nexthop_protect`). Returns how many groups switched.
pub async fn protect_switch(
    nmap: &mut NexthopMap,
    fib: &FibHandle,
    table_id: u32,
    addr: IpAddr,
) -> (usize, usize) {
    let candidates = nmap.protect_switch_candidates(table_id, addr);
    let mut switched = 0;
    for gid in candidates {
        let Some(Group::Protect(pro)) = nmap.get_mut(gid) else {
            continue;
        };
        pro.active = ProtectActive::Switched;
        let snapshot = Group::Protect(pro.clone());
        // CREATE|REPLACE on the same id = atomic membership swap.
        fib.nexthop_add(&snapshot).await;
        if let Some(group) = nmap.get_mut(gid) {
            group.set_installed(true);
            group.set_valid(true);
        }
        switched += 1;
    }

    // ECMP leg eviction: TI-LFA computes no repair for
    // SPF-level ECMP destinations — the surviving legs are the
    // protection — so for Multi groups the fast path is dropping the
    // dead leg from the kernel membership, one atomic replace per
    // group. The failed member is marked invalid exactly as the
    // link-down path would mark it (BFD is just another down
    // detector), so the sync passes don't resurrect the leg before
    // SPF replaces these routes; across the failure the member and
    // group drain via refcnt and are recreated fresh on recovery.
    let evict = nmap.protect_evict_candidates(table_id, addr);
    for (_, member_gid) in evict.iter() {
        if let Some(member) = nmap.get_mut(*member_gid) {
            member.set_valid(false);
        }
    }
    let mut evicted = 0;
    for (gid, member_gid) in evict {
        let Some(Group::Multi(multi)) = nmap.get_mut(gid) else {
            continue;
        };
        multi.valid.retain(|(m, _)| *m != member_gid);
        if multi.valid.is_empty() {
            // Last leg died: there is nothing usable to re-send, and
            // deleting the group would cascade-remove its routes out
            // from under the route sync. Mark it invalid and let the
            // teardown-driven SPF replace the routes (same blackhole
            // window as without leg eviction).
            multi.set_valid(false);
            continue;
        }
        let snapshot = Group::Multi(multi.clone());
        fib.nexthop_add(&snapshot).await;
        evicted += 1;
    }
    (switched, evicted)
}

fn resolve_nexthop_member(
    member: &mut NexthopMember,
    nmap: &mut NexthopMap,
    table: &PrefixMap<Ipv4Net, RibEntries>,
    table_id: u32,
) {
    match member {
        NexthopMember::Uni(uni) => {
            let _ = resolve_nexthop_uni(uni, nmap, table, table_id);
        }
        NexthopMember::Multi(multi) => {
            let mut set = BTreeSet::<(usize, u8)>::new();
            for uni in multi.nexthops.iter_mut() {
                let valid = resolve_nexthop_uni(uni, nmap, table, table_id);
                if valid {
                    set.insert((uni.gid, uni.weight));
                }
            }
            resolve_nexthop_multi(multi, nmap, set);
        }
    }
}

fn rib_rtype(entries: &[RibEntry], rtype: RibType) -> Option<usize> {
    entries.iter().position(|e| e.rtype == rtype)
}

fn rib_rtype_ifindex(entries: &[RibEntry], rtype: RibType, ifindex: u32) -> Option<usize> {
    entries
        .iter()
        .position(|e| e.rtype == rtype && e.ifindex == ifindex)
}

fn rib_add(table: &mut PrefixMap<Ipv4Net, RibEntries>, prefix: &Ipv4Net, entry: RibEntry) {
    let entries = table.entry(*prefix).or_default();
    entries.push(entry);
}

/// The metric of the route a VRF's tables end in
/// (`vrf_unreachable_default` in `fib/netlink/handle.rs`). The number is the one the kernel's
/// `vrf.rst` gives; read as a routing daemon reads a kernel metric it is
/// distance 255 and metric 8192, below anything that is installed as a
/// route to somewhere.
pub const VRF_UNREACHABLE_METRIC: u32 = 4_278_198_272;

/// The kernel priorities `entry` is installed with, one for each of its
/// paths in order (a floating route's members; a protected route's
/// primary, then its backup): what each install path sets `RTA_PRIORITY`
/// to, and what the kernel reports back. See [`path_priorities`].
///
/// In the tables of a VRF some priorities are zebra-rs's own. A route at
/// one of them would replace what is there, and a customer can announce a
/// route with the metric it likes (the MED):
///
/// - [`VRF_UNREACHABLE_METRIC`], where the table ends in an unreachable
///   default. A route of the VRF is installed below it, whatever its
///   metric: behind it, it would never be used.
/// - 1 in the IPv6 table, for the throw routes of the VRF's SIDs
///   (`fib/netlink/sid_throw.rs`).
///
/// An earlier run's route is where it is.
pub(crate) fn kernel_priorities(entry: &RibEntry, v6: bool, table_id: u32) -> Vec<u32> {
    let metrics = match &entry.nexthop {
        Nexthop::Uni(uni) => vec![uni.metric],
        Nexthop::Multi(multi) => vec![multi.metric],
        Nexthop::List(list) => list.nexthops.iter().map(|m| m.metric()).collect(),
        Nexthop::Protect(protect) => vec![protect.primary.metric(), protect.backup.metric()],
        Nexthop::Blackhole(bh) => vec![bh.metric],
        Nexthop::Link(_) => vec![entry.metric],
    };
    let own = table_id != RT_TABLE_MAIN && !entry.stale;
    let first = match (v6, own) {
        (false, _) => 0,
        (true, false) => 1,
        (true, true) => 2,
    };
    let last = if own {
        VRF_UNREACHABLE_METRIC - 1
    } else {
        u32::MAX
    };
    path_priorities(&metrics, v6, first..=last)
}

/// The kernel priority of each path of one route, from the paths' metrics.
///
/// A metric in `range` is a priority as it is, but for 0 in IPv6, which
/// has no such priority: Linux reads it as "none given" and installs the
/// route at 1024.
///
/// - For a route with one priority that is only another number, and is
///   left to the kernel. A metric outside of `range` becomes the nearest
///   in it.
/// - Between the paths of a floating or protected route it is a different
///   order: the path at metric 0, the preferred one, would sit behind
///   every other path below 1024. There it is installed at the lowest
///   priority of `range`, and a path whose own metric that takes moves up
///   by one, and so on; down in the same way from the highest. The
///   priorities stay distinct and in the metrics' order, and a route with
///   all its metrics in `range` keeps them.
fn path_priorities(metrics: &[u32], v6: bool, range: RangeInclusive<u32>) -> Vec<u32> {
    let (first, last) = range.into_inner();
    let mut tiers = metrics.to_vec();
    tiers.sort_unstable();
    tiers.dedup();
    if tiers.len() < 2 {
        return metrics
            .iter()
            .map(|&metric| {
                if v6 && metric == 0 {
                    1024
                } else {
                    metric.clamp(first, last)
                }
            })
            .collect();
    }
    let mut priorities = Vec::with_capacity(tiers.len());
    let mut lowest = first;
    for metric in tiers {
        let priority = metric.max(lowest);
        lowest = priority.saturating_add(1);
        priorities.push((metric, priority));
    }
    let mut highest = last;
    for (_, priority) in priorities.iter_mut().rev() {
        *priority = (*priority).min(highest);
        highest = priority.saturating_sub(1);
    }
    metrics
        .iter()
        .map(|metric| {
            let tier = priorities.iter().find(|(m, _)| m == metric);
            tier.map_or(*metric, |(_, priority)| *priority)
        })
        .collect()
}

/// The kernel priorities of `old` that installing `new` for the same
/// prefix and table left behind. The install replaced the route at each
/// of `new`'s priorities in place (`NLM_F_REPLACE`), so only `old`'s
/// routes at other priorities are still in the kernel.
pub(crate) fn uncovered_priorities(
    old: &RibEntry,
    new: &RibEntry,
    v6: bool,
    table_id: u32,
) -> Vec<u32> {
    let covered = kernel_priorities(new, v6, table_id);
    let mut left = kernel_priorities(old, v6, table_id);
    left.retain(|p| !covered.contains(p));
    left
}

/// Kernel routes and startup leftovers at different priorities coexist,
/// including discard and ECMP routes which cannot all fit in a unicast list.
/// Preserve each leftover's priority and kind for sweep and replacement.
/// An RTM_NEWROUTE replaces the complete entry at the same priority:
/// Linux does not send a delete when its route type changes.
fn rib_add_kernel(entries: &mut RibEntries, mut entry: RibEntry) {
    if entry.kernel_append {
        entries.push(entry);
        return;
    }
    if let Some(existing) = entries
        .iter_mut()
        .find(|existing| existing.rtype == entry.rtype && existing.metric == entry.metric)
    {
        entry.selected = existing.selected;
        entry.fib = existing.fib;
        *existing = entry;
    } else {
        entries.push(entry);
    }
}

/// The forwarding legs of a kernel route, each keyed by gateway and
/// interface.
fn kernel_legs(nexthop: &Nexthop) -> Vec<NexthopUni> {
    match nexthop {
        Nexthop::Uni(uni) => vec![uni.clone()],
        Nexthop::Multi(multi) => multi.nexthops.clone(),
        Nexthop::List(list) => list
            .nexthops
            .iter()
            .filter_map(|member| match member {
                NexthopMember::Uni(uni) => Some(uni.clone()),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

fn same_leg(a: &NexthopUni, b: &NexthopUni) -> bool {
    a.addr == b.addr
        && match (a.ifindex_origin, b.ifindex_origin) {
            (Some(x), Some(y)) => x == y,
            _ => true,
        }
}

/// Apply a kernel route deletion at `entry`'s priority. The kernel reports
/// what it removed, which is not always the whole route there:
///
/// - IPv4 keeps same-priority routes side by side (`ip route append`); a
///   deletion names one of them by its next hops and its next-hop object,
///   or by its interface when it has no gateway (else the first).
/// - IPv6 merges them into one multipath route, and deleting one next hop
///   reports only that next hop. Remove those legs and keep the rest.
///
/// Returns the entries removed; an IPv6 entry left with legs is updated in
/// place.
fn rib_replace_kernel(entries: &mut RibEntries, entry: &RibEntry, v6: bool) -> Vec<RibEntry> {
    let same =
        |existing: &RibEntry| existing.rtype == entry.rtype && existing.metric == entry.metric;
    let gone = kernel_legs(&entry.nexthop);
    if !v6 {
        let matches_legs = |existing: &RibEntry| {
            let legs = kernel_legs(&existing.nexthop);
            existing.on_link() == entry.on_link()
                && existing.kernel_object == entry.kernel_object
                && legs.len() == gone.len()
                && legs.iter().all(|leg| gone.iter().any(|g| same_leg(leg, g)))
        };
        return entries
            .iter()
            .position(|e| same(e) && matches_legs(e))
            .or_else(|| entries.iter().position(same))
            .map(|index| vec![entries.remove(index)])
            .unwrap_or_default();
    }
    let Some(index) = entries.iter().position(same) else {
        return Vec::new();
    };
    let remaining: Vec<NexthopUni> = kernel_legs(&entries[index].nexthop)
        .into_iter()
        .filter(|leg| !gone.iter().any(|g| same_leg(leg, g)))
        .collect();
    if gone.is_empty() || remaining.is_empty() {
        return vec![entries.remove(index)];
    }
    let existing = &mut entries[index];
    existing.nexthop = if remaining.len() == 1 {
        Nexthop::Uni(remaining.into_iter().next().unwrap())
    } else {
        Nexthop::Multi(NexthopMulti {
            metric: existing.metric,
            nexthops: remaining,
            ..Default::default()
        })
    };
    Vec::new()
}

fn rib_add_system(table: &mut PrefixMap<Ipv4Net, RibEntries>, prefix: &Ipv4Net, entry: RibEntry) {
    let entries = table.entry(*prefix).or_default();
    if entry.stale || matches!(entry.rtype, RibType::Kernel | RibType::Dhcp) {
        rib_add_kernel(entries, entry);
        return;
    }
    let index = if entry.is_connected() {
        // For connected routes, check both type and interface index
        rib_rtype_ifindex(entries, entry.rtype, entry.ifindex)
    } else {
        rib_rtype(entries, entry.rtype)
    };
    match index {
        None => {
            entries.push(entry);
        }
        Some(index) => {
            let e = entries.get_mut(index).unwrap();
            let nhop = match &mut e.nexthop {
                Nexthop::Uni(uni) => {
                    let Nexthop::Uni(euni) = entry.nexthop else {
                        return;
                    };
                    if uni.metric == euni.metric {
                        Nexthop::Uni(euni)
                    } else {
                        let mut pro = NexthopList::default();
                        pro.nexthops.push(NexthopMember::Uni(uni.clone()));
                        pro.nexthops.push(NexthopMember::Uni(euni));
                        pro.nexthops.sort_by_key(|m| m.metric());
                        e.metric = pro.metric();
                        Nexthop::List(pro)
                    }
                }
                Nexthop::List(list) => {
                    // Current One.
                    let mut btree = BTreeMap::new();

                    for member in list.nexthops.iter() {
                        btree.insert(member.metric(), member.clone());
                    }

                    let Nexthop::Uni(uni) = entry.nexthop else {
                        return;
                    };

                    btree.insert(uni.metric, NexthopMember::Uni(uni));

                    let vec: Vec<_> = btree.values().cloned().collect();
                    let list = NexthopList { nexthops: vec };

                    Nexthop::List(list)
                }
                _ => {
                    return;
                }
            };
            e.nexthop = nhop;
        }
    }
}

fn rib_replace_system(
    table: &mut PrefixMap<Ipv4Net, RibEntries>,
    prefix: &Ipv4Net,
    entry: RibEntry,
) -> Vec<RibEntry> {
    let entries = table.entry(*prefix).or_default();
    if entry.stale || matches!(entry.rtype, RibType::Kernel | RibType::Dhcp) {
        return rib_replace_kernel(entries, &entry, false);
    }
    let index = if entry.is_connected() {
        // Connected entries are keyed by (type, ifindex) — mirror
        // rib_add_system, so a shared-prefix entry on another interface
        // is neither examined nor evicted here.
        rib_rtype_ifindex(entries, entry.rtype, entry.ifindex)
    } else {
        rib_rtype(entries, entry.rtype)
    };
    let Some(index) = index else {
        return vec![];
    };
    let e = entries.get_mut(index).unwrap();
    let replace = match &mut e.nexthop {
        Nexthop::Uni(uni) => uni.metric == entry.metric,
        Nexthop::Multi(multi) => multi.metric == entry.metric,
        Nexthop::List(list) => {
            list.nexthops.retain(|m| m.metric() != entry.metric);
            if list.nexthops.len() == 1 {
                let member = list.nexthops.pop().unwrap();
                e.metric = member.metric();
                e.nexthop = match member {
                    NexthopMember::Uni(u) => Nexthop::Uni(u),
                    NexthopMember::Multi(m) => Nexthop::Multi(m),
                };
            }
            false
        }
        Nexthop::Link(_ifindex) => {
            // For connected routes, only replace if the interface index matches
            e.ifindex == entry.ifindex
        }
        // System (kernel) routes are never primary+backup protected.
        Nexthop::Protect(_) => false,
        Nexthop::Blackhole(bh) => bh.metric == entry.metric,
    };
    if replace {
        return if entry.is_connected() {
            rib_replace_connected(table, prefix, entry.rtype, entry.ifindex)
        } else {
            rib_replace(table, prefix, entry.rtype)
        };
    }
    vec![]
}

fn rib_replace(
    table: &mut PrefixMap<Ipv4Net, RibEntries>,
    prefix: &Ipv4Net,
    rtype: RibType,
) -> Vec<RibEntry> {
    let Some(entries) = table.get_mut(prefix) else {
        return vec![];
    };
    let (remain, replace): (Vec<_>, Vec<_>) = entries.drain(..).partition(|x| x.rtype != rtype);
    *entries = remain;
    replace
}

/// Remove only the connected entry belonging to `ifindex`. Two interfaces
/// can each hold a Connected entry for the same prefix, and deleting an
/// address on one must not evict the other's.
fn rib_replace_connected(
    table: &mut PrefixMap<Ipv4Net, RibEntries>,
    prefix: &Ipv4Net,
    rtype: RibType,
    ifindex: u32,
) -> Vec<RibEntry> {
    let Some(entries) = table.get_mut(prefix) else {
        return vec![];
    };
    let (remain, replace): (Vec<_>, Vec<_>) = entries
        .drain(..)
        .partition(|x| !(x.rtype == rtype && x.ifindex == ifindex));
    *entries = remain;
    replace
}

fn rib_prev(ribs: &RibEntries) -> Option<usize> {
    ribs.iter().position(|e| e.is_selected())
}

/// Snapshot of the currently-selected entry at `prefix`. Used by the
/// redistribute steady-state delta hook to compare before/after a
/// mutation in `ipv{4,6}_route_{add,del}`.
fn selected_v4<'a>(
    table: &'a PrefixMap<Ipv4Net, RibEntries>,
    prefix: &Ipv4Net,
) -> Option<&'a RibEntry> {
    table.get(prefix)?.iter().find(|e| e.is_selected())
}

fn selected_v6<'a>(
    table: &'a PrefixMap<Ipv6Net, RibEntries>,
    prefix: &Ipv6Net,
) -> Option<&'a RibEntry> {
    table.get(prefix)?.iter().find(|e| e.is_selected())
}

fn rib_next(ribs: &RibEntries) -> Option<usize> {
    ribs.iter()
        .enumerate()
        .filter(|(_, e)| e.is_valid())
        .min_by(|(_, a), (_, b)| a.preference(b))
        .map(|(i, _)| i)
}

/// Pick the winning ILM candidate, mirroring `rib_next` for the IP
/// table: lowest admin distance, then lowest metric, then protocol
/// order, then owner (the older subscription) as a stable final
/// tie-break. Returns the index into `entries`, or `None` when empty.
/// Whether an ILM entry is programmed into the kernel's MPLS table, not
/// the cradle data plane alone (EVPN-over-MPLS decap: Linux cannot pop a
/// label into a bridge).
fn ilm_in_kernel(entry: &IlmEntry) -> bool {
    !matches!(entry.ilm_type, IlmType::DecapBd { .. })
}

/// The protocol an earlier run's leftover ILM of `rtype` is listed under
/// in `show mpls label table`.
fn leftover_proto_name(rtype: RibType) -> &'static str {
    match rtype {
        RibType::Ospf => "ospf",
        RibType::Isis => "isis",
        RibType::Bgp => "bgp",
        _ => "static",
    }
}

fn ilm_next(entries: &[IlmEntry]) -> Option<usize> {
    entries
        .iter()
        .enumerate()
        .min_by(|(_, a), (_, b)| {
            a.distance
                .cmp(&b.distance)
                .then(a.metric.cmp(&b.metric))
                .then(a.rtype.u8().cmp(&b.rtype.u8()))
                .then(a.owner.cmp(&b.owner))
        })
        .map(|(i, _)| i)
}

// IPv6 helper functions

async fn ipv6_entry_selection(
    prefix: &Ipv6Net,
    entries: &mut RibEntries,
    replace: Vec<RibEntry>,
    nmap: &mut NexthopMap,
    fib: &FibHandle,
    table_id: u32,
) -> bool {
    let retry = ipv6_entry_select(prefix, entries, replace, nmap, fib, table_id).await;
    sid_throws_settle((*prefix).into(), entries, fib, table_id).await;
    retry
}

/// [`ipv6_entry_selection`] but for the throw routes.
async fn ipv6_entry_select(
    prefix: &Ipv6Net,
    entries: &mut RibEntries,
    replace: Vec<RibEntry>,
    nmap: &mut NexthopMap,
    fib: &FibHandle,
    table_id: u32,
) -> bool {
    // One gate for the lines of every entry: no walk while it is shut.
    if crate::rib::tracing::Category::RibRoute.trace() != crate::rib::monitor::Trace::Off {
        crate::rib_trace!(
            RibRoute,
            "[ipv6_entry_selection] prefix={} entries={} replace={}",
            prefix,
            entries.len(),
            !replace.is_empty(),
        );
        for (i, e) in entries.iter().enumerate() {
            crate::rib_trace!(
                RibRoute,
                "[ipv6_entry_selection] prefix={} entry[{}] rtype={:?} valid={} selected={} fib={} distance={} metric={}",
                prefix,
                i,
                e.rtype,
                e.valid,
                e.selected,
                e.fib,
                e.distance,
                e.metric
            );
        }
    }

    // Selected.
    let prev = rib_prev(entries);

    // New select.
    let next = rib_next(entries);

    // As the v4 twin: the routes replaced or swept, the others waiting
    // for the new one with `after`. Link-local prefixes skip selection.
    let after = make_before_break(entries, prev, next) && !prefix.addr().is_unicast_link_local();
    let mut replaced = Vec::new();
    for mut replace in replace {
        if replace.stale {
            fib.route_del_leftover((*prefix).into(), &replace, table_id)
                .await;
        }
        if replace.is_protocol() {
            if replace.is_fib() {
                if after && goes_after(&replace) {
                    replaced.push(replace);
                    continue;
                }
                fib.route_ipv6_del(prefix, &replace, table_id).await;
            } else if is_bridge_type5(&replace) {
                // Its failed install is still tracked for recovery.
                fib.evpn_prefix_withdraw(table_id, (*prefix).into()).await;
            }
            replace.nexthop_unsync(nmap, fib).await;
        }
    }

    // Link-local prefixes (fe80::/10) are link-scoped: every interface
    // legitimately holds the same fe80::/64, and best-route selection would
    // arbitrarily flag only one. Mark every valid entry as selected+FIB.
    if prefix.addr().is_unicast_link_local() {
        for entry in entries.iter_mut() {
            let on = entry.is_valid();
            entry.set_selected(on);
            entry.set_fib(on);
        }
        return false;
    }

    crate::rib_trace!(
        RibRoute,
        "[ipv6_entry_selection] prev={:?} next={:?}",
        prev,
        next
    );

    if prev == next {
        // No selection change — re-add a selected route the kernel
        // dropped on link down (no RTM_DELROUTE), once it resolves.
        if let Some(idx) = next {
            let e = entries.get_mut(idx).unwrap();
            if e.is_protocol() && e.is_valid() && !e.is_fib() {
                e.nexthop_sync(nmap, fib).await;
                let ok = fib.route_ipv6_add(prefix, e, table_id).await;
                e.set_fib(ok);
                if !ok {
                    nexthop_force_reinstall(&e.nexthop, nmap);
                    return true;
                }
            }
        }
        return false;
    }
    let mut outranked = None;
    if let Some(idx) = prev {
        let keep_leftover = entries[idx].stale && next.is_some_and(|i| entries[i].stale);
        let prev = entries.get_mut(idx).unwrap();
        prev.set_selected(false);

        if !keep_leftover {
            if prev.stale {
                fib.route_del_leftover((*prefix).into(), prev, table_id)
                    .await;
            } else if after && goes_after(prev) {
                outranked = Some(idx);
            } else {
                fib.route_ipv6_del(prefix, prev, table_id).await;
            }
            prev.set_fib(false);
        }
    }
    let mut retry = false;
    if let Some(idx) = next {
        let next = entries.get_mut(idx).unwrap();
        next.set_selected(true);

        if next.is_protocol() {
            next.nexthop_sync(nmap, fib).await;
            let ok = fib.route_ipv6_add(prefix, next, table_id).await;
            next.set_fib(ok);
            if !ok {
                nexthop_force_reinstall(&next.nexthop, nmap);
                retry = true;
            }
            // As the v4 twin: only now do the routes it replaces leave.
            let next = &entries[idx];
            for mut old in replaced {
                fib.route_ipv6_replaced(prefix, &old, next, ok, table_id)
                    .await;
                old.nexthop_unsync(nmap, fib).await;
            }
            if let Some(old) = outranked {
                fib.route_ipv6_replaced(prefix, &entries[old], next, ok, table_id)
                    .await;
            }
        } else {
            // Same as the v4 twin: no netlink install, but connected
            // routes ride the FPM tee to APPL_DB.
            fib.fpm_tee_add(ipnet::IpNet::V6(*prefix), next, table_id)
                .await;
            next.set_fib(true);
        }
    }
    retry
}

fn rib_add_v6(table: &mut PrefixMap<Ipv6Net, RibEntries>, prefix: &Ipv6Net, entry: RibEntry) {
    let entries = table.entry(*prefix).or_default();
    entries.push(entry);
}

fn rib_add_system_v6(
    table: &mut PrefixMap<Ipv6Net, RibEntries>,
    prefix: &Ipv6Net,
    entry: RibEntry,
) {
    let entries = table.entry(*prefix).or_default();
    if entry.stale || matches!(entry.rtype, RibType::Kernel | RibType::Dhcp) {
        rib_add_kernel(entries, entry);
        return;
    }
    let index = if entry.is_connected() {
        // For connected routes, check both type and interface index
        rib_rtype_ifindex(entries, entry.rtype, entry.ifindex)
    } else {
        rib_rtype(entries, entry.rtype)
    };
    match index {
        None => {
            entries.push(entry);
        }
        Some(index) => {
            let e = entries.get_mut(index).unwrap();
            let nhop = match &mut e.nexthop {
                Nexthop::Uni(uni) => {
                    let Nexthop::Uni(euni) = entry.nexthop else {
                        return;
                    };
                    if uni.metric == euni.metric {
                        Nexthop::Uni(euni)
                    } else {
                        let mut pro = NexthopList::default();
                        pro.nexthops.push(NexthopMember::Uni(uni.clone()));
                        pro.nexthops.push(NexthopMember::Uni(euni));
                        pro.nexthops.sort_by_key(|m| m.metric());
                        e.metric = pro.metric();
                        Nexthop::List(pro)
                    }
                }
                Nexthop::List(list) => {
                    // Current One.
                    let mut btree = BTreeMap::new();

                    for member in list.nexthops.iter() {
                        btree.insert(member.metric(), member.clone());
                    }

                    let Nexthop::Uni(uni) = entry.nexthop else {
                        return;
                    };

                    btree.insert(uni.metric, NexthopMember::Uni(uni));

                    let vec: Vec<_> = btree.values().cloned().collect();
                    let list = NexthopList { nexthops: vec };

                    Nexthop::List(list)
                }
                _ => {
                    return;
                }
            };
            e.nexthop = nhop;
        }
    }
}

fn rib_replace_system_v6(
    table: &mut PrefixMap<Ipv6Net, RibEntries>,
    prefix: &Ipv6Net,
    entry: RibEntry,
) -> Vec<RibEntry> {
    let entries = table.entry(*prefix).or_default();
    if entry.stale || matches!(entry.rtype, RibType::Kernel | RibType::Dhcp) {
        return rib_replace_kernel(entries, &entry, true);
    }
    let index = if entry.is_connected() {
        // Connected entries are keyed by (type, ifindex) — mirror
        // rib_add_system_v6, so a shared-prefix entry on another
        // interface is neither examined nor evicted here.
        rib_rtype_ifindex(entries, entry.rtype, entry.ifindex)
    } else {
        rib_rtype(entries, entry.rtype)
    };
    let Some(index) = index else {
        return vec![];
    };
    let e = entries.get_mut(index).unwrap();
    let replace = match &mut e.nexthop {
        Nexthop::Uni(uni) => uni.metric == entry.metric,
        Nexthop::Multi(multi) => multi.metric == entry.metric,
        Nexthop::List(list) => {
            list.nexthops.retain(|m| m.metric() != entry.metric);
            if list.nexthops.len() == 1 {
                let member = list.nexthops.pop().unwrap();
                e.metric = member.metric();
                e.nexthop = match member {
                    NexthopMember::Uni(u) => Nexthop::Uni(u),
                    NexthopMember::Multi(m) => Nexthop::Multi(m),
                };
            }
            false
        }
        Nexthop::Link(_ifindex) => {
            // For connected routes, only replace if the interface index matches
            e.ifindex == entry.ifindex
        }
        // System (kernel) routes are never primary+backup protected.
        Nexthop::Protect(_) => false,
        Nexthop::Blackhole(bh) => bh.metric == entry.metric,
    };
    if replace {
        return if entry.is_connected() {
            rib_replace_connected_v6(table, prefix, entry.rtype, entry.ifindex)
        } else {
            rib_replace_v6(table, prefix, entry.rtype)
        };
    }
    vec![]
}

/// Remove only the connected entry belonging to `ifindex`. Two interfaces
/// can each hold a Connected entry for the same prefix, and deleting an
/// address on one must not evict the other's.
fn rib_replace_connected_v6(
    table: &mut PrefixMap<Ipv6Net, RibEntries>,
    prefix: &Ipv6Net,
    rtype: RibType,
    ifindex: u32,
) -> Vec<RibEntry> {
    let Some(entries) = table.get_mut(prefix) else {
        return vec![];
    };
    let (remain, replace): (Vec<_>, Vec<_>) = entries
        .drain(..)
        .partition(|x| !(x.rtype == rtype && x.ifindex == ifindex));
    *entries = remain;
    replace
}

fn rib_replace_v6(
    table: &mut PrefixMap<Ipv6Net, RibEntries>,
    prefix: &Ipv6Net,
    rtype: RibType,
) -> Vec<RibEntry> {
    let Some(entries) = table.get_mut(prefix) else {
        return vec![];
    };
    let (remain, replace): (Vec<_>, Vec<_>) = entries.drain(..).partition(|x| x.rtype != rtype);
    *entries = remain;
    replace
}

pub async fn ipv6_route_sync(
    table: &mut PrefixMap<Ipv6Net, RibEntries>,
    nmap: &mut NexthopMap,
    fib: &FibHandle,
    table_id: u32,
) -> bool {
    ipv6_route_sync_inner(table, nmap, fib, table_id, false)
        .await
        .0
}

/// IPv6 sibling of `ipv4_route_sync_collect`. See its docstring for the
/// default-table-only collection rule.
pub async fn ipv6_route_sync_collect(
    table: &mut PrefixMap<Ipv6Net, RibEntries>,
    nmap: &mut NexthopMap,
    fib: &FibHandle,
    table_id: u32,
) -> (bool, Vec<RedistDeltaV6>) {
    ipv6_route_sync_inner(table, nmap, fib, table_id, true).await
}

async fn ipv6_route_sync_inner(
    table: &mut PrefixMap<Ipv6Net, RibEntries>,
    nmap: &mut NexthopMap,
    fib: &FibHandle,
    table_id: u32,
    collect: bool,
) -> (bool, Vec<RedistDeltaV6>) {
    // Collect prefixes first so we don't hold the !Send `IterMut`
    // across the `ipv6_entry_selection` await.
    let prefixes: Vec<Ipv6Net> = table.iter().map(|(p, _)| p).collect();
    let mut retry = false;
    let mut deltas: Vec<RedistDeltaV6> = Vec::new();
    for p in prefixes {
        let Some(entries) = table.get_mut(&p) else {
            continue;
        };
        let before = collect
            .then(|| entries.iter().find(|e| e.is_selected()).cloned())
            .flatten();
        ipv6_entry_resolve(entries, nmap);
        retry |= ipv6_entry_selection(&p, entries, Vec::new(), nmap, fib, table_id).await;
        if collect {
            let after = entries.iter().find(|e| e.is_selected()).cloned();
            if super::redist::selected_changed_v6(&p, before.as_ref(), after.as_ref()) {
                deltas.push((p, before, after));
            }
        }
    }
    (retry, deltas)
}

fn ipv6_entry_resolve(entries: &mut RibEntries, nmap: &NexthopMap) {
    for entry in entries.iter_mut() {
        if entry.is_protocol() {
            entry_resolve(entry, nmap, false);
        }
    }
}

// Function is called when IPv6 rib is added.
fn rib_resolve_nexthop_v6(
    entry: &mut RibEntry,
    table: &PrefixMap<Ipv6Net, RibEntries>,
    nmap: &mut NexthopMap,
    table_id: u32,
) {
    // Only protocol entry.
    if !entry.is_protocol() {
        return;
    }
    let resolve = uni_resolver_v6(entry);
    if let Nexthop::Uni(uni) = &mut entry.nexthop {
        let _ = resolve(uni, nmap, table, table_id);
    }
    if let Nexthop::Multi(multi) = &mut entry.nexthop {
        let mut set = BTreeSet::<(usize, u8)>::new();
        for uni in multi.nexthops.iter_mut() {
            let valid = resolve(uni, nmap, table, table_id);
            if valid {
                set.insert((uni.gid, uni.weight));
            }
        }
        resolve_nexthop_multi(multi, nmap, set);
    }
    if let Nexthop::List(pro) = &mut entry.nexthop {
        // Mirror of the v4 fix: walk members explicitly so each
        // `NexthopMember::Multi` gets a kernel-side group allocated
        // (without this, the Multi wrapper's `gid` stays at 0 and
        // the FIB install fails with ENODEV at Nhid(0)).
        for member in pro.nexthops.iter_mut() {
            resolve_nexthop_member_v6(member, nmap, table, table_id);
        }
    }
    if let Nexthop::Protect(pro) = &mut entry.nexthop {
        // Same member-wise walk as List. Missing this block left v6
        // Protect entries (IS-IS v6 / OSPFv3 / SRv6 TI-LFA) with
        // every gid at 0 — `is_valid_nexthop` then never validated
        // the entry, so protected v6 routes silently never installed.
        for member in pro.members_mut() {
            resolve_nexthop_member_v6(member, nmap, table, table_id);
        }
        resolve_nexthop_protect(pro, nmap);
    }
    // If one of nexthop is valid, the entry is valid.
    entry.set_valid(entry.is_valid_nexthop(nmap));
}

/// v6 sibling of `resolve_nexthop_member`: resolve one List / Protect
/// member, allocating the kernel-side Multi group for ECMP members.
fn resolve_nexthop_member_v6(
    member: &mut NexthopMember,
    nmap: &mut NexthopMap,
    table: &PrefixMap<Ipv6Net, RibEntries>,
    table_id: u32,
) {
    match member {
        NexthopMember::Uni(uni) => {
            let _ = resolve_nexthop_uni_v6(uni, nmap, table, table_id);
        }
        NexthopMember::Multi(multi) => {
            let mut set = BTreeSet::<(usize, u8)>::new();
            for uni in multi.nexthops.iter_mut() {
                let valid = resolve_nexthop_uni_v6(uni, nmap, table, table_id);
                if valid {
                    set.insert((uni.gid, uni.weight));
                }
            }
            resolve_nexthop_multi(multi, nmap, set);
        }
    }
}

fn resolve_nexthop_uni_v6(
    uni: &mut NexthopUni,
    nmap: &mut NexthopMap,
    table: &PrefixMap<Ipv6Net, RibEntries>,
    table_id: u32,
) -> bool {
    if uni.addr_origin.is_some() && !super::r#static::resolve::apply_nht_v6(uni, table) {
        uni.valid = false;
        return false;
    }
    fetch_nexthop_uni_v6(uni, nmap, table, table_id)
}

/// IPv6 sibling of [`uni_resolver`].
fn uni_resolver_v6(
    entry: &RibEntry,
) -> fn(&mut NexthopUni, &mut NexthopMap, &PrefixMap<Ipv6Net, RibEntries>, u32) -> bool {
    if entry.rtype == RibType::Bgp {
        fetch_nexthop_uni_v6
    } else {
        resolve_nexthop_uni_v6
    }
}

/// IPv6 sibling of [`fetch_nexthop_uni`].
fn fetch_nexthop_uni_v6(
    uni: &mut NexthopUni,
    nmap: &mut NexthopMap,
    table: &PrefixMap<Ipv6Net, RibEntries>,
    table_id: u32,
) -> bool {
    crate::rib_trace!(
        RibNexthop,
        "[resolve_nexthop_uni_v6] addr={} gid_before={}",
        uni.addr,
        uni.gid
    );
    let Some(Group::Uni(group)) = nmap.fetch(uni, table_id) else {
        crate::rib_trace!(
            RibNexthop,
            "[resolve_nexthop_uni_v6] nmap.fetch returned None"
        );
        uni.valid = false;
        return false;
    };
    crate::rib_trace!(
        RibNexthop,
        "[resolve_nexthop_uni_v6] fetched group gid={} refcnt={} valid={} ifindex={:?}",
        group.gid(),
        group.refcnt(),
        group.is_valid(),
        group.ifindex(),
    );
    if group.refcnt() == 0 {
        group.resolve_v6(table);
        crate::rib_trace!(
            RibNexthop,
            "[resolve_nexthop_uni_v6] after resolve_v6 valid={} ifindex={:?}",
            group.is_valid(),
            group.ifindex(),
        );
    }
    group.refcnt_inc();

    uni.gid = group.gid();
    // Both halves flow through unchanged. The caller's origin (if
    // any) was preserved across `fetch` and `resolve_v6`; those
    // routines may have written `ifindex_resolved`.
    uni.ifindex_origin = group.ifindex_origin;
    uni.ifindex_resolved = group.ifindex_resolved;

    // Kept on the nexthop too, as in `resolve_nexthop_uni`.
    let valid = group.is_valid();
    uni.valid = valid;
    crate::rib_trace!(
        RibNexthop,
        "[resolve_nexthop_uni_v6] returning uni.gid={} uni.ifindex={:?} valid={}",
        uni.gid,
        uni.ifindex(),
        valid
    );
    valid
}

pub async fn ipv6_nexthop_sync(
    nmap: &mut NexthopMap,
    table: &PrefixMap<Ipv6Net, RibEntries>,
    vrf_tables: &BTreeMap<u32, VrfRibTables>,
    links: &BTreeMap<u32, Link>,
    fib: &FibHandle,
) {
    crate::rib_trace!(
        RibNexthop,
        "[ipv6_nexthop_sync] start; v6 table size={}",
        table.len()
    );
    for nhop in nmap.iter_mut() {
        if let Group::Uni(uni) = nhop {
            crate::rib_trace!(
                RibNexthop,
                "[ipv6_nexthop_sync] visiting uni gid={} addr={} ifindex={:?} valid={} installed={}",
                uni.gid(),
                uni.addr,
                uni.ifindex(),
                uni.is_valid(),
                uni.is_installed(),
            );
            // Origin wins — skip the table walk entirely when the
            // caller pinned the egress link, but only if that link
            // is still up. When it isn't, the kernel removed the
            // route on link-down; mark the group invalid so the
            // route_sync pass deselects and drops the FIB entry.
            if let Some(ifindex) = uni.ifindex_origin {
                let link_up = links
                    .get(&ifindex)
                    .is_some_and(|l| l.flags.is_up() && l.flags.is_lower_up());
                if link_up {
                    uni.set_valid(true);
                    if !uni.is_installed() {
                        let installed = fib.nexthop_add(&Group::Uni(uni.clone())).await;
                        uni.set_installed(installed);
                    }
                } else {
                    uni.set_valid(false);
                    uni.set_installed(false);
                }
                continue;
            }
            let ipv6_addr = match uni.addr {
                std::net::IpAddr::V4(_) => continue,
                std::net::IpAddr::V6(a) => a,
            };
            // Resolve against the table the nexthop's VRF names.
            let resolve_table = if uni.table_id == RT_TABLE_MAIN {
                Some(table)
            } else {
                vrf_tables.get(&uni.table_id).map(|t| &t.table_v6)
            };
            let ifindex = match resolve_table {
                Some(rt) => rib_resolve_v6(rt, ipv6_addr, &ResolveOpt::default()).is_valid(),
                None => 0,
            };
            crate::rib_trace!(
                RibNexthop,
                "[ipv6_nexthop_sync] resolved ifindex={} (0 means unresolved)",
                ifindex
            );
            if ifindex == 0 {
                uni.ifindex_resolved = None;
                uni.set_valid(false);
                // Keep `installed`; `nexthop_orphan_gc` removes the
                // kernel object after `ipv6_route_sync` (see the v4
                // path for the ordering rationale).
            } else {
                uni.ifindex_resolved = Some(ifindex);
                uni.set_valid(true);
                // Also when it is installed on another link than its own:
                // the kernel object keeps the link it was sent on, and
                // every route on it would keep leaving by that link.
                let on_link =
                    || resolve_table.is_some_and(|rt| rib_on_link_v6(rt, ipv6_addr, ifindex));
                if uni.needs_send(ifindex, on_link) {
                    let ok = fib.nexthop_add(&Group::Uni(uni.clone())).await;
                    uni.sent(ifindex, ok);
                }
            }
        }
    }
    protect_groups_sync(nmap, fib).await;

    crate::rib_trace!(RibNexthop, "[ipv6_nexthop_sync] done");
}

/// Remove kernel nexthop objects for recursive `Uni` groups that went
/// unresolvable (`!valid` but still `installed`). MUST run after the
/// IPv4 **and** IPv6 route syncs have withdrawn every route that
/// referenced them: a nexthop object can't be deleted while a route
/// still points at it without the kernel cascade-removing that route.
/// Address-family-agnostic — the kernel object is keyed by `gid`, so a
/// single pass over the group table covers both families.
pub async fn nexthop_orphan_gc(nmap: &mut NexthopMap, fib: &FibHandle) {
    for nhop in nmap.iter_mut() {
        if let Group::Uni(uni) = nhop
            && !uni.is_valid()
            && uni.is_installed()
        {
            fib.nexthop_del(&Group::Uni(uni.clone())).await;
            uni.set_installed(false);
        }
    }
}

use super::vrf::VrfRibTables;

#[cfg(test)]
mod tests {
    use super::super::inst::RT_TABLE_MAIN;
    use super::{
        AddrRecoveryState, RECOVERY_BURST_THRESHOLD, RECOVERY_COOLDOWN, RECOVERY_WINDOW,
        RecoveryDecision, SuppressReason, addr_recover_decide,
    };
    use std::time::{Duration, Instant};

    /// Linux semantics at one priority: IPv4 keeps routes side by side
    /// (`ip route append`), and deletes one by its next hops; IPv6 merges
    /// them into one multipath route, and a deletion reports only the
    /// next hops it removed.
    #[test]
    fn kernel_routes_follow_linux_priority_semantics() {
        use super::*;
        let leg = |addr: &str| NexthopUni {
            addr: addr.parse().unwrap(),
            ifindex_origin: Some(2),
            ..Default::default()
        };
        let route = |addrs: &[&str], append: bool| {
            let mut entry = RibEntry::new(RibType::Kernel);
            entry.metric = 1024;
            entry.kernel_append = append;
            entry.nexthop = if addrs.len() == 1 {
                Nexthop::Uni(leg(addrs[0]))
            } else {
                Nexthop::Multi(NexthopMulti {
                    metric: 1024,
                    nexthops: addrs.iter().map(|a| leg(a)).collect(),
                    ..Default::default()
                })
            };
            entry
        };
        let legs = |entries: &RibEntries| -> Vec<Vec<String>> {
            entries
                .iter()
                .map(|e| {
                    kernel_legs(&e.nexthop)
                        .iter()
                        .map(|l| l.addr.to_string())
                        .collect()
                })
                .collect()
        };

        // IPv6: one merged route; deleting a next hop keeps the others.
        let mut v6 = RibEntries::new();
        rib_add_kernel(&mut v6, route(&["2001:db8::2", "2001:db8::3"], false));
        rib_add_kernel(
            &mut v6,
            route(&["2001:db8::2", "2001:db8::3", "2001:db8::4"], false),
        );
        assert_eq!(
            legs(&v6),
            vec![vec!["2001:db8::2", "2001:db8::3", "2001:db8::4"]]
        );
        assert!(rib_replace_kernel(&mut v6, &route(&["2001:db8::3"], false), true).is_empty());
        assert_eq!(legs(&v6), vec![vec!["2001:db8::2", "2001:db8::4"]]);
        assert!(rib_replace_kernel(&mut v6, &route(&["2001:db8::2"], false), true).is_empty());
        assert!(matches!(v6[0].nexthop, Nexthop::Uni(_)));
        assert_eq!(legs(&v6), vec![vec!["2001:db8::4"]]);
        // The whole route: every remaining next hop is reported.
        assert_eq!(
            rib_replace_kernel(&mut v6, &route(&["2001:db8::4"], false), true).len(),
            1
        );
        assert!(v6.is_empty());
        // A deletion naming no next hop (a discard route) removes it.
        let mut hole = RibEntries::new();
        let mut blackhole = RibEntry::new(RibType::Kernel);
        blackhole.metric = 1024;
        blackhole.nexthop = Nexthop::blackhole(1024);
        rib_add_kernel(&mut hole, blackhole.clone());
        assert_eq!(rib_replace_kernel(&mut hole, &blackhole, true).len(), 1);

        // IPv4: an append sits beside the route; a replace takes the
        // first; a delete removes the route its next hops name, or the
        // first when they name none.
        let mut v4 = RibEntries::new();
        rib_add_kernel(&mut v4, route(&["192.0.2.2", "192.0.2.3"], false));
        rib_add_kernel(&mut v4, route(&["192.0.2.4"], true));
        assert_eq!(
            legs(&v4),
            vec![vec!["192.0.2.2", "192.0.2.3"], vec!["192.0.2.4"]]
        );
        rib_add_kernel(&mut v4, route(&["192.0.2.5"], false));
        assert_eq!(legs(&v4), vec![vec!["192.0.2.5"], vec!["192.0.2.4"]]);
        let removed = rib_replace_kernel(&mut v4, &route(&["192.0.2.4"], false), false);
        assert_eq!(legs(&removed), vec![vec!["192.0.2.4"]]);
        assert_eq!(legs(&v4), vec![vec!["192.0.2.5"]]);
        assert_eq!(
            rib_replace_kernel(&mut v4, &route(&["192.0.2.9"], false), false).len(),
            1
        );
        assert!(v4.is_empty());
    }

    #[test]
    fn startup_leftovers_preserve_each_priority_and_kind() {
        use super::*;
        let v4: Ipv4Net = "203.0.113.0/24".parse().unwrap();
        let v6: Ipv6Net = "2001:db8:abcd::/64".parse().unwrap();
        for rtype in [RibType::Static, RibType::Ospf, RibType::Isis, RibType::Bgp] {
            for backup in [
                Nexthop::Uni(NexthopUni {
                    metric: 200,
                    ..Default::default()
                }),
                Nexthop::Multi(NexthopMulti {
                    metric: 200,
                    ..Default::default()
                }),
                Nexthop::blackhole(200),
            ] {
                let mut primary = RibEntry::new(rtype);
                primary.stale = true;
                primary.metric = 100;
                primary.nexthop = Nexthop::Uni(NexthopUni {
                    metric: 100,
                    ..Default::default()
                });
                let mut secondary = primary.clone();
                secondary.metric = 200;
                secondary.nexthop = backup.clone();
                let mut table = PrefixMap::new();
                let mut table_v6 = PrefixMap::new();
                for entry in [secondary, primary.clone()] {
                    rib_add_system(&mut table, &v4, entry.clone());
                    rib_add_system_v6(&mut table_v6, &v6, entry);
                }
                // A duplicate at the same priority must update its kind
                // without discarding the other priority.
                primary.nexthop = Nexthop::blackhole(100);
                rib_add_system(&mut table, &v4, primary.clone());
                rib_add_system_v6(&mut table_v6, &v6, primary);
                for entries in [table.get(&v4).unwrap(), table_v6.get(&v6).unwrap()] {
                    assert_eq!(entries.len(), 2, "{rtype:?} {backup:?}");
                    assert!(entries.iter().all(|entry| entry.stale));
                    assert_eq!(entries[0].metric, 200);
                    assert_eq!(
                        std::mem::discriminant(&entries[0].nexthop),
                        std::mem::discriminant(&backup)
                    );
                    assert_eq!(entries[1].nexthop, Nexthop::blackhole(100));
                }
                assert_eq!(rib_replace(&mut table, &v4, rtype).len(), 2);
                assert_eq!(rib_replace_v6(&mut table_v6, &v6, rtype).len(), 2);
                assert!(table.get(&v4).unwrap().is_empty());
                assert!(table_v6.get(&v6).unwrap().is_empty());
            }
        }
    }

    #[test]
    fn ilm_next_picks_lowest_distance() {
        use super::IlmEntry;
        use super::ilm_next;
        use crate::rib::RibType;

        // Empty table has no winner.
        assert_eq!(ilm_next(&[]), None);

        // A lone candidate always wins.
        let isis = IlmEntry::new(RibType::Isis);
        assert_eq!(ilm_next(std::slice::from_ref(&isis)), Some(0));

        // OSPF (110) beats IS-IS (115) regardless of insertion order.
        let ospf = IlmEntry::new(RibType::Ospf);
        assert_eq!(ilm_next(&[isis.clone(), ospf.clone()]), Some(1));
        assert_eq!(ilm_next(&[ospf, isis]), Some(0));

        // Static (1) outranks BGP (20) and OSPF (110).
        let entries = [
            IlmEntry::new(RibType::Bgp),
            IlmEntry::new(RibType::Static),
            IlmEntry::new(RibType::Ospf),
        ];
        assert_eq!(ilm_next(&entries), Some(1));
    }

    #[test]
    fn ilm_next_metric_breaks_distance_tie() {
        use super::IlmEntry;
        use super::ilm_next;
        use crate::rib::RibType;

        // Same protocol and distance: the lower metric wins.
        let mut hi = IlmEntry::new(RibType::Ospf);
        let mut lo = IlmEntry::new(RibType::Ospf);
        hi.metric = 100;
        lo.metric = 10;
        assert_eq!(ilm_next(&[hi, lo]), Some(1));

        // Metric outranks the rtype tie-break: at equal distance, the
        // higher-code protocol wins when it has the lower metric.
        let mut a = IlmEntry::new(RibType::Other(10)); // lower rtype code
        let mut b = IlmEntry::new(RibType::Other(20)); // higher rtype code
        a.distance = 50;
        b.distance = 50;
        a.metric = 50;
        b.metric = 5;
        assert_eq!(ilm_next(&[a, b]), Some(1));
    }

    #[test]
    fn ilm_next_tie_breaks_on_rtype() {
        use super::IlmEntry;
        use super::ilm_next;
        use crate::rib::RibType;

        // Equal distance and metric: the lower protocol code wins.
        // Other(10).u8() = 10 < Other(20).u8() = 20, so index 1 wins.
        let mut a = IlmEntry::new(RibType::Other(20));
        let mut b = IlmEntry::new(RibType::Other(10));
        a.distance = 50;
        b.distance = 50;
        assert_eq!(ilm_next(&[a, b]), Some(1));
    }

    fn connected_entry(ifindex: u32) -> super::RibEntry {
        use crate::rib::RibType;
        let mut e = super::RibEntry::new(RibType::Connected);
        e.ifindex = ifindex;
        e.set_valid(true);
        e
    }

    #[test]
    fn replace_system_connected_is_ifindex_scoped_v4() {
        use super::{rib_add_system, rib_replace_system};
        use crate::rib::entry::RibEntries;
        use ipnet::Ipv4Net;
        use prefix_trie::PrefixMap;

        // Two interfaces hold a Connected entry for the same prefix.
        let mut table: PrefixMap<Ipv4Net, RibEntries> = PrefixMap::new();
        let prefix: Ipv4Net = "10.0.0.0/24".parse().unwrap();
        rib_add_system(&mut table, &prefix, connected_entry(1));
        rib_add_system(&mut table, &prefix, connected_entry(2));
        assert_eq!(table.get(&prefix).unwrap().len(), 2);

        // Deleting interface 2's connected route must evict only its
        // entry, not interface 1's.
        let removed = rib_replace_system(&mut table, &prefix, connected_entry(2));
        assert_eq!(removed.len(), 1);
        assert_eq!(removed[0].ifindex, 2);
        let remain = table.get(&prefix).unwrap();
        assert_eq!(remain.len(), 1);
        assert_eq!(remain[0].ifindex, 1);

        // A delete keyed to an interface with no entry is a no-op.
        let removed = rib_replace_system(&mut table, &prefix, connected_entry(7));
        assert!(removed.is_empty());
        assert_eq!(table.get(&prefix).unwrap().len(), 1);
    }

    #[test]
    fn replace_system_connected_is_ifindex_scoped_v6() {
        use super::{rib_add_system_v6, rib_replace_system_v6};
        use crate::rib::entry::RibEntries;
        use ipnet::Ipv6Net;
        use prefix_trie::PrefixMap;

        let mut table: PrefixMap<Ipv6Net, RibEntries> = PrefixMap::new();
        let prefix: Ipv6Net = "2001:db8:1::/64".parse().unwrap();
        rib_add_system_v6(&mut table, &prefix, connected_entry(1));
        rib_add_system_v6(&mut table, &prefix, connected_entry(2));
        assert_eq!(table.get(&prefix).unwrap().len(), 2);

        let removed = rib_replace_system_v6(&mut table, &prefix, connected_entry(2));
        assert_eq!(removed.len(), 1);
        assert_eq!(removed[0].ifindex, 2);
        let remain = table.get(&prefix).unwrap();
        assert_eq!(remain.len(), 1);
        assert_eq!(remain[0].ifindex, 1);

        let removed = rib_replace_system_v6(&mut table, &prefix, connected_entry(7));
        assert!(removed.is_empty());
        assert_eq!(table.get(&prefix).unwrap().len(), 1);
    }

    #[test]
    fn first_delete_recovers() {
        let mut state = AddrRecoveryState::default();
        let t0 = Instant::now();
        assert_eq!(
            addr_recover_decide(&mut state, t0),
            RecoveryDecision::Recover
        );
        assert_eq!(state.history.len(), 1);
        assert!(state.suppressed_until.is_none());
    }

    #[test]
    fn third_delete_within_window_suppresses() {
        let mut state = AddrRecoveryState::default();
        let t0 = Instant::now();

        assert_eq!(
            addr_recover_decide(&mut state, t0),
            RecoveryDecision::Recover
        );
        assert_eq!(
            addr_recover_decide(&mut state, t0 + Duration::from_secs(20)),
            RecoveryDecision::Recover
        );
        // Third delete inside the 60s window — trips the cool-down.
        assert_eq!(
            addr_recover_decide(&mut state, t0 + Duration::from_secs(40)),
            RecoveryDecision::Suppress(SuppressReason::JustTripped)
        );
        assert!(state.suppressed_until.is_some());
        assert_eq!(state.history.len(), RECOVERY_BURST_THRESHOLD);
    }

    #[test]
    fn during_cooldown_keeps_suppressing() {
        let mut state = AddrRecoveryState::default();
        let t0 = Instant::now();

        // Trip the cool-down.
        addr_recover_decide(&mut state, t0);
        addr_recover_decide(&mut state, t0 + Duration::from_secs(10));
        addr_recover_decide(&mut state, t0 + Duration::from_secs(20));

        // Mid cool-down — still suppressed.
        assert_eq!(
            addr_recover_decide(&mut state, t0 + Duration::from_secs(60)),
            RecoveryDecision::Suppress(SuppressReason::AlreadySuppressed)
        );
        assert_eq!(
            addr_recover_decide(&mut state, t0 + Duration::from_secs(300)),
            RecoveryDecision::Suppress(SuppressReason::AlreadySuppressed)
        );
    }

    #[test]
    fn cooldown_expires_and_recovery_resumes() {
        let mut state = AddrRecoveryState::default();
        let t0 = Instant::now();

        addr_recover_decide(&mut state, t0);
        addr_recover_decide(&mut state, t0 + Duration::from_secs(10));
        addr_recover_decide(&mut state, t0 + Duration::from_secs(20));
        assert!(state.suppressed_until.is_some());

        // After cool-down (10 min plus a margin) — fresh start.
        let after_cooldown =
            t0 + Duration::from_secs(20) + RECOVERY_COOLDOWN + Duration::from_secs(1);
        assert_eq!(
            addr_recover_decide(&mut state, after_cooldown),
            RecoveryDecision::Recover
        );
        assert!(state.suppressed_until.is_none());
        assert_eq!(state.history.len(), 1);
    }

    #[test]
    fn old_events_outside_window_dont_count() {
        let mut state = AddrRecoveryState::default();
        let t0 = Instant::now();

        // Two deletes both more than RECOVERY_WINDOW before the third
        // call's "now"; pruning should evict them so the third call
        // is treated as a fresh first event.
        addr_recover_decide(&mut state, t0);
        addr_recover_decide(&mut state, t0 + Duration::from_secs(10));
        let after = t0 + RECOVERY_WINDOW + Duration::from_secs(11);
        assert_eq!(
            addr_recover_decide(&mut state, after),
            RecoveryDecision::Recover
        );
        assert_eq!(state.history.len(), 1);
    }

    /// Regression: `Nexthop::List { Multi(...), Uni(backup) }` must
    /// allocate a kernel-side group for the nested Multi via
    /// `resolve_nexthop_multi`. Before the fix, only the Multi's
    /// leg Unis were resolved (via `iter_unis_mut`) and the Multi
    /// wrapper's `gid` stayed at 0 — the FIB then installed a route
    /// with `Nhid(0)` and the kernel returned ENODEV.
    #[test]
    fn list_with_nested_multi_resolves_multi_gid() {
        use super::super::entry::RibEntry;
        use super::super::nexthop::NexthopUni;
        use super::super::{Nexthop, NexthopList, NexthopMap, NexthopMember, NexthopMulti};
        use super::super::{RibEntries, RibType};
        use super::rib_resolve_nexthop;
        use ipnet::Ipv4Net;
        use prefix_trie::PrefixMap;

        let leg_a = NexthopUni::new("10.0.0.1".parse().unwrap(), 1011, vec![]);
        let leg_b = NexthopUni::new("10.0.0.2".parse().unwrap(), 1011, vec![]);
        let multi = NexthopMulti {
            metric: 1011,
            nexthops: vec![leg_a, leg_b],
            ..Default::default()
        };
        let backup = NexthopUni::new("10.0.0.3".parse().unwrap(), 1012, vec![]);

        let mut entry = RibEntry::new(RibType::Isis);
        entry.nexthop = Nexthop::List(NexthopList {
            nexthops: vec![NexthopMember::Multi(multi), NexthopMember::Uni(backup)],
        });

        let mut nmap = NexthopMap::default();
        let table: PrefixMap<Ipv4Net, RibEntries> = PrefixMap::new();
        rib_resolve_nexthop(&mut entry, &table, &mut nmap, 0);

        let Nexthop::List(pro) = &entry.nexthop else {
            panic!("entry.nexthop should still be List");
        };
        let multi_member = pro
            .nexthops
            .iter()
            .find_map(|m| match m {
                NexthopMember::Multi(m) => Some(m),
                _ => None,
            })
            .expect("multi member preserved");
        assert!(
            multi_member.gid != 0,
            "nested Multi must get a kernel-side group allocated (gid != 0)"
        );
        for leg in &multi_member.nexthops {
            assert!(leg.gid != 0, "each leg also gets a gid");
        }
    }

    /// `Nexthop::Protect` twin of the test above: the ECMP primary
    /// member must get its kernel-side Multi group allocated, and the
    /// Uni backup its own group, when the IGPs hand the RIB a
    /// primary+repair pair.
    #[test]
    fn protect_with_nested_multi_resolves_multi_gid() {
        use super::super::entry::RibEntry;
        use super::super::nexthop::{NexthopProtect, NexthopUni};
        use super::super::{Nexthop, NexthopMap, NexthopMember, NexthopMulti};
        use super::super::{RibEntries, RibType};
        use super::rib_resolve_nexthop;
        use ipnet::Ipv4Net;
        use prefix_trie::PrefixMap;

        let leg_a = NexthopUni::new("10.0.0.1".parse().unwrap(), 1011, vec![]);
        let leg_b = NexthopUni::new("10.0.0.2".parse().unwrap(), 1011, vec![]);
        let multi = NexthopMulti {
            metric: 1011,
            nexthops: vec![leg_a, leg_b],
            ..Default::default()
        };
        let backup = NexthopUni::new("10.0.0.3".parse().unwrap(), 1012, vec![]);

        let mut entry = RibEntry::new(RibType::Isis);
        entry.nexthop = Nexthop::Protect(NexthopProtect {
            primary: NexthopMember::Multi(multi),
            backup: NexthopMember::Uni(backup),
            gid: 0,
            promoted: false,
        });

        let mut nmap = NexthopMap::default();
        let table: PrefixMap<Ipv4Net, RibEntries> = PrefixMap::new();
        rib_resolve_nexthop(&mut entry, &table, &mut nmap, 0);

        let Nexthop::Protect(pro) = &entry.nexthop else {
            panic!("entry.nexthop should still be Protect");
        };
        let NexthopMember::Multi(multi_member) = &pro.primary else {
            panic!("primary Multi preserved");
        };
        assert!(
            multi_member.gid != 0,
            "primary Multi must get a kernel-side group allocated (gid != 0)"
        );
        for leg in &multi_member.nexthops {
            assert!(leg.gid != 0, "each leg also gets a gid");
        }
        let NexthopMember::Uni(backup_uni) = &pro.backup else {
            panic!("backup Uni preserved");
        };
        assert!(backup_uni.gid != 0, "backup Uni gets its own group");
    }

    /// In the kernel-failover design, a Uni primary gets a
    /// protection indirection group allocated and stamped into
    /// `pro.gid`; the same (primary, backup) pair on a second entry
    /// dedupes onto the same gid (that sharing is what makes the
    /// switchover O(1) in prefixes).
    #[test]
    fn protect_uni_primary_allocates_indirection_group() {
        use super::super::entry::RibEntry;
        use super::super::nexthop::{GroupTrait, NexthopProtect, NexthopUni};
        use super::super::{Group, Nexthop, NexthopMap, NexthopMember};
        use super::super::{RibEntries, RibType};
        use super::rib_resolve_nexthop;
        use ipnet::Ipv4Net;
        use prefix_trie::PrefixMap;

        let mk_entry = || {
            let mut primary = NexthopUni::new("10.0.0.1".parse().unwrap(), 20, vec![]);
            primary.ifindex_origin = Some(10);
            let mut backup = NexthopUni::new("10.0.0.5".parse().unwrap(), 21, vec![]);
            backup.ifindex_origin = Some(20);
            let mut entry = RibEntry::new(RibType::Isis);
            entry.nexthop = Nexthop::Protect(NexthopProtect {
                primary: NexthopMember::Uni(primary),
                backup: NexthopMember::Uni(backup),
                gid: 0,
                promoted: false,
            });
            entry
        };

        let mut nmap = NexthopMap::default();
        let table: PrefixMap<Ipv4Net, RibEntries> = PrefixMap::new();

        let mut entry_a = mk_entry();
        rib_resolve_nexthop(&mut entry_a, &table, &mut nmap, 0);
        let Nexthop::Protect(pro_a) = &entry_a.nexthop else {
            panic!("still Protect");
        };
        assert_ne!(pro_a.gid, 0, "Uni primary must get an indirection group");

        let Some(Group::Protect(grp)) = nmap.get(pro_a.gid) else {
            panic!("Group::Protect allocated in nmap");
        };
        let (NexthopMember::Uni(p), NexthopMember::Uni(b)) = (&pro_a.primary, &pro_a.backup) else {
            panic!("members stay Uni");
        };
        assert_eq!(grp.primary_gid, p.gid);
        assert_eq!(grp.backup_gid, b.gid);
        // ifindex_origin pinned both members valid, so the wrapper is
        // installable straight away.
        assert!(grp.is_valid());

        // Second entry with the same pair: same indirection gid.
        let mut entry_b = mk_entry();
        rib_resolve_nexthop(&mut entry_b, &table, &mut nmap, 0);
        let Nexthop::Protect(pro_b) = &entry_b.nexthop else {
            panic!("still Protect");
        };
        assert_eq!(pro_a.gid, pro_b.gid, "same (primary, backup) pair dedupes");
        assert_eq!(nmap.get(pro_b.gid).unwrap().refcnt(), 2);
    }

    /// Candidate selection for the switchover walks only
    /// protection groups whose ACTIVE primary rides the failed
    /// (table, addr) adjacency and whose repair is actually usable.
    #[test]
    fn protect_switch_candidates_match_and_gate() {
        use super::super::entry::RibEntry;
        use super::super::nexthop::{GroupTrait, NexthopProtect, NexthopUni, ProtectActive};
        use super::super::{Group, Nexthop, NexthopMap, NexthopMember};
        use super::super::{RibEntries, RibType};
        use super::rib_resolve_nexthop;
        use ipnet::Ipv4Net;
        use prefix_trie::PrefixMap;

        let mut primary = NexthopUni::new("10.0.0.1".parse().unwrap(), 20, vec![]);
        primary.ifindex_origin = Some(10);
        let mut backup = NexthopUni::new("10.0.0.5".parse().unwrap(), 21, vec![]);
        backup.ifindex_origin = Some(20);
        let mut entry = RibEntry::new(RibType::Isis);
        entry.nexthop = Nexthop::Protect(NexthopProtect {
            primary: NexthopMember::Uni(primary),
            backup: NexthopMember::Uni(backup),
            gid: 0,
            promoted: false,
        });

        let mut nmap = NexthopMap::default();
        let table: PrefixMap<Ipv4Net, RibEntries> = PrefixMap::new();
        rib_resolve_nexthop(&mut entry, &table, &mut nmap, 0);
        let Nexthop::Protect(pro) = &entry.nexthop else {
            panic!("still Protect");
        };
        let (pro_gid, backup_gid) = match (&pro.backup, pro.gid) {
            (NexthopMember::Uni(b), gid) => (gid, b.gid),
            _ => panic!("backup stays Uni"),
        };

        // Repair not yet installed in the kernel: not a candidate.
        let addr: std::net::IpAddr = "10.0.0.1".parse().unwrap();
        assert!(nmap.protect_switch_candidates(0, addr).is_empty());

        // Live repair: candidate, keyed by the primary's (table, addr).
        nmap.get_mut(backup_gid).unwrap().set_installed(true);
        assert_eq!(nmap.protect_switch_candidates(0, addr), vec![pro_gid]);
        assert!(
            nmap.protect_switch_candidates(0, "10.0.0.9".parse().unwrap())
                .is_empty(),
            "other gateways unaffected"
        );
        assert!(
            nmap.protect_switch_candidates(254, addr).is_empty(),
            "other tables unaffected"
        );

        // Already switched: nothing left to protect with.
        if let Some(Group::Protect(gp)) = nmap.get_mut(pro_gid) {
            gp.active = ProtectActive::Switched;
        }
        assert!(nmap.protect_switch_candidates(0, addr).is_empty());
    }

    /// The eviction/restore pair must be exact inverses: whatever
    /// `protect_evict_candidates` drops from a group's kernel
    /// membership, `protect_restore_candidates` has to find again once
    /// the adjacency returns. Eviction removes the leg from `valid`,
    /// so a restore query that also scanned `valid` would match
    /// nothing and the group would stay shrunk forever — the
    /// ecmp_bfd_evict failure.
    #[test]
    fn protect_restore_candidates_find_what_eviction_dropped() {
        use super::super::entry::RibEntry;
        use super::super::nexthop::{NexthopMulti, NexthopUni};
        use super::super::{Group, Nexthop, NexthopMap};
        use super::super::{RibEntries, RibType};
        use super::rib_resolve_nexthop;
        use ipnet::Ipv4Net;
        use prefix_trie::PrefixMap;

        // Two-leg ECMP, both legs pinned to live links so they resolve.
        let mut leg_a = NexthopUni::new("10.1.0.2".parse().unwrap(), 20, vec![]);
        leg_a.ifindex_origin = Some(10);
        let mut leg_b = NexthopUni::new("10.2.0.2".parse().unwrap(), 20, vec![]);
        leg_b.ifindex_origin = Some(20);
        let mut entry = RibEntry::new(RibType::Isis);
        entry.nexthop = Nexthop::Multi(NexthopMulti {
            metric: 20,
            nexthops: vec![leg_a, leg_b],
            gid: 0,
            bare_links: Vec::new(),
        });

        let mut nmap = NexthopMap::default();
        let table: PrefixMap<Ipv4Net, RibEntries> = PrefixMap::new();
        rib_resolve_nexthop(&mut entry, &table, &mut nmap, 0);
        let Nexthop::Multi(multi) = &entry.nexthop else {
            panic!("still Multi");
        };
        let (gid, a_gid) = (multi.gid, multi.nexthops[0].gid);

        let failed: std::net::IpAddr = "10.1.0.2".parse().unwrap();
        // Healthy: the kernel holds every leg, so there is nothing to
        // restore — the message must be a no-op in steady state.
        assert!(
            nmap.protect_restore_candidates(0, failed).is_empty(),
            "a group with full membership is not a restore candidate"
        );

        // BFD down: eviction drops the failed leg from kernel membership.
        let evicted = nmap.protect_evict_candidates(0, failed);
        assert_eq!(evicted, vec![(gid, a_gid)]);
        if let Some(Group::Multi(m)) = nmap.get_mut(gid) {
            m.valid.retain(|(m, _)| *m != a_gid);
        }

        // BFD up: the same (table, addr) now names a shrunken group.
        assert_eq!(
            nmap.protect_restore_candidates(0, failed),
            vec![(gid, a_gid)]
        );
        assert!(
            nmap.protect_restore_candidates(0, "10.9.9.9".parse().unwrap())
                .is_empty(),
            "other gateways unaffected"
        );
        assert!(
            nmap.protect_restore_candidates(254, failed).is_empty(),
            "other tables unaffected"
        );

        // The surviving leg was never evicted, so it never needs restoring.
        assert!(
            nmap.protect_restore_candidates(0, "10.2.0.2".parse().unwrap())
                .is_empty(),
            "the leg that stayed up is not a restore candidate"
        );
    }

    /// A seg6 repair is switchover-eligible like any other live Uni
    /// backup: seg6 members forward correctly through groups (the
    /// black-hole theory was refuted — design doc correction), so
    /// SRv6 TI-LFA gets the same kernel fast path.
    #[test]
    fn protect_switch_candidates_include_seg6_backup() {
        use super::super::entry::RibEntry;
        use super::super::nexthop::{GroupTrait, NexthopProtect, NexthopUni};
        use super::super::{Nexthop, NexthopMap, NexthopMember};
        use super::super::{RibEntries, RibType};
        use super::rib_resolve_nexthop_v6;
        use ipnet::Ipv6Net;
        use prefix_trie::PrefixMap;

        let mut primary = NexthopUni::new("fe80::1".parse().unwrap(), 2, vec![]);
        primary.ifindex_origin = Some(10);
        let mut backup = NexthopUni::new("fe80::2".parse().unwrap(), 3, vec![]);
        backup.ifindex_origin = Some(20);
        backup.segs = vec!["fcbb:bbbb:8::".parse().unwrap()];
        backup.encap_type = Some(isis_packet::srv6::EncapType::HInsert);
        let mut entry = RibEntry::new(RibType::Ospf);
        entry.nexthop = Nexthop::Protect(NexthopProtect {
            primary: NexthopMember::Uni(primary),
            backup: NexthopMember::Uni(backup),
            gid: 0,
            promoted: false,
        });

        let mut nmap = NexthopMap::default();
        let table: PrefixMap<Ipv6Net, RibEntries> = PrefixMap::new();
        rib_resolve_nexthop_v6(&mut entry, &table, &mut nmap, 254);
        let Nexthop::Protect(pro) = &entry.nexthop else {
            panic!("still Protect");
        };
        assert_ne!(pro.gid, 0, "plain primary still gets its group");
        let NexthopMember::Uni(b) = &pro.backup else {
            panic!("backup Uni");
        };
        nmap.get_mut(b.gid).unwrap().set_installed(true);
        assert_eq!(
            nmap.protect_switch_candidates(254, "fe80::1".parse().unwrap()),
            vec![pro.gid],
            "a live seg6 repair is a switchover candidate"
        );
    }

    /// A switched group encodes the repair as its kernel
    /// member, and a producer re-adding the same pair (post-flap SPF)
    /// reverts it to the primary with a pending re-install.
    #[test]
    fn protect_switch_flips_active_and_reassert_reverts() {
        use super::super::entry::RibEntry;
        use super::super::nexthop::{GroupTrait, NexthopProtect, NexthopUni, ProtectActive};
        use super::super::{Group, Nexthop, NexthopMap, NexthopMember};
        use super::super::{RibEntries, RibType};
        use super::rib_resolve_nexthop;
        use ipnet::Ipv4Net;
        use prefix_trie::PrefixMap;

        let mk_entry = || {
            let mut primary = NexthopUni::new("10.0.0.1".parse().unwrap(), 20, vec![]);
            primary.ifindex_origin = Some(10);
            let mut backup = NexthopUni::new("10.0.0.5".parse().unwrap(), 21, vec![]);
            backup.ifindex_origin = Some(20);
            let mut entry = RibEntry::new(RibType::Isis);
            entry.nexthop = Nexthop::Protect(NexthopProtect {
                primary: NexthopMember::Uni(primary),
                backup: NexthopMember::Uni(backup),
                gid: 0,
                promoted: false,
            });
            entry
        };

        let mut nmap = NexthopMap::default();
        let table: PrefixMap<Ipv4Net, RibEntries> = PrefixMap::new();
        let mut entry = mk_entry();
        rib_resolve_nexthop(&mut entry, &table, &mut nmap, 0);
        let Nexthop::Protect(pro) = &entry.nexthop else {
            panic!("still Protect");
        };
        let (primary_gid, backup_gid) = match (&pro.primary, &pro.backup) {
            (NexthopMember::Uni(p), NexthopMember::Uni(b)) => (p.gid, b.gid),
            _ => panic!("members stay Uni"),
        };

        // Simulate the switchover state flip.
        let Some(Group::Protect(gp)) = nmap.get_mut(pro.gid) else {
            panic!("protect group");
        };
        assert_eq!(gp.active_gid(), primary_gid, "steady state holds primary");
        gp.active = ProtectActive::Switched;
        gp.set_installed(true);
        assert_eq!(gp.active_gid(), backup_gid, "switched state holds repair");

        // Same pair re-added (the producer believes the primary is
        // healthy again): the group reverts and queues a re-install.
        let pro_gid = pro.gid;
        let mut entry2 = mk_entry();
        rib_resolve_nexthop(&mut entry2, &table, &mut nmap, 0);
        let Some(Group::Protect(gp)) = nmap.get_mut(pro_gid) else {
            panic!("protect group");
        };
        assert_eq!(gp.active, ProtectActive::Primary, "reassert reverts");
        assert!(
            !gp.is_installed(),
            "pending re-install so the sync pass re-sends the group"
        );
    }

    /// A BFD-dead leg makes its ECMP groups eviction
    /// candidates, keyed by the leg's (table, addr); the leg itself
    /// is marked invalid so the sync passes can't resurrect it.
    #[test]
    fn protect_evict_candidates_match_ecmp_groups() {
        use super::super::entry::RibEntry;
        use super::super::nexthop::{GroupTrait, NexthopUni};
        use super::super::{Group, Nexthop, NexthopMap, NexthopMulti};
        use super::super::{RibEntries, RibType};
        use super::rib_resolve_nexthop;
        use ipnet::Ipv4Net;
        use prefix_trie::PrefixMap;

        let mut leg_a = NexthopUni::new("10.1.0.2".parse().unwrap(), 10, vec![]);
        leg_a.ifindex_origin = Some(10);
        let mut leg_b = NexthopUni::new("10.2.0.2".parse().unwrap(), 10, vec![]);
        leg_b.ifindex_origin = Some(20);
        let multi = NexthopMulti {
            metric: 10,
            nexthops: vec![leg_a, leg_b],
            ..Default::default()
        };
        let mut entry = RibEntry::new(RibType::Isis);
        entry.nexthop = Nexthop::Multi(multi);

        let mut nmap = NexthopMap::default();
        let table: PrefixMap<Ipv4Net, RibEntries> = PrefixMap::new();
        rib_resolve_nexthop(&mut entry, &table, &mut nmap, 0);
        let Nexthop::Multi(multi) = &entry.nexthop else {
            panic!("still Multi");
        };
        let (a_gid, b_gid, multi_gid) = (multi.nexthops[0].gid, multi.nexthops[1].gid, multi.gid);
        assert_ne!(multi_gid, 0, "ECMP group allocated");

        let addr_a: std::net::IpAddr = "10.1.0.2".parse().unwrap();
        assert_eq!(
            nmap.protect_evict_candidates(0, addr_a),
            vec![(multi_gid, a_gid)]
        );
        assert!(
            nmap.protect_evict_candidates(254, addr_a).is_empty(),
            "other tables unaffected"
        );
        assert!(
            nmap.protect_evict_candidates(0, "10.9.9.9".parse().unwrap())
                .is_empty(),
            "other gateways unaffected"
        );

        // Simulate the eviction state change the async path performs.
        nmap.get_mut(a_gid).unwrap().set_valid(false);
        if let Some(Group::Multi(m)) = nmap.get_mut(multi_gid) {
            m.valid.retain(|(g, _)| *g != a_gid);
        }
        // The dead leg left the LIVE membership: no longer a candidate
        // (idempotence), and the surviving leg is intact.
        assert!(nmap.protect_evict_candidates(0, addr_a).is_empty());
        let Some(Group::Multi(m)) = nmap.get(multi_gid) else {
            panic!("multi group survives");
        };
        assert_eq!(m.valid.len(), 1);
        assert!(m.valid.iter().any(|(g, _)| *g == b_gid));
        assert_eq!(m.set.len(), 2, "configured membership untouched");
    }

    /// SRv6-encap'd primaries get the indirection group like any
    /// other Uni primary. (They were excluded for a while on a
    /// "seg6-inline-in-group black-holes" theory that kfree_skb
    /// drop-reason tracing later refuted — see the design doc
    /// correction; this test pins the un-exclusion.)
    #[test]
    fn protect_srv6_primary_gets_indirection_group() {
        use super::super::entry::RibEntry;
        use super::super::nexthop::{NexthopProtect, NexthopUni};
        use super::super::{Nexthop, NexthopMap, NexthopMember};
        use super::super::{RibEntries, RibType};
        use super::rib_resolve_nexthop_v6;
        use ipnet::Ipv6Net;
        use prefix_trie::PrefixMap;

        // Repair promoted to primary (backup-as-primary): inline SRH
        // via the repair neighbor.
        let mut primary = NexthopUni::new("2001:db8:0:2::2".parse().unwrap(), 12, vec![]);
        primary.ifindex_origin = Some(10);
        primary.segs = vec!["fcbb:bbbb:8::".parse().unwrap()];
        primary.encap_type = Some(isis_packet::srv6::EncapType::HInsert);
        let mut backup = NexthopUni::new("2001:db8:0:1::2".parse().unwrap(), 13, vec![]);
        backup.ifindex_origin = Some(20);

        let mut entry = RibEntry::new(RibType::Isis);
        entry.nexthop = Nexthop::Protect(NexthopProtect {
            primary: NexthopMember::Uni(primary),
            backup: NexthopMember::Uni(backup),
            gid: 0,
            promoted: false,
        });

        let mut nmap = NexthopMap::default();
        let table: PrefixMap<Ipv6Net, RibEntries> = PrefixMap::new();
        rib_resolve_nexthop_v6(&mut entry, &table, &mut nmap, 0);

        let Nexthop::Protect(pro) = &entry.nexthop else {
            panic!("still Protect");
        };
        let NexthopMember::Uni(p) = &pro.primary else {
            panic!("primary stays Uni");
        };
        assert_ne!(p.gid, 0, "the seg6 member gets its own group");
        assert_ne!(
            pro.gid, 0,
            "SRv6 primary is wrapped in an indirection group like any other"
        );
    }

    /// The nesting constraint: a Multi (ECMP) primary gets NO
    /// indirection group — its own ECMP group is the future switch
    /// point — so `pro.gid` stays 0 and routes reference member gids
    /// exactly as without protection.
    #[test]
    fn protect_multi_primary_gets_no_indirection_group() {
        use super::super::entry::RibEntry;
        use super::super::nexthop::{NexthopProtect, NexthopUni};
        use super::super::{Nexthop, NexthopMap, NexthopMember, NexthopMulti};
        use super::super::{RibEntries, RibType};
        use super::rib_resolve_nexthop;
        use ipnet::Ipv4Net;
        use prefix_trie::PrefixMap;

        let leg_a = NexthopUni::new("10.0.0.1".parse().unwrap(), 20, vec![]);
        let leg_b = NexthopUni::new("10.0.0.2".parse().unwrap(), 20, vec![]);
        let multi = NexthopMulti {
            metric: 20,
            nexthops: vec![leg_a, leg_b],
            ..Default::default()
        };
        let backup = NexthopUni::new("10.0.0.5".parse().unwrap(), 21, vec![]);

        let mut entry = RibEntry::new(RibType::Isis);
        entry.nexthop = Nexthop::Protect(NexthopProtect {
            primary: NexthopMember::Multi(multi),
            backup: NexthopMember::Uni(backup),
            gid: 0,
            promoted: false,
        });

        let mut nmap = NexthopMap::default();
        let table: PrefixMap<Ipv4Net, RibEntries> = PrefixMap::new();
        rib_resolve_nexthop(&mut entry, &table, &mut nmap, 0);

        let Nexthop::Protect(pro) = &entry.nexthop else {
            panic!("still Protect");
        };
        assert_eq!(pro.gid, 0, "Multi primary: ECMP group is the switch point");
    }

    /// Regression: the v6 resolver was missing the `Protect` block
    /// entirely, so v6 protected entries (IS-IS v6 / OSPFv3 / SRv6
    /// TI-LFA) kept every gid at 0, never validated, and silently
    /// never installed. The v4 twin above passed all along — this
    /// pins the v6 path.
    #[test]
    fn protect_resolves_gids_on_v6_path() {
        use super::super::entry::RibEntry;
        use super::super::nexthop::{NexthopProtect, NexthopUni};
        use super::super::{Nexthop, NexthopMap, NexthopMember, NexthopMulti};
        use super::super::{RibEntries, RibType};
        use super::rib_resolve_nexthop_v6;
        use ipnet::Ipv6Net;
        use prefix_trie::PrefixMap;

        let leg_a = NexthopUni::new("fe80::a:1".parse().unwrap(), 1011, vec![]);
        let leg_b = NexthopUni::new("fe80::a:2".parse().unwrap(), 1011, vec![]);
        let multi = NexthopMulti {
            metric: 1011,
            nexthops: vec![leg_a, leg_b],
            ..Default::default()
        };
        let backup = NexthopUni::new("fe80::a:3".parse().unwrap(), 1012, vec![]);

        let mut entry = RibEntry::new(RibType::Isis);
        entry.nexthop = Nexthop::Protect(NexthopProtect {
            primary: NexthopMember::Multi(multi),
            backup: NexthopMember::Uni(backup),
            gid: 0,
            promoted: false,
        });

        let mut nmap = NexthopMap::default();
        let table: PrefixMap<Ipv6Net, RibEntries> = PrefixMap::new();
        rib_resolve_nexthop_v6(&mut entry, &table, &mut nmap, 0);

        let Nexthop::Protect(pro) = &entry.nexthop else {
            panic!("entry.nexthop should still be Protect");
        };
        let NexthopMember::Multi(multi_member) = &pro.primary else {
            panic!("primary Multi preserved");
        };
        assert!(
            multi_member.gid != 0,
            "primary Multi must get a kernel-side group allocated (gid != 0)"
        );
        for leg in &multi_member.nexthops {
            assert!(leg.gid != 0, "each leg also gets a gid");
        }
        let NexthopMember::Uni(backup_uni) = &pro.backup else {
            panic!("backup Uni preserved");
        };
        assert!(backup_uni.gid != 0, "backup Uni gets its own group");
    }

    /// Sibling of the test above with the SRv6 TI-LFA member shape:
    /// a link-local primary plus a seg6-encap (H.Insert carrier)
    /// backup must resolve both members and validate the entry, or
    /// the protected route never installs.
    #[test]
    fn protect_v6_with_seg6_backup_resolves_and_validates() {
        use super::super::entry::RibEntry;
        use super::super::nexthop::{NexthopProtect, NexthopUni};
        use super::super::{Nexthop, NexthopMap, NexthopMember};
        use super::super::{RibEntries, RibType};
        use super::rib_resolve_nexthop_v6;
        use ipnet::Ipv6Net;
        use prefix_trie::PrefixMap;

        let mut primary = NexthopUni::new("fe80::1".parse().unwrap(), 2, vec![]);
        primary.ifindex_origin = Some(10);
        let mut backup = NexthopUni::new("fe80::2".parse().unwrap(), 3, vec![]);
        backup.ifindex_origin = Some(11);
        backup.segs = vec!["fcbb:bbbb:5:e003:e002::".parse().unwrap()];
        backup.encap_type = Some(isis_packet::srv6::EncapType::HInsert);

        let mut entry = RibEntry::new(RibType::Ospf);
        entry.nexthop = Nexthop::Protect(NexthopProtect {
            primary: NexthopMember::Uni(primary),
            backup: NexthopMember::Uni(backup),
            gid: 0,
            promoted: false,
        });

        let mut nmap = NexthopMap::default();
        let table: PrefixMap<Ipv6Net, RibEntries> = PrefixMap::new();
        rib_resolve_nexthop_v6(&mut entry, &table, &mut nmap, 254);

        let Nexthop::Protect(pro) = &entry.nexthop else {
            panic!("entry.nexthop should still be Protect");
        };
        let NexthopMember::Uni(p) = &pro.primary else {
            panic!("primary Uni preserved");
        };
        let NexthopMember::Uni(b) = &pro.backup else {
            panic!("backup Uni preserved");
        };
        assert!(p.gid != 0, "primary resolves to a group");
        assert!(b.gid != 0, "seg6 backup resolves to its own group");
        assert!(
            entry.is_valid(),
            "a Protect route with resolvable members must validate"
        );
    }

    /// A recursive static resolved through an IS-IS `Protect` covering
    /// route must follow a `backup-as-primary` member swap: the
    /// re-resolve rewrites the uni to the promoted repair (egress +
    /// inherited label stack) and clears the FIB flag so the sync pass
    /// re-pushes the kernel route at the new nexthop group.
    #[test]
    fn static_reresolve_follows_protect_promotion() {
        use super::super::entry::RibEntry;
        use super::super::nexthop::{Label, NexthopProtect, NexthopUni};
        use super::super::{Nexthop, NexthopMap, NexthopMember};
        use super::super::{RibEntries, RibType};
        use super::{resolve_nexthop_uni, static_reresolve_entry_v4};
        use ipnet::Ipv4Net;
        use prefix_trie::PrefixMap;
        use std::net::IpAddr;

        fn uni(addr: &str, metric: u32, labels: Vec<u32>, ifindex: u32) -> NexthopUni {
            let mut u = NexthopUni::new(
                addr.parse::<IpAddr>().unwrap(),
                metric,
                labels.into_iter().map(Label::Explicit).collect(),
            );
            u.ifindex_origin = Some(ifindex);
            u
        }
        fn protect(primary: NexthopUni, backup: NexthopUni) -> RibEntry {
            let mut e = RibEntry::new(RibType::Isis);
            e.valid = true;
            e.distance = 115;
            e.metric = 12;
            e.nexthop = Nexthop::Protect(NexthopProtect {
                primary: NexthopMember::Uni(primary),
                backup: NexthopMember::Uni(backup),
                gid: 0,
                promoted: false,
            });
            e
        }
        let spf = || uni("192.168.10.2", 12, vec![16800], 2);
        let repair = || uni("192.168.3.2", 13, vec![16500, 15003, 15002], 3);

        let mut nmap = NexthopMap::default();
        let mut table: PrefixMap<Ipv4Net, RibEntries> = PrefixMap::new();
        table.insert(
            "10.0.0.8/32".parse().unwrap(),
            vec![protect(spf(), repair())],
        );

        // Static 172.168.1.0/24 via 10.0.0.8, resolved and installed.
        let mut u = NexthopUni {
            addr: "10.0.0.8".parse::<IpAddr>().unwrap(),
            addr_origin: Some("10.0.0.8".parse::<IpAddr>().unwrap()),
            ..Default::default()
        };
        let _ = resolve_nexthop_uni(&mut u, &mut nmap, &table, 254);
        assert_eq!(u.addr, "192.168.10.2".parse::<IpAddr>().unwrap());
        assert_eq!(u.mpls_label, vec![16800]);

        let mut entry = RibEntry::new(RibType::Static);
        entry.valid = true;
        entry.nexthop = Nexthop::Uni(u);
        entry.set_selected(true);
        entry.set_fib(true);

        // Same table: nothing moved — the installed belief must stay.
        let snapshot = table.clone();
        static_reresolve_entry_v4(&mut entry, &snapshot, &mut nmap, 254);
        assert!(
            entry.is_fib(),
            "unchanged resolution must not force a reinstall"
        );

        // backup-as-primary: the repair takes the primary slot.
        table.insert(
            "10.0.0.8/32".parse().unwrap(),
            vec![protect(repair(), spf())],
        );
        let snapshot = table.clone();
        static_reresolve_entry_v4(&mut entry, &snapshot, &mut nmap, 254);
        let Nexthop::Uni(u) = &entry.nexthop else {
            panic!("static stays a Uni");
        };
        assert_eq!(u.addr, "192.168.3.2".parse::<IpAddr>().unwrap());
        assert_eq!(u.mpls_label, vec![16500, 15003, 15002]);
        assert!(
            !entry.is_fib(),
            "changed resolution must clear the FIB flag so the route is re-pushed"
        );
    }

    /// IPv6 sibling: the v6 re-resolve pass walks the same shapes as
    /// v4 (including the List/Protect arms added for parity) and
    /// clears the FIB flag on a moved resolution.
    #[test]
    fn static_reresolve_v6_follows_protect_promotion() {
        use super::super::entry::RibEntry;
        use super::super::nexthop::{Label, NexthopProtect, NexthopUni};
        use super::super::{Nexthop, NexthopMap, NexthopMember};
        use super::super::{RibEntries, RibType};
        use super::{resolve_nexthop_uni_v6, static_reresolve_entry_v6};
        use ipnet::Ipv6Net;
        use prefix_trie::PrefixMap;
        use std::net::IpAddr;

        fn uni(addr: &str, metric: u32, labels: Vec<u32>, ifindex: u32) -> NexthopUni {
            let mut u = NexthopUni::new(
                addr.parse::<IpAddr>().unwrap(),
                metric,
                labels.into_iter().map(Label::Explicit).collect(),
            );
            u.ifindex_origin = Some(ifindex);
            u
        }
        fn protect(primary: NexthopUni, backup: NexthopUni) -> RibEntry {
            let mut e = RibEntry::new(RibType::Isis);
            e.valid = true;
            e.distance = 115;
            e.metric = 12;
            e.nexthop = Nexthop::Protect(NexthopProtect {
                primary: NexthopMember::Uni(primary),
                backup: NexthopMember::Uni(backup),
                gid: 0,
                promoted: false,
            });
            e
        }
        let spf = || uni("2001:db8:10::2", 12, vec![16800], 2);
        let repair = || uni("2001:db8:3::2", 13, vec![16500, 15003, 15002], 3);

        let mut nmap = NexthopMap::default();
        let mut table: PrefixMap<Ipv6Net, RibEntries> = PrefixMap::new();
        table.insert(
            "2001:db8::8/128".parse().unwrap(),
            vec![protect(spf(), repair())],
        );

        let mut u = NexthopUni {
            addr: "2001:db8::8".parse::<IpAddr>().unwrap(),
            addr_origin: Some("2001:db8::8".parse::<IpAddr>().unwrap()),
            ..Default::default()
        };
        let _ = resolve_nexthop_uni_v6(&mut u, &mut nmap, &table, 254);
        assert_eq!(u.mpls_label, vec![16800]);

        let mut entry = RibEntry::new(RibType::Static);
        entry.valid = true;
        entry.nexthop = Nexthop::Uni(u);
        entry.set_selected(true);
        entry.set_fib(true);

        table.insert(
            "2001:db8::8/128".parse().unwrap(),
            vec![protect(repair(), spf())],
        );
        let snapshot = table.clone();
        static_reresolve_entry_v6(&mut entry, &snapshot, &mut nmap, 254);
        let Nexthop::Uni(u) = &entry.nexthop else {
            panic!("static stays a Uni");
        };
        assert_eq!(u.addr, "2001:db8:3::2".parse::<IpAddr>().unwrap());
        assert_eq!(u.mpls_label, vec![16500, 15003, 15002]);
        assert!(!entry.is_fib());
    }

    /// A floating static, `203.0.113.0/24` through `192.0.2.1` and, at
    /// metric 10, through `198.51.100.1`, with the connected routes its
    /// gateways resolve on; `links` says which of the two are there.
    fn floating_static(
        links: [bool; 2],
    ) -> (
        super::RibEntry,
        prefix_trie::PrefixMap<ipnet::Ipv4Net, crate::rib::RibEntries>,
        crate::rib::NexthopMap,
    ) {
        use crate::rib::nexthop::NexthopUni;
        use crate::rib::{Nexthop, NexthopList, NexthopMap, NexthopMember, RibType};
        use std::net::IpAddr;

        let table = floating_static_table(links);
        let member = |gateway: &str, metric| {
            let addr: IpAddr = gateway.parse().unwrap();
            NexthopMember::Uni(NexthopUni {
                addr,
                addr_origin: Some(addr),
                metric,
                ..Default::default()
            })
        };
        let mut entry = super::RibEntry::new(RibType::Static);
        entry.nexthop = Nexthop::List(NexthopList {
            nexthops: vec![member("192.0.2.1", 0), member("198.51.100.1", 10)],
        });
        let mut nmap = NexthopMap::default();
        super::rib_resolve_nexthop(&mut entry, &table, &mut nmap, 254);
        (entry, table, nmap)
    }

    fn floating_static_table(
        links: [bool; 2],
    ) -> prefix_trie::PrefixMap<ipnet::Ipv4Net, crate::rib::RibEntries> {
        let mut table = prefix_trie::PrefixMap::new();
        for (up, prefix, ifindex) in [
            (links[0], "192.0.2.0/24", 2),
            (links[1], "198.51.100.0/24", 3),
        ] {
            if up {
                let mut connected = connected_entry(ifindex);
                connected.set_selected(true);
                connected.set_fib(true);
                table.insert(prefix.parse().unwrap(), vec![connected]);
            }
        }
        table
    }

    /// Which of a floating route's members resolve, in order.
    fn members_valid(entry: &super::RibEntry) -> Vec<bool> {
        let crate::rib::Nexthop::List(list) = &entry.nexthop else {
            panic!("a floating route is a List");
        };
        list.nexthops.iter().map(|m| m.is_valid()).collect()
    }

    /// The FIB installs a floating route member by member, on each
    /// member's `valid`, and the first install comes straight after the
    /// resolve at add time: before any sync pass has copied the flag over
    /// from the nexthop group. So that resolve must set it, and must
    /// leave it clear on a member whose gateway is not reachable — a
    /// floating static committed while its backup's link is down.
    #[test]
    fn a_floating_route_knows_its_live_members_when_it_is_added() {
        let (entry, _, _) = floating_static([true, true]);
        assert_eq!(members_valid(&entry), [true, true]);
        assert!(entry.is_valid());

        let (entry, _, _) = floating_static([true, false]);
        assert_eq!(members_valid(&entry), [true, false]);
        assert!(entry.is_valid(), "one member is enough for the entry");

        let (entry, _, _) = floating_static([false, false]);
        assert_eq!(members_valid(&entry), [false, false]);
        assert!(!entry.is_valid());
    }

    /// A member whose gateway stops resolving while its link stays up
    /// (the address it was on-link through is removed) keeps its kernel
    /// route: the nexthop object outlives the connected route. The
    /// re-resolve hands the member back as it was installed, nexthop id
    /// included, so its route can be deleted; and only then, not for a
    /// member that was already out of the kernel.
    #[test]
    fn a_floating_static_reports_the_member_it_lost_while_installed() {
        use super::static_reresolve_entry_v4;

        let (mut entry, table, mut nmap) = floating_static([true, true]);
        entry.set_selected(true);
        entry.set_fib(true);
        let crate::rib::Nexthop::List(list) = &entry.nexthop else {
            panic!("a floating route is a List");
        };
        let primary_gid = list.nexthops[0].iter_unis().next().unwrap().gid;
        assert_ne!(primary_gid, 0);

        // Nothing moved: nothing lost, and no reinstall.
        let lost = static_reresolve_entry_v4(&mut entry, &table, &mut nmap, 254);
        assert!(lost.is_empty());
        assert!(entry.is_fib());

        // The primary's connected route goes.
        let table = floating_static_table([false, true]);
        let lost = static_reresolve_entry_v4(&mut entry, &table, &mut nmap, 254);
        assert_eq!(lost.len(), 1, "the primary's route is still in the kernel");
        assert_eq!(lost[0].gid, primary_gid, "deleted by the id it names");
        assert_eq!(lost[0].metric, 0);
        assert_eq!(members_valid(&entry), [false, true]);
        assert!(!entry.is_fib(), "pushed again on what is left");

        // Still gone on the next pass: it is reported once.
        entry.set_fib(true);
        let lost = static_reresolve_entry_v4(&mut entry, &table, &mut nmap, 254);
        assert!(lost.is_empty());
        assert!(entry.is_fib());

        // Back: pushed again, with nothing to delete.
        let table = floating_static_table([true, true]);
        let lost = static_reresolve_entry_v4(&mut entry, &table, &mut nmap, 254);
        assert!(lost.is_empty());
        assert_eq!(members_valid(&entry), [true, true]);
        assert!(!entry.is_fib());
    }

    /// Not installed, so no kernel route of ours to delete: an entry
    /// that lost the selection, or one whose push is still pending.
    #[test]
    fn a_floating_static_that_is_not_installed_loses_no_routes() {
        use super::static_reresolve_entry_v4;

        let gone = floating_static_table([false, true]);
        let (mut entry, _, mut nmap) = floating_static([true, true]);
        entry.set_selected(true);
        entry.set_fib(false);
        assert!(static_reresolve_entry_v4(&mut entry, &gone, &mut nmap, 254).is_empty());

        let (mut entry, _, mut nmap) = floating_static([true, true]);
        entry.set_selected(false);
        entry.set_fib(false);
        assert!(static_reresolve_entry_v4(&mut entry, &gone, &mut nmap, 254).is_empty());
    }

    /// A member's link going down takes its kernel route with it, while
    /// the entry stays installed on the other member. When the link
    /// returns, the sync pass must push the entry again or that member
    /// stays out of the kernel for good — for any protocol's floating
    /// route, not only a static's, whose re-resolve happens to do it.
    #[test]
    fn a_floating_route_is_pushed_again_when_a_member_comes_back() {
        use super::entry_resolve;
        use crate::rib::nexthop::GroupTrait;
        use crate::rib::{Nexthop, RibType};

        let (mut entry, _, mut nmap) = floating_static([true, true]);
        // As an IGP would hand it over: no gateway of its own to re-resolve.
        entry.rtype = RibType::Ospf;
        entry.set_selected(true);
        entry.set_fib(true);
        let Nexthop::List(list) = &entry.nexthop else {
            panic!("a floating route is a List");
        };
        let backup_gid = list.nexthops[1].iter_unis().next().unwrap().gid;

        // Steady state: a sync pass changes nothing.
        entry_resolve(&mut entry, &nmap, false);
        assert!(entry.is_fib());

        // The backup's link goes down: the entry stays installed.
        nmap.get_mut(backup_gid).unwrap().set_valid(false);
        entry_resolve(&mut entry, &nmap, true);
        assert_eq!(members_valid(&entry), [true, false]);
        assert!(entry.is_valid());
        assert!(entry.is_fib(), "the primary is still in the kernel");

        // And comes back.
        nmap.get_mut(backup_gid).unwrap().set_valid(true);
        entry_resolve(&mut entry, &nmap, false);
        assert_eq!(members_valid(&entry), [true, true]);
        assert!(!entry.is_fib(), "the backup's route has to be put back");

        // Once: the next pass leaves the reinstalled entry alone.
        entry.set_fib(true);
        entry_resolve(&mut entry, &nmap, false);
        assert!(entry.is_fib());
    }

    /// A route replacing another for the same prefix takes over the
    /// kernel route at each of its own priorities in place, so only the
    /// old route's other priorities are left to delete.
    #[test]
    fn a_replacement_leaves_only_the_old_routes_other_priorities() {
        use super::super::entry::RibEntry;
        use super::super::nexthop::{NexthopProtect, NexthopUni};
        use super::super::{Nexthop, NexthopMember, RibType};
        use super::uncovered_priorities;
        let uni = |addr: &str, metric: u32| NexthopUni {
            addr: addr.parse().unwrap(),
            metric,
            ..Default::default()
        };
        let entry = |nexthop: Nexthop| {
            let mut e = RibEntry::new(RibType::Bgp);
            e.nexthop = nexthop;
            e
        };
        let a = entry(Nexthop::Uni(uni("10.0.0.1", 0)));
        assert!(
            uncovered_priorities(&a, &a, false, RT_TABLE_MAIN).is_empty(),
            "an identical re-add"
        );
        let b = entry(Nexthop::Uni(uni("10.0.0.3", 0)));
        assert!(
            uncovered_priorities(&a, &b, false, RT_TABLE_MAIN).is_empty(),
            "another next hop at the same priority"
        );
        let c = entry(Nexthop::Uni(uni("10.0.0.1", 20)));
        assert_eq!(
            uncovered_priorities(&a, &c, false, RT_TABLE_MAIN),
            vec![0],
            "a metric change moves the route to another priority"
        );
        let protected = entry(Nexthop::Protect(NexthopProtect {
            primary: NexthopMember::Uni(uni("10.0.0.1", 20)),
            backup: NexthopMember::Uni(uni("10.0.0.2", 30)),
            gid: 0,
            promoted: false,
        }));
        assert_eq!(
            uncovered_priorities(&protected, &c, false, RT_TABLE_MAIN),
            vec![30],
            "the primary's priority is taken over, the backup's is not"
        );
        // Linux reports an IPv6 priority of 0 as 1024: the same route.
        let v6 = |metric| entry(Nexthop::Uni(uni("2001:db8::1", metric)));
        assert!(uncovered_priorities(&v6(0), &v6(1024), true, RT_TABLE_MAIN).is_empty());
        assert_eq!(
            uncovered_priorities(&v6(0), &v6(20), true, RT_TABLE_MAIN),
            vec![1024]
        );
    }

    /// IPv6 has no kernel priority 0: Linux installs such a route at
    /// 1024. Between the paths of one route that is another order, the
    /// path at metric 0 behind every backup below 1024, so there it goes
    /// in at 1 and whatever is in its way moves up.
    #[test]
    fn an_ipv6_routes_paths_keep_their_metrics_order_in_the_kernel() {
        use super::path_priorities;
        // IPv4 takes the metrics as they are.
        assert_eq!(path_priorities(&[0, 10], false, 0..=u32::MAX), [0, 10]);
        // One priority: left to the kernel.
        assert_eq!(path_priorities(&[0], true, 1..=u32::MAX), [1024]);
        assert_eq!(path_priorities(&[20], true, 1..=u32::MAX), [20]);
        assert_eq!(path_priorities(&[0, 0], true, 1..=u32::MAX), [1024, 1024]);
        // Several: the path at 0 first, as configured.
        assert_eq!(path_priorities(&[0, 10], true, 1..=u32::MAX), [1, 10]);
        assert_eq!(path_priorities(&[0, 2000], true, 1..=u32::MAX), [1, 2000]);
        // A path whose metric that takes moves up by one, and so on.
        assert_eq!(path_priorities(&[0, 1, 10], true, 1..=u32::MAX), [1, 2, 10]);
        assert_eq!(
            path_priorities(&[0, 1, 2, 5], true, 1..=u32::MAX),
            [1, 2, 3, 5]
        );
        assert_eq!(
            path_priorities(&[0, u32::MAX - 1, u32::MAX], true, 1..=u32::MAX),
            [1, u32::MAX - 1, u32::MAX]
        );
        // Nothing at 0: the metrics, whatever their order.
        assert_eq!(path_priorities(&[5, 10], true, 1..=u32::MAX), [5, 10]);
        assert_eq!(path_priorities(&[13, 12], true, 1..=u32::MAX), [13, 12]);
        // By path, not by rank.
        assert_eq!(path_priorities(&[10, 0], true, 1..=u32::MAX), [10, 1]);
    }

    /// A VRF's IPv6 table keeps priority 1 for the throw routes of its
    /// SIDs: the kernel replaces a route at the same priority, whoever
    /// installed it. A customer's route to the SID's own address must not
    /// get there, with any MED.
    #[test]
    fn no_ipv6_route_of_a_vrf_is_at_the_throw_routes_priority() {
        use super::super::entry::RibEntry;
        use super::super::nexthop::NexthopUni;
        use super::super::{Nexthop, NexthopList, NexthopMember, RibType};
        use super::{kernel_priorities, uncovered_priorities};

        const VRF: u32 = 1001;
        let uni = |metric| NexthopUni {
            metric,
            ..Default::default()
        };
        let entry = |nexthop: Nexthop| {
            let mut e = RibEntry::new(RibType::Bgp);
            e.nexthop = nexthop;
            e
        };
        let single = |metric| entry(Nexthop::Uni(uni(metric)));
        let floating = |metrics: &[u32]| {
            entry(Nexthop::List(NexthopList {
                nexthops: metrics
                    .iter()
                    .map(|&m| NexthopMember::Uni(uni(m)))
                    .collect(),
            }))
        };
        assert_eq!(kernel_priorities(&single(1), true, VRF), [2]);
        assert_eq!(kernel_priorities(&single(0), true, VRF), [1024]);
        assert_eq!(kernel_priorities(&single(20), true, VRF), [20]);
        assert_eq!(
            kernel_priorities(&entry(Nexthop::blackhole(1)), true, VRF),
            [2]
        );
        assert_eq!(kernel_priorities(&floating(&[0, 10]), true, VRF), [2, 10]);
        // In order, and apart from each other, all the same.
        assert_eq!(
            kernel_priorities(&floating(&[0, 1, 2, 9]), true, VRF),
            [2, 3, 4, 9]
        );
        // The other tables have no throw routes.
        assert_eq!(kernel_priorities(&single(1), true, RT_TABLE_MAIN), [1]);
        assert_eq!(kernel_priorities(&single(1), false, VRF), [1]);
        // What an earlier version left at 1 is removed from there.
        let mut left = single(1);
        left.stale = true;
        assert_eq!(kernel_priorities(&left, true, VRF), [1]);
        assert_eq!(uncovered_priorities(&left, &single(1), true, VRF), [1]);
        // Metrics 1 and 2 are one kernel route.
        assert!(uncovered_priorities(&single(1), &single(2), true, VRF).is_empty());
    }

    /// Nor is one where the table ends, of either family: a customer's
    /// default route with the MED of the unreachable default would replace
    /// it, and leave the table open when it goes.
    #[test]
    fn no_route_of_a_vrf_is_at_the_unreachable_defaults_priority() {
        use super::super::entry::RibEntry;
        use super::super::nexthop::{NexthopProtect, NexthopUni};
        use super::super::{Nexthop, NexthopMember, RibType};
        use super::VRF_UNREACHABLE_METRIC as END;
        use super::kernel_priorities;

        const VRF: u32 = 1001;
        let uni = |metric| NexthopUni {
            metric,
            ..Default::default()
        };
        let single = |metric| {
            let mut e = RibEntry::new(RibType::Bgp);
            e.nexthop = Nexthop::Uni(uni(metric));
            e
        };
        let protected = |primary, backup| {
            let mut e = RibEntry::new(RibType::Bgp);
            e.nexthop = Nexthop::Protect(NexthopProtect {
                primary: NexthopMember::Uni(uni(primary)),
                backup: NexthopMember::Uni(uni(backup)),
                gid: 0,
                promoted: false,
            });
            e
        };
        for v6 in [false, true] {
            for metric in [END, END + 1, u32::MAX] {
                assert_eq!(kernel_priorities(&single(metric), v6, VRF), [END - 1]);
                assert_eq!(
                    kernel_priorities(&single(metric), v6, RT_TABLE_MAIN),
                    [metric]
                );
            }
            assert_eq!(kernel_priorities(&single(END - 1), v6, VRF), [END - 1]);
            // The paths of one route stay apart and in order.
            for (primary, backup) in [(END, END + 1), (END - 1, END), (u32::MAX - 1, u32::MAX)] {
                assert_eq!(
                    kernel_priorities(&protected(primary, backup), v6, VRF),
                    [END - 2, END - 1]
                );
            }
            // What an earlier version put there is removed from there.
            let mut left = single(END);
            left.stale = true;
            assert_eq!(kernel_priorities(&left, v6, VRF), [END]);
        }
        // IPv4 has a priority 0, and nothing of ours at 1.
        assert_eq!(kernel_priorities(&protected(0, 1), false, VRF), [0, 1]);
    }

    /// What the mapping means for a route that changes shape: the routes
    /// to delete are told by kernel priority, so a static that gains or
    /// loses its backup leaves nothing behind at the priority its primary
    /// had before.
    #[test]
    fn an_ipv6_static_changing_shape_leaves_no_route_behind() {
        use super::super::entry::RibEntry;
        use super::super::nexthop::{NexthopProtect, NexthopUni};
        use super::super::{Nexthop, NexthopList, NexthopMember, RibType};
        use super::{kernel_priorities, uncovered_priorities};

        let member = |metric| {
            NexthopMember::Uni(NexthopUni {
                addr: "2001:db8::1".parse().unwrap(),
                metric,
                ..Default::default()
            })
        };
        let entry = |nexthop: Nexthop| {
            let mut e = RibEntry::new(RibType::Static);
            e.nexthop = nexthop;
            e
        };
        let floating = |metrics: &[u32]| {
            entry(Nexthop::List(NexthopList {
                nexthops: metrics.iter().map(|&m| member(m)).collect(),
            }))
        };
        let single = floating(&[0]);
        let pair = floating(&[0, 10]);
        let triple = floating(&[0, 1, 10]);
        assert_eq!(kernel_priorities(&single, true, RT_TABLE_MAIN), [1024]);
        assert_eq!(kernel_priorities(&pair, true, RT_TABLE_MAIN), [1, 10]);
        assert_eq!(kernel_priorities(&triple, true, RT_TABLE_MAIN), [1, 2, 10]);
        assert_eq!(kernel_priorities(&pair, false, RT_TABLE_MAIN), [0, 10]);

        // A backup is added: the primary moves from 1024 to 1.
        assert_eq!(
            uncovered_priorities(&single, &pair, true, RT_TABLE_MAIN),
            [1024]
        );
        // And removed again.
        assert_eq!(
            uncovered_priorities(&pair, &single, true, RT_TABLE_MAIN),
            [1, 10]
        );
        // A tier in between: nothing moves.
        assert!(uncovered_priorities(&pair, &triple, true, RT_TABLE_MAIN).is_empty());
        assert_eq!(
            uncovered_priorities(&triple, &pair, true, RT_TABLE_MAIN),
            [2]
        );

        // A protected route's two paths go by the same rule.
        let protected = entry(Nexthop::Protect(NexthopProtect {
            primary: member(0),
            backup: member(1),
            gid: 0,
            promoted: false,
        }));
        assert_eq!(kernel_priorities(&protected, true, RT_TABLE_MAIN), [1, 2]);
        assert_eq!(kernel_priorities(&protected, false, RT_TABLE_MAIN), [0, 1]);
    }

    /// The IPv6 twin of the lost-member test: the route to delete is at
    /// the member's kernel priority, which for the member at metric 0 of
    /// a floating route is 1. Named at its metric, the delete would match
    /// by nexthop id alone at any priority; a member moved up from its
    /// metric would not be matched at all.
    #[test]
    fn an_ipv6_floating_static_loses_a_member_at_its_kernel_priority() {
        use super::static_reresolve_entry_v6;
        use crate::rib::nexthop::NexthopUni;
        use crate::rib::{Nexthop, NexthopList, NexthopMap, NexthopMember, RibEntries, RibType};
        use ipnet::Ipv6Net;
        use prefix_trie::PrefixMap;
        use std::net::IpAddr;

        let table = |links: [bool; 3]| {
            let mut table: PrefixMap<Ipv6Net, RibEntries> = PrefixMap::new();
            for (up, prefix, ifindex) in [
                (links[0], "2001:db8:a::/64", 2),
                (links[1], "2001:db8:b::/64", 3),
                (links[2], "2001:db8:c::/64", 4),
            ] {
                if up {
                    let mut connected = connected_entry(ifindex);
                    connected.set_selected(true);
                    connected.set_fib(true);
                    table.insert(prefix.parse().unwrap(), vec![connected]);
                }
            }
            table
        };
        let member = |gateway: &str, metric| {
            let addr: IpAddr = gateway.parse().unwrap();
            NexthopMember::Uni(NexthopUni {
                addr,
                addr_origin: Some(addr),
                metric,
                ..Default::default()
            })
        };
        let mut entry = super::RibEntry::new(RibType::Static);
        entry.nexthop = Nexthop::List(NexthopList {
            nexthops: vec![
                member("2001:db8:a::1", 0),
                member("2001:db8:b::1", 1),
                member("2001:db8:c::1", 10),
            ],
        });
        let mut nmap = NexthopMap::default();
        let all = table([true, true, true]);
        super::rib_resolve_nexthop_v6(&mut entry, &all, &mut nmap, 254);
        assert_eq!(members_valid(&entry), [true, true, true]);
        entry.set_selected(true);
        entry.set_fib(true);
        let gids: Vec<usize> = match &entry.nexthop {
            Nexthop::List(list) => list.iter_unis().map(|uni| uni.gid).collect(),
            _ => unreachable!(),
        };

        // The first two gateways stop resolving.
        let lost =
            static_reresolve_entry_v6(&mut entry, &table([false, false, true]), &mut nmap, 254);
        let lost: Vec<(usize, u32)> = lost.iter().map(|uni| (uni.gid, uni.metric)).collect();
        assert_eq!(lost, [(gids[0], 1), (gids[1], 2)]);
        assert_eq!(members_valid(&entry), [false, false, true]);
        assert!(!entry.is_fib());
    }
    /// Deleting a VRF takes its tables out of the RIB and lets go of
    /// what their routes held: the next-hop group of a route, and what
    /// was noted of the table's routes. Another table's are left alone.
    /// Nothing here is installed, so the kernel is not asked anything;
    /// `deleting_a_vrf_withdraws_what_was_installed_in_its_table` is
    /// the same with a kernel.
    #[tokio::test]
    async fn a_deleted_vrfs_table_lets_go_of_what_its_routes_held() {
        use super::*;
        use crate::rib::Rib;
        use crate::rib::nexthop::GroupTrait;
        use crate::rib::vrf::VrfRibTables;
        const TABLE: u32 = 77;
        const OTHER: u32 = 78;
        let mut rib = Rib::new(false).unwrap();
        let v4: Ipv4Net = "10.7.0.0/16".parse().unwrap();
        let v6: Ipv6Net = "2001:db8:7::/48".parse().unwrap();
        let mut held = Vec::new();
        for table in [TABLE, OTHER] {
            let mut tables = VrfRibTables::new();
            for addr in ["198.51.100.2", "2001:db8:2::2"] {
                let mut uni = NexthopUni {
                    addr: addr.parse().unwrap(),
                    ifindex_origin: Some(2),
                    ..Default::default()
                };
                let group = rib.nmap.fetch_uni(&uni, table).unwrap();
                group.refcnt_inc();
                uni.gid = group.gid();
                held.push((table, uni.gid));
                let mut entry = RibEntry::new(RibType::Bgp);
                entry.distance = 200;
                let is_v6 = uni.addr.is_ipv6();
                entry.nexthop = Nexthop::Uni(uni);
                // A kernel's own route beside it holds nothing.
                let entries = vec![entry, RibEntry::new(RibType::Kernel)];
                if is_v6 {
                    tables.table_v6.insert(v6, entries);
                } else {
                    tables.table.insert(v4, entries);
                }
            }
            rib.vrf_tables.insert(table, tables);
            rib.legacy_statics.insert((table, IpNet::V4(v4), 0));
            rib.learned_ra.insert((table, IpNet::V6(v6), 1024));
        }
        assert!(held.iter().all(|(_, gid)| rib.nmap.get(*gid).is_some()));

        rib.vrf_table_withdraw(TABLE).await;
        assert!(!rib.vrf_tables.contains_key(&TABLE));
        assert!(rib.vrf_tables.contains_key(&OTHER));
        for (table, gid) in &held {
            assert_eq!(rib.nmap.get(*gid).is_some(), *table == OTHER, "{table}");
        }
        assert_eq!(
            rib.legacy_statics.iter().map(|k| k.0).collect::<Vec<_>>(),
            [OTHER]
        );
        assert_eq!(
            rib.learned_ra.iter().map(|k| k.0).collect::<Vec<_>>(),
            [OTHER]
        );
        // A table the RIB does not have is nothing to withdraw.
        rib.vrf_table_withdraw(TABLE).await;
    }

    /// The tests below: a BGP route whose next hop is the loopback of a
    /// router two hops away, which IS-IS reaches through `10.0.12.2` on
    /// interface 7, and which BGP tracks.
    mod attach {
        use super::super::super::entry::RibEntry;
        use super::super::super::inst::RT_TABLE_MAIN;
        use super::super::super::nexthop::{Group, Label, NexthopMulti, NexthopUni};
        use super::super::super::nht::{self, NhtRegistry};
        use super::super::super::{Nexthop, NexthopMap, RibEntries, RibType};
        use super::super::{attach_nexthops, rib_resolve_nexthop, rib_resolve_nexthop_v6};
        use crate::rib::nexthop::group::GroupTrait;
        use ipnet::{Ipv4Net, Ipv6Net};
        use prefix_trie::PrefixMap;
        use std::net::IpAddr;

        const GATEWAY: &str = "192.168.3.3";
        const ATTACHED: &str = "10.0.12.2";
        const IFINDEX: u32 = 7;

        fn ip(addr: &str) -> IpAddr {
            addr.parse().unwrap()
        }

        fn connected(ifindex: u32) -> RibEntry {
            let mut e = RibEntry::new(RibType::Connected);
            e.ifindex = ifindex;
            e.valid = true;
            e
        }

        fn isis(addr: &str, ifindex: u32) -> RibEntry {
            let mut e = RibEntry::new(RibType::Isis);
            e.valid = true;
            e.distance = 115;
            let mut uni = NexthopUni::new(ip(addr), 10, vec![]);
            uni.ifindex_origin = Some(ifindex);
            e.nexthop = Nexthop::Uni(uni);
            e
        }

        fn bgp(nexthop: Nexthop) -> RibEntry {
            let mut e = RibEntry::new(RibType::Bgp);
            e.distance = 200;
            e.valid = true;
            e.nexthop = nexthop;
            e
        }

        fn via(addr: &str) -> NexthopUni {
            NexthopUni {
                addr: ip(addr),
                valid: true,
                ..Default::default()
            }
        }

        fn table() -> PrefixMap<Ipv4Net, RibEntries> {
            let mut t: PrefixMap<Ipv4Net, RibEntries> = PrefixMap::new();
            t.insert(
                "192.168.3.3/32".parse().unwrap(),
                vec![isis(ATTACHED, IFINDEX)],
            );
            t.insert("10.0.12.0/30".parse().unwrap(), vec![connected(IFINDEX)]);
            t
        }

        /// The registry once BGP tracks each of `gateways` in the main
        /// table and was told what it resolves to in `table`.
        fn tracking(table: &PrefixMap<Ipv4Net, RibEntries>, gateways: &[&str]) -> NhtRegistry {
            let mut reg = NhtRegistry::default();
            for gateway in gateways {
                reg.register("bgp".into(), 0, ip(gateway));
                reg.entries.get_mut(&(0, ip(gateway))).unwrap().resolution =
                    nht::resolve_v4(table, gateway.parse().unwrap());
            }
            reg
        }

        /// What the RIB does with a BGP route added to the main table.
        fn add(
            entry: &mut RibEntry,
            table: &PrefixMap<Ipv4Net, RibEntries>,
            nht: &NhtRegistry,
            nmap: &mut NexthopMap,
        ) {
            attach_nexthops(0, "203.0.113.0/24".parse().unwrap(), entry, nht);
            rib_resolve_nexthop(entry, table, nmap, RT_TABLE_MAIN);
        }

        fn uni(entry: &RibEntry) -> &NexthopUni {
            match &entry.nexthop {
                Nexthop::Uni(uni) => uni,
                other => panic!("not a single next hop: {other:?}"),
            }
        }

        #[test]
        fn a_bgp_next_hop_off_the_link_installs_through_the_attached_one() {
            let mut nmap = NexthopMap::default();
            let table = table();
            let mut entry = bgp(Nexthop::Uni(via(GATEWAY)));
            add(&mut entry, &table, &tracking(&table, &[GATEWAY]), &mut nmap);

            let uni = uni(&entry);
            assert_eq!(uni.addr, ip(ATTACHED), "what the FIB gets");
            assert_eq!(uni.ifindex(), Some(IFINDEX));
            assert_eq!(uni.display_addr(), ip(GATEWAY), "what show names");
            assert!(entry.is_valid());
            // The nexthop group is the attached next hop's, valid by its
            // interface with no lookup of its own.
            let Some(Group::Uni(group)) = nmap.get(uni.gid) else {
                panic!("no group for the next hop");
            };
            assert_eq!(group.addr, ip(ATTACHED));
            assert_eq!(group.ifindex_origin, Some(IFINDEX));
            assert!(group.is_valid());
        }

        #[test]
        fn it_shares_the_group_of_the_route_it_resolves_through() {
            let mut nmap = NexthopMap::default();
            let table = table();
            let mut igp = isis(ATTACHED, IFINDEX);
            rib_resolve_nexthop(&mut igp, &table, &mut nmap, RT_TABLE_MAIN);
            let mut entry = bgp(Nexthop::Uni(via(GATEWAY)));
            add(&mut entry, &table, &tracking(&table, &[GATEWAY]), &mut nmap);
            assert_eq!(uni(&entry).gid, uni(&igp).gid);
        }

        #[test]
        fn a_next_hop_nobody_tracks_goes_on_as_it_came() {
            // It resolves, and off the link. But nobody would hear of it
            // when that changes, so it stays with the nexthop group that
            // resolves its interface and is looked at again on every
            // sync.
            let mut nmap = NexthopMap::default();
            let table = table();
            let mut entry = bgp(Nexthop::Uni(via(GATEWAY)));
            add(&mut entry, &table, &NhtRegistry::default(), &mut nmap);

            let uni = uni(&entry);
            assert_eq!(uni.addr, ip(GATEWAY));
            assert_eq!(uni.addr_origin, None);
            assert_eq!(uni.ifindex_origin, None);
            assert_eq!(uni.ifindex_resolved, Some(IFINDEX));
            assert!(entry.is_valid());
        }

        #[test]
        fn a_next_hop_on_the_link_goes_on_as_it_came() {
            let mut nmap = NexthopMap::default();
            let table = table();
            let mut entry = bgp(Nexthop::Uni(via(ATTACHED)));
            add(
                &mut entry,
                &table,
                &tracking(&table, &[ATTACHED]),
                &mut nmap,
            );

            let uni = uni(&entry);
            assert_eq!(uni.addr, ip(ATTACHED));
            assert_eq!(uni.addr_origin, None);
            assert_eq!(uni.ifindex_origin, None);
            assert_eq!(uni.ifindex_resolved, Some(IFINDEX));
            assert!(entry.is_valid());
        }

        #[test]
        fn a_next_hop_that_does_not_resolve_goes_on_as_it_came() {
            let mut nmap = NexthopMap::default();
            let table = table();
            let mut entry = bgp(Nexthop::Uni(via("203.0.113.1")));
            let reg = tracking(&table, &["203.0.113.1"]);
            add(&mut entry, &table, &reg, &mut nmap);

            let uni = uni(&entry);
            assert_eq!(uni.addr, ip("203.0.113.1"));
            assert_eq!(uni.addr_origin, None);
            assert_eq!(uni.ifindex(), None);
            assert!(!entry.is_valid());
        }

        #[test]
        fn a_next_hop_bgp_pinned_to_an_interface_goes_on_as_it_came() {
            let mut nmap = NexthopMap::default();
            let table = table();
            let mut pinned = via(GATEWAY);
            pinned.ifindex_origin = Some(9);
            let mut entry = bgp(Nexthop::Uni(pinned));
            add(&mut entry, &table, &tracking(&table, &[GATEWAY]), &mut nmap);

            let uni = uni(&entry);
            assert_eq!(uni.addr, ip(GATEWAY));
            assert_eq!(uni.addr_origin, None);
            assert_eq!(uni.ifindex(), Some(9));
        }

        #[test]
        fn the_labels_bgp_gave_stay_and_none_are_added() {
            let mut nmap = NexthopMap::default();
            // IS-IS reaches the gateway with a label of its own.
            let mut covering = isis(ATTACHED, IFINDEX);
            if let Nexthop::Uni(uni) = &mut covering.nexthop {
                uni.mpls = vec![Label::Explicit(16003)];
                uni.mpls_label = vec![16003];
            }
            let mut table = table();
            table.insert("192.168.3.3/32".parse().unwrap(), vec![covering]);

            let mut steered = via(GATEWAY);
            steered.mpls = vec![Label::Explicit(100)];
            steered.mpls_label = vec![100];
            let mut entry = bgp(Nexthop::Uni(steered));
            add(&mut entry, &table, &tracking(&table, &[GATEWAY]), &mut nmap);

            let uni = uni(&entry);
            assert_eq!(uni.addr, ip(ATTACHED));
            assert_eq!(uni.mpls_label, vec![100]);
            assert!(entry.is_valid());
        }

        #[test]
        fn each_leg_of_an_ecmp_route_attaches_on_its_own() {
            let mut nmap = NexthopMap::default();
            let table = table();
            let mut entry = bgp(Nexthop::Multi(NexthopMulti {
                nexthops: vec![via(GATEWAY), via("10.0.12.1")],
                ..Default::default()
            }));
            let reg = tracking(&table, &[GATEWAY, "10.0.12.1"]);
            add(&mut entry, &table, &reg, &mut nmap);

            let Nexthop::Multi(multi) = &entry.nexthop else {
                panic!("not an ECMP next hop");
            };
            assert_eq!(multi.nexthops[0].addr, ip(ATTACHED));
            assert_eq!(multi.nexthops[0].addr_origin, Some(ip(GATEWAY)));
            assert_eq!(multi.nexthops[1].addr, ip("10.0.12.1"));
            assert_eq!(multi.nexthops[1].addr_origin, None);
            assert!(multi.nexthops.iter().all(|uni| uni.valid));
            assert_ne!(multi.gid, 0);
            assert!(entry.is_valid());
        }

        #[test]
        fn a_route_of_another_protocol_goes_on_as_it_came() {
            let mut nmap = NexthopMap::default();
            let table = table();
            let mut entry = bgp(Nexthop::Uni(via(GATEWAY)));
            entry.rtype = RibType::Ospf;
            add(&mut entry, &table, &tracking(&table, &[GATEWAY]), &mut nmap);

            let uni = uni(&entry);
            assert_eq!(uni.addr, ip(GATEWAY));
            assert_eq!(uni.addr_origin, None);
        }

        #[test]
        fn an_ipv6_next_hop_attaches_to_the_link_local_that_reaches_it() {
            let mut nmap = NexthopMap::default();
            let mut table: PrefixMap<Ipv6Net, RibEntries> = PrefixMap::new();
            table.insert(
                "2001:db8::3/128".parse().unwrap(),
                vec![isis("fe80::2", IFINDEX)],
            );
            let gateway = "2001:db8::3";
            let mut reg = NhtRegistry::default();
            reg.register("bgp".into(), 0, ip(gateway));
            reg.entries.get_mut(&(0, ip(gateway))).unwrap().resolution =
                nht::resolve_v6(&table, gateway.parse().unwrap());

            let mut entry = bgp(Nexthop::Uni(via(gateway)));
            attach_nexthops(0, "2001:db8:ffff::/48".parse().unwrap(), &mut entry, &reg);
            rib_resolve_nexthop_v6(&mut entry, &table, &mut nmap, RT_TABLE_MAIN);

            let uni = uni(&entry);
            assert_eq!(uni.addr, ip("fe80::2"));
            assert_eq!(uni.ifindex(), Some(IFINDEX));
            assert_eq!(uni.display_addr(), ip(gateway));
            assert!(entry.is_valid());
        }
    }
}
