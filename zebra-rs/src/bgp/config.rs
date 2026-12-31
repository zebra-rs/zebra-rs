use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use bgp_packet::*;

use crate::bfd::inst::ClientReq;
use crate::bfd::session::{EchoMode, SessionKey, SessionParams};
use crate::bfd::socket::{BFD_MULTI_HOP_PORT, BFD_MULTIHOP_DEFAULT_MIN_TTL, BFD_SINGLE_HOP_PORT};
use crate::bgp::InOut;
use crate::bgp_bfd_trace;
use crate::config::{Args, ConfigOp};
use crate::policy;
use crate::policy::com_list::*;
use crate::rib::api::FdbEntry;

use super::auth::AoConfig;
use super::peer::BgpTop;
use super::route_clean;
use super::update_source::UpdateSource;
use super::{
    AssistedReplicationRole, BGP_PORT, Bgp, EvpnBumTunnel,
    inst::{Callback, EvpnEncap, Message},
    peer::{
        AllowAsIn, Event, LocalAs, OtcLocalRole, PasswordEncoding, Peer, PeerType, RemovePrivateAs,
    },
    timer,
};

fn config_global_asn(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    if op == ConfigOp::Set && !args.is_empty() {
        let asn = args.u32()?;
        bgp.asn = asn;
        // The origin of a route with an empty AS_PATH, for RPKI
        // origin validation.
        bgp.shard.rpki.set_local_as(asn);
    }
    Some(())
}

/// `router bgp global as <asn>`, for tests outside this module.
#[cfg(test)]
pub(crate) fn config_global_asn_for_test(bgp: &mut Bgp, args: Args) {
    config_global_asn(bgp, args, ConfigOp::Set).unwrap();
}

fn config_global_router_id(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    if op == ConfigOp::Set {
        bgp.router_id_config = Some(args.v4addr()?);
    } else {
        // Delete falls back to the RIB-derived value (or 0.0.0.0 if
        // none was ever learned) instead of silently keeping the old
        // identifier.
        bgp.router_id_config = None;
    }
    // `refresh_router_id` resolves configured-vs-RIB precedence and
    // goes through `set_router_id`, so the result is also propagated
    // to every existing peer's `router_id` snapshot — peers created
    // before the operator typed this line would otherwise keep their
    // stale (often 0.0.0.0) value and emit OPEN with the wrong BGP
    // Identifier.
    bgp.refresh_router_id();
    Some(())
}

fn config_global_hostname(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let hostname = args.string()?;
    if op == ConfigOp::Set {
        bgp.config_set_hostname(Some(hostname));
    } else {
        bgp.config_set_hostname(None);
    }
    Some(())
}

/// `set router bgp global no-fib-install <true|false>` — route reflector
/// mode. When enabled, the instance's RIB client drops every forwarding
/// install so selected routes stay out of the kernel FIB while the
/// Loc-RIB and peer advertisement keep running. Flips the shared
/// `RibClient` gate (observed by every FSM / listen / timer clone of
/// `ctx.rib`) and mirrors the value on `Bgp` for `show`.
fn config_global_no_fib_install(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let flag = args.boolean()?;
    let enabled = op.is_set() && flag;
    bgp.no_fib_install = enabled;
    bgp.ctx.rib.set_suppress_install(enabled);
    bgp.nht_set_install_suppressed(enabled);
    Some(())
}

/// `set router bgp global fast-external-failover <true|false>` —
/// IOS-XR `bgp fast-external-fallover` parity, on by default: reset
/// directly connected eBGP sessions immediately on interface down
/// (`Bgp::link_down_failover`) instead of waiting for hold-timer
/// expiry. Unlike `no-fib-install` this knob defaults *true*, so
/// Delete restores `true`; and a missing value token must not
/// early-return into stale state. Flipping the knob never bounces
/// sessions — it only changes how a future link-down is handled.
fn config_global_fast_external_failover(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let flag = args.boolean().unwrap_or(true);
    bgp.fast_external_failover = !op.is_set() || flag;
    Some(())
}

/// `set router bgp as-sets-withdraw <true|false>` — RFC 9774 global
/// toggle (zebra-bgp-as-sets-withdraw.yang). On by default: received
/// UPDATEs whose AS_PATH or AS4_PATH carry AS_SET / AS_CONFED_SET are
/// treat-as-withdraw, and such segments are not originated on egress.
/// Set `false` to opt out during a transition period. Delete restores
/// the default (`true`).
fn config_as_sets_withdraw(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let flag = args.boolean().unwrap_or(true);
    bgp.as_sets_withdraw = !op.is_set() || flag;
    Some(())
}

/// `set router bgp lua-script <name> source-path <path>` — load a named
/// Lua script from a file into the global script registry. With the `lua`
/// build feature off the registry is still populated (so a config
/// round-trips) but never executed. A read error logs and clears that
/// script rather than failing the commit.
fn config_lua_script_source_path(_bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let name = args.string()?;
    if op.is_set() {
        let path = args.string()?;
        match std::fs::read_to_string(&path) {
            Ok(src) => crate::script::set_source(&name, Some(src)),
            Err(e) => {
                tracing::warn!("lua: cannot read script '{name}' from '{path}': {e}");
                crate::script::set_source(&name, None);
            }
        }
    } else {
        crate::script::set_source(&name, None);
    }
    Some(())
}

/// `delete router bgp lua-script <name>` — drop the named script. The
/// `set` of the list node itself carries no data (the `source-path` leaf
/// installs it), so only delete acts here.
fn config_lua_script(_bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    if op == ConfigOp::Delete {
        let name = args.string()?;
        crate::script::set_source(&name, None);
    }
    Some(())
}

/// `set router bgp loc-rib-hook ipv4-unicast import <name>` — bind a
/// script to the IPv4-unicast Adj-RIB-In → Loc-RIB import hook; delete
/// unbinds.
fn config_loc_rib_hook_import_v4(_bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    if op.is_set() {
        let name = args.string()?;
        crate::script::set_import_binding_v4(Some(name));
    } else {
        crate::script::set_import_binding_v4(None);
    }
    Some(())
}

/// `set router bgp loc-rib-hook ipv4-unicast withdraw <name>` — bind a
/// script to the IPv4-unicast Loc-RIB withdraw hook; delete unbinds.
fn config_loc_rib_hook_withdraw_v4(_bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    if op.is_set() {
        let name = args.string()?;
        crate::script::set_withdraw_binding_v4(Some(name));
    } else {
        crate::script::set_withdraw_binding_v4(None);
    }
    Some(())
}

/// `set router bgp loc-rib-hook l2vpn-evpn import <name>` — bind a script
/// to the EVPN Adj-RIB-In → Loc-RIB import hook; delete unbinds.
fn config_loc_rib_hook_import_evpn(_bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    if op.is_set() {
        let name = args.string()?;
        crate::script::set_import_binding_evpn(Some(name));
    } else {
        crate::script::set_import_binding_evpn(None);
    }
    Some(())
}

/// `set router bgp loc-rib-hook l2vpn-evpn withdraw <name>` — bind a
/// script to the EVPN Loc-RIB withdraw hook; delete unbinds.
fn config_loc_rib_hook_withdraw_evpn(_bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    if op.is_set() {
        let name = args.string()?;
        crate::script::set_withdraw_binding_evpn(Some(name));
    } else {
        crate::script::set_withdraw_binding_evpn(None);
    }
    Some(())
}

/// Re-form one Established peer's update-groups if a signature-bearing
/// input changed on it ([`update_group::regroup_if_stale`]). The outbound
/// policy / prefix-set binding handlers call this right after rewriting
/// the slot name, BEFORE the policy actor answers: the resolve path's
/// soft-out then rebuilds the peer's table on its new group, and its
/// `cache_remove` for newly denied prefixes no longer deletes the former
/// group-mates' pending advertisements (review finding #4).
pub(super) fn regroup_peer_if_stale(bgp: &mut Bgp, ident: usize) -> bool {
    let router_id = bgp.router_id;
    super::update_group::regroup_if_stale(
        &mut bgp.update_groups,
        &mut bgp.peers,
        ident,
        router_id,
        bgp.as_sets_withdraw,
    )
}

/// [`update_group::regroup_stale_peers`] over this instance, queuing the
/// movers for the outbound re-sync [`finish_commit_regroup`] runs at
/// `CommitEnd`: a knob that changes the egress transform (as-override,
/// remove-private-as, the next-hop knobs, an egress script, …) must also
/// re-advertise under it, the way FRR resets outbound on those flags. The
/// direct policy binding handlers do not queue a re-sync — their resolve
/// path runs the soft-out once the policy actor answers.
pub(super) fn regroup_stale_peers(bgp: &mut Bgp) -> Vec<usize> {
    let router_id = bgp.router_id;
    let moved = super::update_group::regroup_stale_peers(
        &mut bgp.update_groups,
        &mut bgp.peers,
        router_id,
        bgp.as_sets_withdraw,
    );
    bgp.regroup_resync.extend(moved.iter().copied());
    moved
}

/// `CommitEnd`: any signature-bearing knob toggled on an Established peer
/// during the commit re-forms that peer's update-groups now (the handlers
/// only rewrite peer state), and every peer that moved — here or in a
/// sweep earlier in the commit — is re-synced under its new egress
/// transform. Peers the commit is bouncing anyway re-sync on the way back
/// up; the extra soft-out here is harmless.
pub(super) fn finish_commit_regroup(bgp: &mut Bgp) {
    regroup_stale_peers(bgp);
    let resync: Vec<usize> = std::mem::take(&mut bgp.regroup_resync)
        .into_iter()
        .collect();
    for ident in resync {
        super::peer::apply_soft_out_peer(bgp, ident);
    }
}

/// Re-evaluate every established peer's update-group membership after
/// an egress-script binding change: a bound egress script must move each
/// scripted peer into its own singleton group (Model B) *before* the
/// transform runs, or the canonical-member encode would replicate one
/// peer's rewritten bytes to another. The script key is a signature
/// field, so this is the stale-signature sweep; the movers are re-synced
/// at `CommitEnd`.
fn reassign_all_update_groups(bgp: &mut Bgp) {
    regroup_stale_peers(bgp);
}

/// `set router bgp adj-rib-out-hook ipv4-unicast export <name>` — bind a
/// script to the IPv4-unicast egress (Adj-RIB-Out) hook; delete unbinds.
/// A change re-forms the update-groups (see [`reassign_all_update_groups`]).
fn config_adj_rib_out_hook_export_v4(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    if op.is_set() {
        let name = args.string()?;
        crate::script::set_egress_binding_v4(Some(name));
    } else {
        crate::script::set_egress_binding_v4(None);
    }
    reassign_all_update_groups(bgp);
    Some(())
}

/// `set router bgp adj-rib-out-hook l2vpn-evpn export <name>` — bind a
/// script to the EVPN egress hook; delete unbinds. Re-forms the
/// update-groups (the EVPN sig branch already keys on the egress script).
fn config_adj_rib_out_hook_export_evpn(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    if op.is_set() {
        let name = args.string()?;
        crate::script::set_egress_binding_evpn(Some(name));
    } else {
        crate::script::set_egress_binding_evpn(None);
    }
    reassign_all_update_groups(bgp);
    Some(())
}

/// Parse a flat JSON object (`{"key": "value", ...}`) into a string→string
/// map for `map.get`. Non-string JSON values (numbers, bools) are taken as
/// their JSON text (so `{"aa:..": 100}` yields `"100"`); a parse failure
/// yields an empty map.
fn parse_lua_map(content: &str) -> std::collections::BTreeMap<String, String> {
    let mut out = std::collections::BTreeMap::new();
    if let Ok(obj) = serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(content) {
        for (key, value) in obj {
            let value = match value {
                serde_json::Value::String(s) => s,
                other => other.to_string(),
            };
            out.insert(key, value);
        }
    }
    out
}

/// `set router bgp lua-map <ns> source-path <path>` — load a JSON lookup
/// table into the `map.get` namespace `<ns>`. A read error logs and clears
/// the namespace rather than failing the commit.
fn config_lua_map_source_path(_bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let namespace = args.string()?;
    if op.is_set() {
        let path = args.string()?;
        match std::fs::read_to_string(&path) {
            Ok(content) => crate::script::map_set_namespace(&namespace, parse_lua_map(&content)),
            Err(e) => {
                tracing::warn!("lua: cannot read map '{namespace}' from '{path}': {e}");
                crate::script::map_clear_namespace(&namespace);
            }
        }
    } else {
        crate::script::map_clear_namespace(&namespace);
    }
    Some(())
}

/// `delete router bgp lua-map <ns>` — drop the namespace.
fn config_lua_map(_bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    if op == ConfigOp::Delete {
        let namespace = args.string()?;
        crate::script::map_clear_namespace(&namespace);
    }
    Some(())
}

/// `set router bgp segment-routing srv6 locator <name>` — names the
/// SRv6 locator BGP carves per-VRF End.DT46 service SIDs from for
/// L3VPN over SRv6 (RFC 9252). Mirrors `router isis / segment-routing
/// / srv6 / locator`; BGP has no SR-MPLS knob, so there is no `mpls`
/// sibling. Drives the RIB locator watch (`set_srv6_locator`), which
/// in turn reconciles every `encapsulation srv6` VRF's service SID.
fn config_srv6_locator(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    if op == ConfigOp::Set {
        let name = args.string()?;
        bgp.set_srv6_locator(Some(name));
    } else {
        bgp.set_srv6_locator(None);
    }
    Some(())
}

/// `set/delete router bgp segment-routing srv6 ipv6-unicast` — the
/// presence container that enables SRv6 End.DT6 SID origination for the
/// global IPv6 unicast table. Toggling it (re)allocates or withdraws the
/// instance End.DT6 SID via `set_srv6_ipv6_unicast`.
fn config_srv6_ipv6_unicast(bgp: &mut Bgp, _args: Args, op: ConfigOp) -> Option<()> {
    bgp.set_srv6_ipv6_unicast(op == ConfigOp::Set);
    Some(())
}

/// `set router bgp segment-routing srv6 transposition <true|false>` —
/// whether SRv6 VPN routes are sent with their SID transposed (RFC 9252
/// §4). On by default, so Delete restores `true`.
fn config_srv6_transposition(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let flag = args.boolean().unwrap_or(true);
    bgp.set_srv6_transposition(!op.is_set() || flag);
    Some(())
}

fn config_peer(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let addr = args.addr()?;
    if op == ConfigOp::Set {
        if bgp
            .peers
            .get(&addr)
            .is_some_and(|peer| matches!(peer.origin, super::peer_key::PeerOrigin::Dynamic { .. }))
        {
            // A configured neighbor starts a new peer. Replaced in place, the
            // dynamic one would hand it its ident, and with it the routes of
            // the old session, the events still queued for it and the
            // listen-limit slot, which nothing would release.
            if !super::dynamic_neighbors::remove_dynamic_peers(bgp, [addr]) {
                return None;
            }
        }
        let mut peer = Peer::new(
            0, // PeerMap will assign the stable index
            bgp.asn,
            bgp.router_id,
            0u32,
            addr,
            bgp.hostname(),
            bgp.tx.clone(),
            bgp.ctx.clone(),
        );
        // Seed the per-peer snapshot of the instance tracing config so
        // the additive (instance ∪ per-neighbor) checks work from the
        // start; later instance-config changes refresh it via
        // `propagate_instance_tracing`.
        peer.tracing_instance = bgp.tracing.clone();
        peer.ptx = bgp.ptx.clone();
        // Seed the instance GR state: a startup config applies
        // `/router/bgp/graceful-restart` BEFORE this neighbor exists,
        // so waiting for `graceful_restart_resync` (which only runs
        // from the GR callbacks) would leave this peer advertising no
        // GR capability — and warm reboot flushing its routes.
        peer.config.gr_global = bgp.gr_global_resolved();
        bgp.peers.insert(addr, peer);
        // Seed `shared_network` from interface addresses learned so far so
        // the eBGP connected check is accurate on this peer's first dial
        // (interfaces are dumped at startup, before config). No peer is
        // dialing yet, so no kick fires here.
        bgp.refresh_connected();
    } else {
        remove_peer_full(bgp, addr)?;
    }
    Some(())
}

/// The full peer-removal ritual: listener auth cleanup, Loc-RIB route
/// withdrawal, update-group detach, map removal, and the listener-wide
/// TCP-MSS / IP_TRANSPARENT reconciliations. Shared by the static
/// `delete router bgp neighbor <addr>` path above and the removal of
/// dynamic peers (`super::dynamic_neighbors::sweep_range_peers` and
/// `remove_dynamic_peers`); those own the `dynamic_peer_count` decrement,
/// since only they know the peer was slot-counted.
pub(super) fn remove_peer_full(bgp: &mut Bgp, addr: IpAddr) -> Option<()> {
    let peer_idx = {
        let peer = bgp.peers.get(&addr)?;
        peer.ident
    };

    // Defensively clear any listener auth entries associated with
    // this peer before removing it, in case the per-leaf delete
    // callbacks didn't fire (e.g., whole-neighbor delete without
    // explicit tcp-md5 / tcp-ao deletions first).
    clear_peer_listener_auth(bgp, &addr);

    let mut bgp_ref = BgpTop {
        router_id: &bgp.router_id,
        srv6_ipv6_export: bgp.srv6_ipv6_export.as_ref(),
        local_rib: &mut bgp.local_rib,
        shard: &mut bgp.shard,
        tx: &bgp.tx,
        rib_client: &bgp.ctx.rib,
        attr_store: &mut bgp.attr_store,
        update_groups: &mut bgp.update_groups,
        interface_addrs: &bgp.interface_addrs,
        vrf_export: None,
        color_policy: Some(&bgp.color_policy),
        flex_algo_routes: Some(&bgp.flex_algo_routes),
        flex_algo_srv6_routes: Some(&bgp.flex_algo_srv6_routes),
        vrf_import: None,
        nexthop_cache: Some(&mut bgp.nexthop_cache),
        vrf_transport_v4: None,
        vrf_transport_v6: None,
        as_sets_withdraw: bgp.as_sets_withdraw,
    };
    route_clean(peer_idx, &mut bgp_ref, &mut bgp.peers, bgp.shards.as_ref());
    // Update-groups live outside `PeerMap`: removal below purges
    // the membership index by construction, but the group member
    // sets must be detached explicitly or the dead ident lingers
    // there.
    super::update_group::detach(&mut bgp.update_groups, &mut bgp.peers, peer_idx);
    // A whole-neighbor delete doesn't fire the per-leaf `bfd` delete,
    // and an instance-wide `bfd enabled` has none to fire.
    bfd_release_ident(bgp, peer_idx);
    policy_release_ident(bgp, peer_idx);
    bgp.bmp_peer_removed(peer_idx);
    bgp.peers.remove(&addr);
    // Keep the shared listener's TCP MSS minimum in step with the peer
    // set: a whole-neighbor delete may drop the peer that owned the
    // current minimum without the per-leaf `/tcp-mss` delete firing (the
    // same gap `clear_peer_listener_auth` covers for MD5/AO).
    apply_tcp_mss_refresh_all(bgp);
    // Same reconciliation for the listener IP_TRANSPARENT union — the
    // deleted peer may have been the last one holding the flag.
    apply_ip_transparent_refresh_all(bgp);
    Some(())
}

/// Remove any TCP MD5 / TCP-AO entries for `addr` from the
/// appropriate listening socket. Best-effort: logs warnings on
/// failure but does not propagate them, since the peer is being
/// torn down either way.
fn clear_peer_listener_auth(bgp: &mut Bgp, addr: &IpAddr) {
    let fd = match addr {
        IpAddr::V4(_) => bgp.listen_fd_v4,
        IpAddr::V6(_) => bgp.listen_fd_v6,
    };
    let Some(fd) = fd else { return };

    // MD5: setsockopt with an empty key removes the entry for this
    // peer address. Only issue the call if the peer had a password
    // configured.
    let had_md5 = bgp
        .peers
        .get(addr)
        .and_then(|p| p.config.transport.md5_password.as_ref())
        .is_some();
    if had_md5 && let Err(e) = super::auth::set_tcp_md5_key(fd, *addr, &[]) {
        tracing::warn!(
            peer = %addr,
            error = %e,
            "TCP MD5 del on listener failed during peer cleanup"
        );
    }

    // TCP-AO: needs the exact (send_id, recv_id) used at install
    // time, remembered on the peer.
    if let Some(peer) = bgp.peers.get_mut(addr)
        && let Some((send_id, recv_id)) = peer.last_ao_installed.take()
        && let Err(e) = super::auth::del_tcp_ao_key(fd, *addr, send_id, recv_id)
    {
        tracing::warn!(
            peer = %addr,
            send_id,
            recv_id,
            error = %e,
            "TCP-AO del on listener failed during peer cleanup"
        );
    }
}

/// `set router bgp neighbor <addr> neighbor-group <name>`.
///
/// Stores the reference on the peer's `PeerConfig`, re-resolves the
/// effective MP family set against the group's afi-safi opinions, and
/// — if the peer has no explicit `remote-as` yet — pulls the group's
/// `remote-as` in via [`super::neighbor_group::group_remote_as`] and
/// kicks [`super::peer::Peer::start`]. An explicit per-peer `remote-as`
/// (signalled by `remote_as_inherited == false` and `remote_as != 0`)
/// always wins; in that case the reference is recorded but the
/// resolved value is left alone.
///
/// On Delete (or unset of the reference), peers whose `remote_as`
/// came from the group are reset to 0 and sent `Event::Stop` so the
/// FSM tears the session down; explicit-remote-as peers are left
/// alone.
fn config_peer_neighbor_group(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let addr = args.addr()?;
    let new_ref = if op == ConfigOp::Set {
        args.string()
    } else {
        None
    };

    // Stash what we need to act on outside the &mut peer borrow.
    let (peer_ident, resolve_now, should_stop_inherited, outcome) = {
        let peer = bgp.peers.get_mut(&addr)?;
        peer.config.neighbor_group = new_ref.clone();
        // Re-resolve everything the group supplies against the new
        // reference — Set adopts the group's opinions underneath any
        // explicit per-peer statements; Delete falls back to
        // defaults + explicit. A knob whose effective value changed
        // on a live session asks for a bounce; the listener/BFD jobs
        // run after the peer borrow ends.
        let vpnv6_nhs_before = peer.next_hop_self(Afi::Ip6, Safi::MplsVpn);
        let outcome =
            super::neighbor_group::apply_inherited(&bgp.neighbor_groups, &bgp.policy_tx, peer);
        // A membership change that flips the effective `vpnv6
        // next-hop-self` reaches the wire only through the commit-end
        // re-sync (VPNv6 has no update groups), as for the direct and
        // group-level handlers (review follow-up on #8).
        if peer.next_hop_self(Afi::Ip6, Safi::MplsVpn) != vpnv6_nhs_before
            && peer.state.is_established()
        {
            bgp.regroup_resync.insert(peer.ident);
        }

        match op {
            ConfigOp::Set => {
                // Resolve only if the peer doesn't already carry an
                // explicit per-peer remote-as.
                let needs_resolve = peer.remote_as == 0 || peer.config.remote_as_inherited;
                (peer.ident, needs_resolve, false, outcome)
            }
            ConfigOp::Delete => {
                // Tear down only when the peer was relying on the
                // group's remote-as.
                let was_inherited = peer.config.remote_as_inherited && peer.remote_as != 0;
                if was_inherited {
                    peer.remote_as = 0;
                    peer.config.remote_as_inherited = false;
                    peer.active = false;
                }
                (peer.ident, false, was_inherited, outcome)
            }
            _ => (peer.ident, false, false, outcome),
        }
    };

    if resolve_now {
        // SAFE: `Set` arm above always populated `new_ref` from
        // `args.string()`; falling back to `None` here means the
        // argument was missing, in which case there is nothing to
        // resolve.
        if let Some(group_name) = new_ref.as_deref() {
            if let Some(asn) = super::neighbor_group::group_remote_as(bgp, group_name) {
                if let Some(peer) = bgp.peers.get_mut(&addr) {
                    peer.remote_as = asn;
                    peer.config.remote_as_inherited = true;
                    peer.peer_type = if asn == bgp.asn {
                        crate::bgp::peer::PeerType::IBGP
                    } else {
                        crate::bgp::peer::PeerType::EBGP
                    };
                    peer.start();
                }
            } else {
                tracing::warn!(
                    peer = %addr,
                    group = %group_name,
                    "bgp: neighbor-group reference unresolved (missing group or no remote-as); peer stays dormant",
                );
            }
        }
    }

    if should_stop_inherited || outcome.bounce {
        // FSM teardown — same mechanism `clear bgp ... hard` uses.
        // Either the inherited remote-as went away or some inherited
        // knob needs the session to reconnect under its new value.
        let _ = bgp.tx.try_send(super::inst::Message::Event(
            peer_ident,
            super::peer::Event::Stop,
        ));
    }

    // Cross-borrow jobs the inherited-knob pass asked for.
    if outcome.mss_refresh {
        apply_tcp_mss_refresh_all(bgp);
    }
    if outcome.md5_refresh {
        apply_md5_refresh_for(bgp, addr);
    }
    if outcome.ao_refresh {
        apply_ao_refresh_all(bgp);
    }
    // The group may have given (or taken away) an `update-source
    // <interface>`: find what it gives this neighbor.
    update_source_resolve(bgp, peer_ident);
    // Not only on `source_changed`: the group's remote-as may have just
    // set the session type BFD infers its hop mode from. A no-op when
    // the session key is unchanged.
    let _ = bfd_apply(bgp, addr);

    Some(())
}

fn config_remote_as(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    if op == ConfigOp::Set {
        let addr = if let Some(addr) = args.v4addr() {
            IpAddr::V4(addr)
        } else if let Some(addr) = args.v6addr() {
            IpAddr::V6(addr)
        } else {
            return Some(());
        };
        let asn: u32 = args.u32()?;
        if let Some(peer) = bgp.peers.get_mut(&addr) {
            peer.remote_as = asn;
            // Explicit per-peer remote-as wins over any
            // neighbor-group fallback from here on.
            peer.config.remote_as_inherited = false;
            peer.peer_type = if peer.remote_as == bgp.asn {
                PeerType::IBGP
            } else {
                PeerType::EBGP
            };
            peer.start();
        }
        // BFD infers its hop mode from the session type, and the
        // `bfd` leaves are applied before `remote-as` in a commit: they
        // subscribed while the new peer was still iBGP by default,
        // so an eBGP neighbor got a multihop session.
        let _ = bfd_apply(bgp, addr);
    }
    Some(())
}

/// Drive `Register` / `Unregister` messages to Policy as a peer's
/// attachment changes. `prior` is the name the peer was bound to
/// before this call (or None on first attach), `new` is what it's
/// being bound to now (or None on detach).
///
/// - prior == new: idempotent reapply, no-op.
/// - prior present, new differs: Unregister(prior) + Register(new).
/// - new only: Register(new) (first attach).
/// - prior only: Unregister(prior) (detach).
///
/// Always-Unregister-before-Register avoids the watcher leak that
/// previously occurred when the operator switched a peer from
/// `policy in hoge` to `policy in fuga` — the "hoge"
/// watcher would otherwise stay registered forever.
pub(super) fn policy_attach_msgs(
    policy_tx: &tokio::sync::mpsc::UnboundedSender<policy::Message>,
    ident: usize,
    policy_type: policy::PolicyType,
    prior: Option<String>,
    new: Option<String>,
) {
    if prior == new {
        return;
    }
    if let Some(prior_name) = prior {
        let _ = policy_tx.send(policy::Message::Unregister {
            proto: "bgp".to_string(),
            name: prior_name,
            ident,
            policy_type,
        });
    }
    if let Some(new_name) = new {
        let _ = policy_tx.send(policy::Message::Register {
            proto: "bgp".to_string(),
            name: new_name,
            ident,
            policy_type,
        });
    }
}

/// Bind a resolved policy / prefix-set name to one direction of the
/// peer-wide fallback slot and (un)register it with the policy actor.
/// The actor's `PolicyRx` reply resolves the name into the actual
/// object and soft-replays the direction. Diff-gated inside
/// [`policy_attach_msgs`] (prior == new sends nothing), so group
/// sweeps may call this freely. The peer-wide `neighbor X policy
/// {in,out}` CLI was retired, so the only caller is now the
/// neighbor-group inheritance sweep ([`super::neighbor_group::apply_inherited`]);
/// per-family bindings go through [`apply_peer_afi_policy_ref`].
pub(super) fn apply_peer_policy_ref(
    policy_tx: &tokio::sync::mpsc::UnboundedSender<policy::Message>,
    peer: &mut Peer,
    policy_type: policy::PolicyType,
    want: Option<String>,
) {
    // The legacy peer-wide binding registers with a family-less ident.
    let ident = peer_policy_ident(peer.ident, None);
    let slot = match policy_type {
        policy::PolicyType::PolicyListIn => {
            &mut peer.policy_list_legacy.get_mut(&InOut::Input).name
        }
        policy::PolicyType::PolicyListOut => {
            &mut peer.policy_list_legacy.get_mut(&InOut::Output).name
        }
        policy::PolicyType::PrefixSetIn => &mut peer.prefix_set_legacy.get_mut(&InOut::Input).name,
        policy::PolicyType::PrefixSetOut => {
            &mut peer.prefix_set_legacy.get_mut(&InOut::Output).name
        }
        // Key-chain subscriptions ride a different registry, and
        // table-map subscriptions are AFI-scoped rather than
        // peer-scoped, as those of a VRF are the VRF's; none reaches
        // this helper.
        policy::PolicyType::KeyChain(_)
        | policy::PolicyType::TableMap
        | policy::PolicyType::Redistribute
        | policy::PolicyType::VrfImport
        | policy::PolicyType::VrfExport => return,
    };
    let prior = match &want {
        Some(n) => slot.replace(n.clone()),
        None => slot.take(),
    };
    policy_attach_msgs(policy_tx, ident, policy_type, prior, want);
}

/// Per-AFI sibling of [`apply_peer_policy_ref`]: bind a resolved policy
/// / prefix-set name to one direction slot of one address family and
/// (un)register it with the policy actor under a family-tagged ident so
/// the resolve reply lands back on the same per-AFI slot. Used by the
/// `neighbor X afi-safi <name> {policy,prefix-set} {in,out}` callbacks.
pub(super) fn apply_peer_afi_policy_ref(
    policy_tx: &tokio::sync::mpsc::UnboundedSender<policy::Message>,
    peer: &mut Peer,
    afi_safi: AfiSafi,
    policy_type: policy::PolicyType,
    want: Option<String>,
) {
    let ident = peer_policy_ident(peer.ident, Some(afi_safi));
    let slot = match policy_type {
        policy::PolicyType::PolicyListIn => &mut peer.policy_list_slot(afi_safi, InOut::Input).name,
        policy::PolicyType::PolicyListOut => {
            &mut peer.policy_list_slot(afi_safi, InOut::Output).name
        }
        policy::PolicyType::PrefixSetIn => &mut peer.prefix_set_slot(afi_safi, InOut::Input).name,
        policy::PolicyType::PrefixSetOut => &mut peer.prefix_set_slot(afi_safi, InOut::Output).name,
        policy::PolicyType::KeyChain(_)
        | policy::PolicyType::TableMap
        | policy::PolicyType::Redistribute
        | policy::PolicyType::VrfImport
        | policy::PolicyType::VrfExport => return,
    };
    let prior = match &want {
        Some(n) => slot.replace(n.clone()),
        None => slot.take(),
    };
    policy_attach_msgs(policy_tx, ident, policy_type, prior, want);
}

/// `neighbor X afi-safi <name> policy {in,out} <ref>` — the per-family
/// route-policy binding, and the only per-neighbor route-policy binding
/// (the peer-wide `neighbor X policy {in,out}` was retired). For a family
/// with no per-AFI binding, [`Peer::policy_list_at`] falls back to the
/// peer-wide slot, which only a neighbor-group can populate. No per-AFI
/// neighbor-group inheritance layer (the group's policy is peer-wide), so
/// the explicit name is bound directly.
fn config_afi_safi_policy_in(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let addr = args.addr()?;
    let afi_safi: AfiSafi = args.afi_safi()?;
    let new_name = if op.is_set() {
        Some(args.string()?)
    } else {
        None
    };
    let peer = bgp.peers.get_mut(&addr)?;
    apply_peer_afi_policy_ref(
        &bgp.policy_tx,
        peer,
        afi_safi,
        policy::PolicyType::PolicyListIn,
        new_name,
    );
    Some(())
}

fn config_afi_safi_policy_out(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let addr = args.addr()?;
    let afi_safi: AfiSafi = args.afi_safi()?;
    let new_name = if op.is_set() {
        Some(args.string()?)
    } else {
        None
    };
    let peer = bgp.peers.get_mut(&addr)?;
    let ident = peer.ident;
    apply_peer_afi_policy_ref(
        &bgp.policy_tx,
        peer,
        afi_safi,
        policy::PolicyType::PolicyListOut,
        new_name,
    );
    // The outbound policy name is an update-group signature field; on an
    // Established peer the group must follow it now (review finding #4).
    regroup_peer_if_stale(bgp, ident);
    Some(())
}

/// `neighbor X afi-safi <name> prefix-set {in,out} <ref>` — the per-family
/// prefix-set binding. There is no legacy top-level neighbor `prefix-set`
/// (it was removed when this moved under afi-safi); inheritance through a
/// neighbor-group still feeds the per-family fallback.
fn config_afi_safi_prefix_in(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let addr = args.addr()?;
    let afi_safi: AfiSafi = args.afi_safi()?;
    let new_name = if op.is_set() {
        Some(args.string()?)
    } else {
        None
    };
    let peer = bgp.peers.get_mut(&addr)?;
    apply_peer_afi_policy_ref(
        &bgp.policy_tx,
        peer,
        afi_safi,
        policy::PolicyType::PrefixSetIn,
        new_name,
    );
    Some(())
}

fn config_afi_safi_prefix_out(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let addr = args.addr()?;
    let afi_safi: AfiSafi = args.afi_safi()?;
    let new_name = if op.is_set() {
        Some(args.string()?)
    } else {
        None
    };
    let peer = bgp.peers.get_mut(&addr)?;
    let ident = peer.ident;
    apply_peer_afi_policy_ref(
        &bgp.policy_tx,
        peer,
        afi_safi,
        policy::PolicyType::PrefixSetOut,
        new_name,
    );
    // Signature field too — see `config_afi_safi_policy_out`.
    regroup_peer_if_stale(bgp, ident);
    Some(())
}

fn config_route_reflector(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let addr = args.addr()?;
    let flag = args.boolean()?;

    let peer = bgp.peers.get_mut(&addr)?;

    // Record the verbatim statement (the `client` boolean leaf): Set
    // carries the value, Delete forgets the statement. Then resolve
    // through the neighbor-group precedence: the explicit statement
    // wins, a Delete falls back to the group's opinion (or the off
    // default).
    peer.config.knobs_explicit.route_reflector_client = op.is_set().then_some(flag);
    let want = super::neighbor_group::resolve_knob(&bgp.neighbor_groups, &peer.config, |k| {
        k.route_reflector_client
    })
    .unwrap_or(false);
    let ident = peer.ident;
    if apply_route_reflector_client(peer, want) {
        bgp.stop_peer(ident);
    }
    Some(())
}

/// Write a resolved `route-reflector client` value onto the peer.
/// Note the field lives on [`Peer`] directly (`peer.reflector_client`),
/// not on [`super::peer::PeerConfig`]. Returns whether a live session
/// must bounce: a changed role alters what the peer is sent (its
/// update-group signature and the RFC 4456 §6 gate toward it) AND the
/// source-side `from_client` bit already stamped on every path learned
/// from it — a reset relearns and resyncs all of that in one motion, the
/// way FRR resets on this knob. Shared by the per-neighbor callback and
/// the neighbor-group sweeps.
pub(super) fn apply_route_reflector_client(peer: &mut Peer, want: bool) -> bool {
    let changed = peer.reflector_client != want;
    peer.reflector_client = want;
    changed && !matches!(peer.state, super::peer::State::Idle)
}

#[cfg(test)]
mod route_reflector_client_apply_tests {
    use super::*;
    use crate::bgp::peer::{Peer, State};
    use std::net::{IpAddr, Ipv4Addr};

    fn peer() -> Peer {
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        Box::leak(Box::new(rx));
        Peer::new(
            0,
            65001,
            Ipv4Addr::new(10, 0, 0, 9),
            65001,
            "10.0.0.2".parse::<IpAddr>().unwrap(),
            None,
            tx,
            crate::context::ProtoContext::default_table_no_rib(),
        )
    }

    /// A changed role on a live session asks for a bounce (the paths
    /// learned from the peer carry the old `from_client`, and what the
    /// peer is sent changes too); an unchanged one, or a change on an Idle
    /// peer, does not.
    #[test]
    fn role_change_bounces_only_a_live_session_whose_role_changed() {
        let mut p = peer();
        assert!(!p.reflector_client);
        assert!(
            !apply_route_reflector_client(&mut p, false),
            "unchanged, Idle"
        );
        assert!(
            !apply_route_reflector_client(&mut p, true),
            "changed but Idle"
        );
        assert!(p.reflector_client);
        p.state = State::Established;
        assert!(
            !apply_route_reflector_client(&mut p, true),
            "unchanged, live"
        );
        assert!(
            apply_route_reflector_client(&mut p, false),
            "changed on a live session"
        );
        assert!(!p.reflector_client);
    }
}

fn config_soft_reconfig_in(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let addr = args.addr()?;
    let flag = args.boolean()?;

    let peer = bgp.peers.get_mut(&addr)?;

    peer.config.soft_reconfig_in = op.is_set() && flag;
    Some(())
}

/// `set router bgp neighbor X capability four-octet <bool>`
/// (zebra-bgp-capability.yang) — whether the OPEN we send advertises
/// the RFC 6793 4-octet AS capability. Default true; false presents an
/// OLD (2-octet) speaker for interop testing. A local AS above 65535
/// overrides false at OPEN-build time (the real AS has no other
/// encoding). Takes effect at the next session establishment.
fn config_capability_four_octet(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let addr = args.addr()?;
    let flag = args.boolean()?;
    let peer = bgp.peers.get_mut(&addr)?;
    peer.config.four_octet = !op.is_set() || flag;
    Some(())
}

/// `/router/bgp/neighbor/<addr>/pic-retention` — presence container, so
/// presence means "on". Opt-in NHT-gated route retention on session-down.
fn config_pic_retention(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let addr = args.addr()?;
    let peer = bgp.peers.get_mut(&addr)?;
    peer.config.pic_retention = op.is_set();
    Some(())
}

/// `set router bgp neighbor X description <TEXT>` — free-form operator
/// note stored on the peer and echoed under the header line of
/// `show bgp neighbors`.
fn config_peer_description(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let addr = args.addr()?;
    let peer = bgp.peers.get_mut(&addr)?;
    match op {
        ConfigOp::Set => peer.config.description = Some(args.string()?),
        ConfigOp::Delete => peer.config.description = None,
        _ => {}
    }
    Some(())
}

/// `set router bgp neighbor X flowspec validation true|false` — per
/// RFC 9117, toggle whether flow specs received from this neighbor are
/// validated against the unicast RIB before re-advertising. Defaults to
/// enabled; `delete` (or no config) restores the default.
fn config_flowspec_validation(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let addr = args.addr()?;
    let flag = args.boolean()?;

    let peer = bgp.peers.get_mut(&addr)?;

    peer.config.flowspec_validation = if op.is_set() { flag } else { true };
    Some(())
}

/// `set router bgp neighbor X allowas-in` — the presence container
/// (zebra-bgp-allowas-in.yang). The bare form enables loop relaxation
/// with the default occurrence budget; `delete` disables it.
///
/// `count` / `origin` ride their own callbacks. All three are
/// order-independent within a commit: this handler uses `get_or_insert`
/// so it never clobbers a `count`/`origin` that landed first, and the
/// child handlers overwrite the default this one seeds.
fn config_allowas_in(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let addr = args.addr()?;
    let peer = bgp.peers.get_mut(&addr)?;

    // The verbatim statement now rides `knobs_explicit`; the effective
    // value (explicit-wins over the group opinion) is written below.
    peer.config
        .knobs_explicit
        .stage_allowas_in_presence(op.is_set());
    let want =
        super::neighbor_group::resolve_knob(&bgp.neighbor_groups, &peer.config, |k| k.allowas_in);
    apply_allowas_in(peer, want);
    Some(())
}

/// Write a resolved `allowas-in` value onto the peer. Storage-only
/// effective state — no FSM ritual: like the per-neighbor knob the new
/// budget applies to inbound UPDATEs processed after the change.
/// Shared by the per-neighbor callbacks and the neighbor-group sweep.
pub(super) fn apply_allowas_in(peer: &mut Peer, want: Option<AllowAsIn>) -> bool {
    peer.config.allowas_in = want;
    false
}

/// `set router bgp neighbor X allowas-in count <1-10>`. Deleting just
/// the count reverts to the default budget while the container stays
/// enabled; full removal goes through [`config_allowas_in`].
fn config_allowas_in_count(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let addr = args.addr()?;

    let count = if op.is_set() { Some(args.u8()?) } else { None };
    let peer = bgp.peers.get_mut(&addr)?;
    peer.config.knobs_explicit.stage_allowas_in_count(count);
    let want =
        super::neighbor_group::resolve_knob(&bgp.neighbor_groups, &peer.config, |k| k.allowas_in);
    apply_allowas_in(peer, want);
    Some(())
}

/// `set router bgp neighbor X allowas-in origin`. Deleting `origin`
/// reverts to the default count budget while the container stays
/// enabled; full removal goes through [`config_allowas_in`].
fn config_allowas_in_origin(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let addr = args.addr()?;
    let peer = bgp.peers.get_mut(&addr)?;
    peer.config
        .knobs_explicit
        .stage_allowas_in_origin(op.is_set());
    let want =
        super::neighbor_group::resolve_knob(&bgp.neighbor_groups, &peer.config, |k| k.allowas_in);
    apply_allowas_in(peer, want);
    Some(())
}

/// `set router bgp neighbor X as-override` — the presence container
/// (zebra-bgp-as-override.yang). Enables egress AS_PATH override toward
/// this neighbor (the peer's own AS is swapped for the local AS before
/// the local-AS prepend, on every outbound eBGP UPDATE); `delete`
/// disables it. The flag is a no-op for iBGP peers, which never prepend.
fn config_as_override(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let addr = args.addr()?;
    let peer = bgp.peers.get_mut(&addr)?;
    // Record the verbatim statement (a presence container: presence
    // means "on"), then resolve through the neighbor-group precedence:
    // the explicit statement wins, a Delete falls back to the group's
    // opinion (or the off default).
    peer.config.knobs_explicit.as_override = op.is_set().then_some(true);
    let want =
        super::neighbor_group::resolve_knob(&bgp.neighbor_groups, &peer.config, |k| k.as_override)
            .unwrap_or(false);
    apply_as_override(peer, want);
    Some(())
}

/// Write a resolved `as-override` value onto the peer. Storage-only
/// effective state — no FSM ritual: like the per-neighbor knob the new
/// value applies to UPDATEs advertised after the change. Shared by the
/// per-neighbor callback and the neighbor-group sweep.
pub(super) fn apply_as_override(peer: &mut Peer, want: bool) -> bool {
    peer.config.as_override = want;
    false
}

/// `set router bgp neighbor X rpki accept-state-community` (RFC 8097 §2,
/// zebra-bgp-rpki-state-community.yang): take the state of this
/// neighbor's routes from their origin validation state community while
/// this router has no VRPs of its own, and keep the community from an
/// eBGP neighbor. Resolved through the neighbor-group precedence like
/// the other inheritable knobs.
fn config_rpki_accept_state_community(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let addr = args.addr()?;
    let peer = bgp.peers.get_mut(&addr)?;
    peer.config.knobs_explicit.rpki_accept_state_community = op.is_set().then_some(true);
    let want = super::neighbor_group::resolve_knob(&bgp.neighbor_groups, &peer.config, |k| {
        k.rpki_accept_state_community
    })
    .unwrap_or(false);
    apply_rpki_accept_state_community(peer, want);
    Some(())
}

/// Write a resolved `rpki accept-state-community` onto the peer. Never a
/// bounce: the state is given to a route as it is received, so a change
/// on an established session asks the neighbor for its routes again
/// (Route Refresh, RFC 2918) in each family it has; their new rows are
/// given their state under the new setting. A neighbor without the
/// Route Refresh capability is not asked, and the change applies to the
/// routes it sends from then on. Shared by the per-neighbor callback,
/// the neighbor-group sweep and VRF materialization.
pub(super) fn apply_rpki_accept_state_community(peer: &mut Peer, want: bool) -> bool {
    if peer.config.rpki_accept_state_community == want {
        return false;
    }
    peer.config.rpki_accept_state_community = want;
    if peer.state.is_established() {
        if peer.cap_recv.refresh.is_some() {
            let families: Vec<(u16, u8)> = peer
                .cap_recv
                .mp
                .keys()
                .map(|af| (u16::from(af.afi), u8::from(af.safi)))
                .collect();
            for (afi, safi) in families {
                super::peer::peer_send_route_refresh(peer, afi, safi);
            }
        } else {
            tracing::info!(
                peer = %peer.display_name(),
                "bgp: rpki accept-state-community changed; the neighbor has no Route Refresh, \
                 so the routes it sent before keep their state until it sends them again",
            );
        }
    }
    false
}

/// `set router bgp neighbor X rpki send-state-community` (RFC 8097 §2,
/// zebra-bgp-rpki-state-community.yang): send this neighbor the state of
/// each IPv4 and IPv6 unicast route in the origin validation state
/// community. Resolved through the neighbor-group precedence like the
/// other inheritable knobs.
fn config_rpki_send_state_community(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let addr = args.addr()?;
    let peer = bgp.peers.get_mut(&addr)?;
    peer.config.knobs_explicit.rpki_send_state_community = op.is_set().then_some(true);
    let want = super::neighbor_group::resolve_knob(&bgp.neighbor_groups, &peer.config, |k| {
        k.rpki_send_state_community
    })
    .unwrap_or(false);
    apply_rpki_send_state_community(peer, want);
    Some(())
}

/// Write a resolved `rpki send-state-community` onto the peer. Never a
/// bounce: the setting is in the update-group signature, so on an
/// established session the commit-end sweep (`finish_commit_regroup`)
/// moves the neighbor to the group that matches it and sends it its
/// routes again, with or without the community. Shared by the
/// per-neighbor callback, the neighbor-group sweep and VRF
/// materialization.
pub(super) fn apply_rpki_send_state_community(peer: &mut Peer, want: bool) -> bool {
    peer.config.rpki_send_state_community = want;
    false
}

/// `set router bgp neighbor X remove-private-as` — the presence
/// container (zebra-bgp-remove-private-as.yang). Enables egress
/// private-AS stripping toward this neighbor with both modifiers off
/// (FRR's bare form: strip only when the whole AS_PATH is private);
/// `delete` disables the feature entirely.
///
/// The `all` / `replace-as` modifiers ride their own callbacks. All
/// three are order-independent within a commit: this handler uses
/// `get_or_insert_with` so it never clobbers a modifier that landed
/// first, and the child handlers seed the container if they arrive
/// first.
fn config_remove_private_as(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let addr = args.addr()?;
    let peer = bgp.peers.get_mut(&addr)?;

    // The verbatim statement now rides `knobs_explicit`; the effective
    // value (explicit-wins over the group opinion) is written below.
    peer.config
        .knobs_explicit
        .stage_remove_private_as_presence(op.is_set());
    let want = super::neighbor_group::resolve_knob(&bgp.neighbor_groups, &peer.config, |k| {
        k.remove_private_as
    });
    apply_remove_private_as(peer, want);
    Some(())
}

/// Write a resolved `remove-private-as` value onto the peer.
/// Storage-only effective state — no FSM ritual: like the per-neighbor
/// knob the new policy applies to UPDATEs advertised after the change.
/// Shared by the per-neighbor callbacks and the neighbor-group sweep.
pub(super) fn apply_remove_private_as(peer: &mut Peer, want: Option<RemovePrivateAs>) -> bool {
    peer.config.remove_private_as = want;
    false
}

/// `set router bgp neighbor X remove-private-as all`. Act on a mixed
/// public/private AS_PATH, not only an all-private one. Deleting just
/// `all` reverts to the conditional (all-private-only) behaviour while
/// the container stays enabled; full removal goes through
/// [`config_remove_private_as`].
fn config_remove_private_as_all(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let addr = args.addr()?;
    let peer = bgp.peers.get_mut(&addr)?;

    peer.config
        .knobs_explicit
        .stage_remove_private_as_all(op.is_set());
    let want = super::neighbor_group::resolve_knob(&bgp.neighbor_groups, &peer.config, |k| {
        k.remove_private_as
    });
    apply_remove_private_as(peer, want);
    Some(())
}

/// `set router bgp neighbor X remove-private-as replace-as`. Rewrite
/// each stripped private AS to the local AS instead of dropping it.
/// Deleting just `replace-as` reverts to dropping while the container
/// stays enabled; full removal goes through [`config_remove_private_as`].
fn config_remove_private_as_replace_as(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let addr = args.addr()?;
    let peer = bgp.peers.get_mut(&addr)?;

    peer.config
        .knobs_explicit
        .stage_remove_private_as_replace_as(op.is_set());
    let want = super::neighbor_group::resolve_knob(&bgp.neighbor_groups, &peer.config, |k| {
        k.remove_private_as
    });
    apply_remove_private_as(peer, want);
    Some(())
}

/// `set router bgp neighbor X enforce-first-as` — the presence container
/// (zebra-bgp-enforce-first-as.yang). Enables the inbound first-AS check
/// for this neighbor (drop an eBGP UPDATE whose AS_PATH does not begin
/// with the neighbor's own AS); `delete` disables it. The flag is a no-op
/// for iBGP peers, which never prepend.
fn config_enforce_first_as(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let addr = args.addr()?;
    let peer = bgp.peers.get_mut(&addr)?;
    // Record the verbatim statement (a presence container: presence
    // means "on"), then resolve through the neighbor-group precedence:
    // the explicit statement wins, a Delete falls back to the group's
    // opinion (or the off default).
    peer.config.knobs_explicit.enforce_first_as = op.is_set().then_some(true);
    let want = super::neighbor_group::resolve_knob(&bgp.neighbor_groups, &peer.config, |k| {
        k.enforce_first_as
    })
    .unwrap_or(false);
    apply_enforce_first_as(peer, want);
    Some(())
}

/// Write a resolved `enforce-first-as` value onto the peer.
/// Storage-only effective state — no FSM ritual: like the per-neighbor
/// knob the new check applies to inbound UPDATEs processed after the
/// change. Shared by the per-neighbor callback and the neighbor-group
/// sweep.
pub(super) fn apply_enforce_first_as(peer: &mut Peer, want: bool) -> bool {
    peer.config.enforce_first_as = want;
    false
}

/// `set router bgp neighbor X route-server-client` — the RFC 7947
/// presence container (zebra-bgp-route-server.yang). Toward this eBGP
/// neighbor this router behaves as a transparent route server: no
/// local-AS prepend (and none of the prepend-time AS_PATH rewrites) and
/// the received next-hop is kept on forwarded routes. `delete` restores
/// ordinary eBGP advertisement. A live session is bounced either way so
/// the client re-receives every route in the new form.
fn config_route_server_client(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let addr = args.addr()?;
    let (ident, bounce) = {
        let peer = bgp.peers.get_mut(&addr)?;
        peer.config.knobs_explicit.route_server_client = op.is_set().then_some(true);
        let want = super::neighbor_group::resolve_knob(&bgp.neighbor_groups, &peer.config, |k| {
            k.route_server_client
        })
        .unwrap_or(false);
        (peer.ident, apply_route_server_client(peer, want))
    };
    if bounce {
        bgp.stop_peer(ident);
    }
    Some(())
}

/// Write a resolved `route-server-client` value onto the peer and return
/// whether a live session must be bounced. Diff-gated. The knob changes
/// the AS_PATH and next-hop of every route already advertised to the
/// client, so a live session renegotiates rather than leaving the client
/// with the pre-change form until the next churn. The AS_PATH rewrites
/// (as-override / remove-private-as / local-as) are meaningless toward a
/// route-server client and are ignored while it is set — a warning says
/// so at the moment they overlap. Shared by the per-neighbor callback,
/// the neighbor-group sweep and VRF materialization.
pub(super) fn apply_route_server_client(peer: &mut Peer, want: bool) -> bool {
    if peer.config.route_server_client == want {
        return false;
    }
    if want
        && (peer.config.as_override
            || peer.config.remove_private_as.is_some()
            || peer.config.local_as.is_some())
    {
        tracing::warn!(
            peer = %peer.display_name(),
            "bgp: route-server-client leaves the egress AS_PATH untouched; as-override / remove-private-as / local-as are ignored toward this neighbor",
        );
    }
    peer.config.route_server_client = want;
    peer.start();
    !matches!(peer.state, super::peer::State::Idle)
}

/// `set router bgp neighbor X otc-local-role <role>` — the RFC 9234 list
/// node (zebra-bgp-otc.yang, IOS XR syntax). Records the verbatim
/// statement, resolves through the neighbor-group precedence and applies
/// it. Roles are exchanged only in the OPEN, so a live session whose
/// effective role changed is bounced with `Event::Stop` to renegotiate
/// (IOS XR: "Down - OTC local role changed"); an Idle peer picks it up
/// on its first connect. Single-instance: a second role is refused with
/// a warning — delete the current one first (same rule as `local-as`).
fn config_otc_local_role(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let addr = args.addr()?;
    let key = args.string();
    let (ident, bounce) = {
        let peer = bgp.peers.get_mut(&addr)?;
        if op.is_set() {
            let role = super::neighbor_group::parse_otc_role(&key?)?;
            if !peer.config.knobs_explicit.stage_otc_local_role(role) {
                tracing::warn!(
                    peer = %peer.display_name(),
                    "bgp: otc-local-role is single-instance (already {}); delete it before setting {}",
                    peer.config
                        .knobs_explicit
                        .otc_local_role
                        .map(|r| r.role.cli_name())
                        .unwrap_or("?"),
                    role.cli_name(),
                );
                return None;
            }
        } else {
            peer.config.knobs_explicit.unstage_otc_local_role(
                key.as_deref()
                    .and_then(super::neighbor_group::parse_otc_role),
            );
        }
        let want = super::neighbor_group::resolve_knob(&bgp.neighbor_groups, &peer.config, |k| {
            k.otc_local_role
        });
        (peer.ident, apply_otc_local_role(peer, want))
    };
    if bounce {
        bgp.stop_peer(ident);
    }
    Some(())
}

/// `set router bgp neighbor X otc-local-role <role> strict` — the strict
/// modifier leaf. Strict changes what the next OPEN must carry, so it
/// bounces a live session like the list node does.
fn config_otc_local_role_strict(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let addr = args.addr()?;
    let role = super::neighbor_group::parse_otc_role(&args.string()?)?;
    let (ident, bounce) = {
        let peer = bgp.peers.get_mut(&addr)?;
        if !peer
            .config
            .knobs_explicit
            .stage_otc_local_role_strict(role, op.is_set())
        {
            tracing::warn!(
                peer = %peer.display_name(),
                "bgp: otc-local-role is single-instance; delete the current role before setting {} strict",
                role.cli_name(),
            );
            return None;
        }
        let want = super::neighbor_group::resolve_knob(&bgp.neighbor_groups, &peer.config, |k| {
            k.otc_local_role
        });
        (peer.ident, apply_otc_local_role(peer, want))
    };
    if bounce {
        bgp.stop_peer(ident);
    }
    Some(())
}

/// Write a resolved `otc-local-role` onto the peer and return whether a
/// live session must be bounced: the role rides the OPEN (RFC 9234
/// §4.1), so any change to the effective role or mode renegotiates.
/// Diff-gated so re-resolving an unchanged value never disturbs a
/// session. The knob is stored but inert on iBGP (roles are eBGP-only);
/// `show bgp neighbor` says so rather than a warning here — within a
/// commit this callback can run before `remote-as` has classified the
/// session, so `peer_type` is not yet trustworthy. Shared by the
/// per-neighbor callbacks, the neighbor-group sweep and VRF
/// materialization.
pub(super) fn apply_otc_local_role(peer: &mut Peer, want: Option<OtcLocalRole>) -> bool {
    if peer.config.otc_local_role == want {
        return false;
    }
    peer.config.otc_local_role = want;
    peer.otc_role_mismatch = None;
    peer.start();
    !matches!(peer.state, super::peer::State::Idle)
}

/// Parse the compact `attach-unknown-attribute` spec
/// `<type>:<flags>:<value-hex>` into a [`UnknownAttr`].
///
/// * `<type>`  — Attribute Type Code, decimal 0–255.
/// * `<flags>` — Attribute Flags octet, decimal 0–255 (e.g. 192 =
///   Optional|Transitive, 128 = Optional only). The Extended-Length bit
///   is ignored here and re-derived from the value length at emit time.
/// * `<value-hex>` — attribute Value as an even-length hex string; may be
///   empty for a zero-length attribute (`250:192:`).
///
/// Returns `None` on any malformed field so the config callback rejects
/// the statement rather than attaching a half-built attribute.
fn parse_attach_unknown_attr(spec: &str) -> Option<UnknownAttr> {
    let mut parts = spec.splitn(3, ':');
    let type_code: u8 = parts.next()?.trim().parse().ok()?;
    let flags: u8 = parts.next()?.trim().parse().ok()?;
    let value_hex = parts.next()?.trim();
    if value_hex.len() % 2 != 0 {
        return None;
    }
    let mut value = Vec::with_capacity(value_hex.len() / 2);
    for i in (0..value_hex.len()).step_by(2) {
        value.push(u8::from_str_radix(&value_hex[i..i + 2], 16).ok()?);
    }
    Some(UnknownAttr::new(flags, type_code, value))
}

/// `set router bgp neighbor X attach-unknown-attribute "<type>:<flags>:<hex>"`
/// (zebra-bgp-unknown-attr.yang). Debug/test knob: stamp a synthetic
/// unrecognized path attribute onto every IPv4-unicast route advertised
/// to this neighbor so a downstream speaker's RFC 4271 §9 handling can be
/// driven from config. `delete` clears it.
fn config_attach_unknown_attribute(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let addr = args.addr()?;
    if op.is_set() {
        let spec = args.string()?;
        let attr = parse_attach_unknown_attr(&spec)?;
        let peer = bgp.peers.get_mut(&addr)?;
        peer.config.attach_unknown_attr = Some(attr);
    } else {
        let peer = bgp.peers.get_mut(&addr)?;
        peer.config.attach_unknown_attr = None;
    }
    Some(())
}

/// Resolve the `local-as` entry the callbacks below may write to,
/// enforcing the two commit-time rules from zebra-bgp-local-as.yang:
/// the substitute must differ from the router's global AS (FRR's
/// "Cannot have local-as same as BGP AS number"), and the list is
/// single-instance — the YANG `max-elements 1` is not engine-enforced,
/// so a second key is refused here with a warning and the
/// first-configured entry wins (delete it before setting another).
/// Returns the entry, seeded with all modifiers off when new, so the
/// list-node and flag callbacks stay order-independent within a
/// commit.
fn local_as_entry(bgp_asn: u32, peer: &mut Peer, key: u32) -> Option<&mut LocalAs> {
    if key == bgp_asn {
        tracing::warn!(
            peer = %peer.display_name(),
            "bgp: cannot have local-as {key} same as the BGP AS number; ignoring",
        );
        return None;
    }
    if let Some(existing) = &peer.config.local_as
        && existing.as_number != key
    {
        tracing::warn!(
            peer = %peer.display_name(),
            "bgp: local-as is single-instance (already {}); delete it before setting {key}",
            existing.as_number,
        );
        return None;
    }
    Some(peer.config.local_as.get_or_insert(LocalAs {
        as_number: key,
        no_prepend: false,
        replace_as: false,
        dual_as: false,
    }))
}

/// `set router bgp neighbor X local-as <ASN>` — the list node
/// (zebra-bgp-local-as.yang): present the substitute AS to this
/// neighbor. Creating or removing the entry changes the OPEN's My-AS
/// field, so an already-running session is bounced with `Event::Stop`
/// (the `clear ... hard` teardown) to renegotiate under the new AS; a
/// peer still Idle picks it up on its first connect. The modifier
/// leaves ride their own callbacks and do not bounce.
fn config_local_as(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let addr = args.addr()?;
    let key = args.u32();
    let bgp_asn = bgp.asn;
    let (ident, bounce) = {
        let peer = bgp.peers.get_mut(&addr)?;
        let changed = if op.is_set() {
            let key = key?;
            let before = peer.config.local_as;
            local_as_entry(bgp_asn, peer, key)?;
            peer.config.local_as != before
        } else {
            // Be liberal about the delete spelling: a keyed delete only
            // removes the matching entry, an unkeyed one clears the lot
            // (there is at most one).
            match (key, peer.config.local_as) {
                (Some(k), Some(existing)) if existing.as_number != k => false,
                _ => peer.config.local_as.take().is_some(),
            }
        };
        if !changed {
            return Some(());
        }
        // The substitute the session presents changed — restart the
        // dual-as retry state from the configured side.
        peer.local_as_dual_fallback = false;
        peer.start();
        (peer.ident, !matches!(peer.state, super::peer::State::Idle))
    };
    if bounce {
        bgp.stop_peer(ident);
    }
    Some(())
}

/// Shared body for the three `local-as` modifier leaves
/// (`no-prepend` / `replace-as` / `dual-as`): boolean, default false,
/// keyed by the list's AS number. A Set writes the flag (seeding the
/// entry when the flag line lands before the list node within a
/// commit); a Delete reverts it to false. No session bounce — the
/// modifiers steer route processing and the retry policy, not the
/// OPEN itself.
fn config_local_as_flag(
    bgp: &mut Bgp,
    mut args: Args,
    op: ConfigOp,
    write: impl Fn(&mut LocalAs, bool),
) -> Option<()> {
    let addr = args.addr()?;
    let key = args.u32()?;
    let bgp_asn = bgp.asn;
    let peer = bgp.peers.get_mut(&addr)?;
    if op.is_set() {
        let flag = args.boolean()?;
        let entry = local_as_entry(bgp_asn, peer, key)?;
        write(entry, flag);
    } else {
        // Revert to the default without seeding: a flag delete must
        // not resurrect an entry the same commit already removed.
        let entry = peer
            .config
            .local_as
            .as_mut()
            .filter(|la| la.as_number == key)?;
        write(entry, false);
    }
    // Any local-as edit restarts the dual-as retry from the
    // configured side.
    peer.local_as_dual_fallback = false;
    Some(())
}

fn config_local_as_no_prepend(bgp: &mut Bgp, args: Args, op: ConfigOp) -> Option<()> {
    config_local_as_flag(bgp, args, op, |la, v| la.no_prepend = v)
}

fn config_local_as_replace_as(bgp: &mut Bgp, args: Args, op: ConfigOp) -> Option<()> {
    config_local_as_flag(bgp, args, op, |la, v| la.replace_as = v)
}

fn config_local_as_dual_as(bgp: &mut Bgp, args: Args, op: ConfigOp) -> Option<()> {
    config_local_as_flag(bgp, args, op, |la, v| la.dual_as = v)
}

/// `set router bgp neighbor X bfd enabled true|false` — flips the
/// Reconcile this neighbor's live BFD subscription with its current
/// `peer.config.bfd` state. Idempotent and order-independent: every
/// `/bfd/*` callback funnels through here, so whichever leaf lands last
/// in a commit leaves the correct session subscribed regardless of the
/// order `enabled` / `multihop` / `minimum-ttl` arrive.
///
/// The desired key is recomputed from scratch (local source, hop mode,
/// remote). It's compared against `peer.bfd_session_key` — the key we
/// actually subscribed last time — so a changed key (hop-mode flip,
/// update-source change) unsubscribes the stale session before
/// subscribing the new one. No leak, no duplicate.
///
/// `minimum-ttl` is not part of the key; changing it on an already-up
/// session needs a bounce (BFD applies params only at session
/// creation), consistent with how intervals / profile behave.
/// Addressed-neighbor entry point: resolve the address to its stable
/// ident and reconcile. Used by the per-`neighbor <addr>` config
/// callbacks. Interface-keyed (unnumbered) peers reach the same core
/// via [`bfd_apply_ident`] — they cannot be found by `get(&addr)`,
/// since their map key is the ifindex, not the link-local.
pub(super) fn bfd_apply(bgp: &mut Bgp, addr: IpAddr) -> Option<()> {
    let ident = bgp.peers.get(&addr)?.ident;
    bfd_apply_ident(bgp, ident)
}

/// Reconcile the BFD session for one peer by its stable ident. The
/// BFD remote / session key derive from `peer.address` read here, so
/// this also works for an interface-keyed peer whose link-local is not
/// a map key.
pub(super) fn bfd_apply_ident(bgp: &mut Bgp, ident: usize) -> Option<()> {
    let addr = bgp.peers.get_by_idx(ident)?.address;
    let (enable, desired_key, params) = {
        let peer = bgp.peers.get_by_idx(ident)?;
        // Effective enable + Echo = the per-neighbor `bfd {}` merged over the
        // instance-level `router bgp { bfd {} }` default (blanket enable +
        // per-neighbor override). Hop-mode / min-ttl stay per-neighbor.
        let eff = peer.config.bfd.resolve(&bgp.bfd);
        // Never subscribe a session against an unspecified remote. An
        // `interface-neighbor` peer materializes dormant with `address ==
        // ::` before any RA surfaces its link-local (see
        // `interface_neighbor::materialize`); a `::`-keyed session is
        // meaningless and, worse, collides — two dormant unnumbered peers
        // would collapse onto one `{local: ::, remote: ::, ifindex: 0}`
        // entry. The RA path re-runs `bfd_apply_ident` once a real
        // link-local lands, at which point this flips back to enabled.
        //
        // Nor for a neighbor whose `update-source <interface>` has given
        // no address: the wildcard local below would send the control
        // packets from whatever the kernel picks, to a peer that expects
        // them from the interface's address. `update_source_resolve`
        // callers reconcile again once the interface gives one.
        let enable = eff.enable && !addr.is_unspecified() && !peer.update_source_pending();
        let local = peer
            .config
            .transport
            .update_source
            .unwrap_or_else(|| unspecified_for(&addr));
        let multihop = peer.bfd_multihop();
        let min_ttl = if multihop {
            peer.config
                .bfd
                .minimum_ttl
                .unwrap_or(BFD_MULTIHOP_DEFAULT_MIN_TTL)
        } else {
            255 // GTSM (RFC 5881 §5): single-hop accepts only TTL 255.
        };
        // Key single-hop sessions by the egress interface. `resolve_session_
        // ifindex` picks the most precise source: the interface key itself
        // for an unnumbered (`PeerOrigin::Interface`) peer, the link-local
        // connect scope, the scope/subnet of the local address of the last
        // connection that reached Established (one that never does is not
        // a source, and the address stays one after the session ends, so
        // the key does not follow the BGP state), then the subnet
        // covering the peer address. An address on a loopback names no
        // interface, so a session between loopbacks stays un-keyed and
        // BFD goes where its route does. This is mandatory for a v6 link-local
        // remote: `write_packet_v6` needs a pinned egress ifindex to route to
        // `fe80::`, and `ConnectedSubnets::ifindex_for` deliberately returns
        // `None` for link-locals (fe80::/64 is on every v6 interface). It
        // also feeds the XDP data plane (Echo reflector + expiration
        // watchdog), which attaches by ifindex. Falls back to 0 when nothing
        // is known yet; the `RibRx::AddrAdd` hook re-reconciles once the
        // interface is learned. Multihop has no single egress interface.
        let ifindex = if multihop {
            0
        } else {
            peer.resolve_session_ifindex(&bgp.connected_subnets)
                .unwrap_or(0)
        };
        let key = SessionKey {
            local,
            remote: addr,
            ifindex,
            multihop,
        };
        // Echo is single-hop only (RFC 5883 multihop has no Echo), so it's
        // requested only for non-multihop neighbors; the BFD instance gates it
        // further to a live reflector (both address families work).
        let (echo_mode, echo_rx_us, echo_tx_us) = match eff.echo_mode {
            Some(mode) if !multihop => (
                mode,
                eff.echo_receive_ms.saturating_mul(1000),
                eff.echo_transmit_ms.saturating_mul(1000),
            ),
            _ => (crate::bfd::session::EchoMode::Off, 0, 0),
        };
        let params = SessionParams {
            dst_port: if multihop {
                BFD_MULTI_HOP_PORT
            } else {
                BFD_SINGLE_HOP_PORT
            },
            min_ttl,
            echo_mode,
            required_min_echo_rx_us: echo_rx_us,
            echo_transmit_us: echo_tx_us,
            // Like Echo, the expiration watchdog is single-hop only (the XDP
            // helper attaches per interface) — keep the params honest rather
            // than relying on the BFD instance's own multihop gate.
            detect_offload: eff.detect_offload && !multihop,
            // Detect-mult still comes from the defaults; the peer's `bfd
            // profile` is stored but not yet resolved (a separate follow-up
            // needing cross-task BfdConfig access).
            ..SessionParams::default()
        };
        (enable, key, params)
    };

    let (current, current_params) = bgp
        .peers
        .get_by_idx(ident)
        .map(|p| (p.bfd_session_key, p.bfd_session_params))
        .unwrap_or((None, None));
    let want = enable.then_some(desired_key);
    let want_params = enable.then_some(params);
    if want == current && want_params == current_params {
        return Some(()); // Already in the desired state — no churn.
    }

    let Some(client_tx) = bgp.bfd_client_tx.as_ref() else {
        if enable {
            bgp_bfd_trace!(
                bgp.tracing,
                peer = %addr,
                "bgp: bfd enabled but bfd_client_tx is None (BFD not yet spawned)",
            );
        }
        return Some(());
    };

    match current {
        // The key changed under a session we hold: one request, and BFD
        // works out what it takes. When only the interface differs (it is
        // learned when the session establishes, or when an address
        // arrives) the BFD session moves there in place, and the neighbor
        // sees nothing. A hop-mode flip or an update-source change is
        // another session: the old one ends and a new one starts.
        Some(old) if enable && old != desired_key => {
            let _ = client_tx.send(ClientReq::Rekey {
                client: "bgp".to_string(),
                old,
                new: desired_key,
                params,
                notifier: bgp.bfd_event_tx.clone(),
            });
        }
        _ => {
            // BFD turned off: drop the subscription. A params-only change
            // must not unsubscribe: that could tear the session down if we
            // were its last subscriber. Re-sending `Subscribe` on the same
            // key applies the new Echo params to the live session
            // (`Bfd::update_echo_params`).
            if let Some(old) = current
                && want != current
            {
                let _ = client_tx.send(ClientReq::Unsubscribe {
                    client: "bgp".to_string(),
                    key: old,
                });
            }
            if enable {
                let _ = client_tx.send(ClientReq::Subscribe {
                    client: "bgp".to_string(),
                    key: desired_key,
                    params,
                    notifier: bgp.bfd_event_tx.clone(),
                });
            }
        }
    }

    if let Some(peer) = bgp.peers.get_mut_by_idx(ident) {
        peer.bfd_session_key = want;
        peer.bfd_session_params = want_params;
    }
    Some(())
}

/// BFD attachment for this neighbor. Stores the bit on
/// `peer.config.bfd.enable`, then reconciles the live subscription.
fn config_peer_bfd_enable(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let addr = args.addr()?;
    let enable = args.boolean()?;
    {
        let peer = bgp.peers.get_mut(&addr)?;
        // `None` ⇒ inherit `router bgp { bfd { enabled } }`; `Some(false)` opts
        // this neighbor out of a blanket instance enable.
        peer.config.bfd.enable = op.is_set().then_some(enable);
    }
    bfd_apply(bgp, addr)
}

/// `set router bgp neighbor X bfd multihop <bool>` — explicit hop-mode
/// override. Cleared (back to `is_ibgp()`-inference) on delete.
fn config_peer_bfd_multihop(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let addr = args.addr()?;
    let multihop = args.boolean()?;
    {
        let peer = bgp.peers.get_mut(&addr)?;
        peer.config.bfd.multihop = op.is_set().then_some(multihop);
    }
    bfd_apply(bgp, addr)
}

/// `set router bgp neighbor X bfd minimum-ttl <1-254>` — multihop
/// received-TTL floor (RFC 5883). Ignored for single-hop sessions.
fn config_peer_bfd_min_ttl(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let addr = args.addr()?;
    let ttl = args.u8()?;
    {
        let peer = bgp.peers.get_mut(&addr)?;
        peer.config.bfd.minimum_ttl = op.is_set().then_some(ttl);
    }
    bfd_apply(bgp, addr)
}

/// Parse the `{transmit|receive|both}` echo-mode enum (set) → `Some(mode)`, or
/// `None` on delete. `None`/parse-failure on a malformed value.
pub(super) fn parse_bfd_echo_mode(value: &str, op: ConfigOp) -> Option<Option<EchoMode>> {
    if !op.is_set() {
        return Some(None);
    }
    match value {
        "transmit" => Some(Some(EchoMode::Transmit)),
        "receive" => Some(Some(EchoMode::Receive)),
        "both" => Some(Some(EchoMode::Both)),
        _ => None,
    }
}

/// `set router bgp neighbor X bfd echo-mode <transmit|receive|both>` —
/// per-neighbor Echo role. Single-hop only (inert on multihop sessions).
fn config_peer_bfd_echo_mode(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let addr = args.addr()?;
    let value = args.string()?;
    let mode = parse_bfd_echo_mode(&value, op)?;
    {
        let peer = bgp.peers.get_mut(&addr)?;
        peer.config.bfd.echo_mode = mode;
    }
    bfd_apply(bgp, addr)
}

/// `set router bgp neighbor X bfd echo-transmit-interval <ms>`.
fn config_peer_bfd_echo_tx(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let addr = args.addr()?;
    let interval = args.u32()?;
    {
        let peer = bgp.peers.get_mut(&addr)?;
        peer.config.bfd.echo_transmit_ms = op.is_set().then_some(interval);
    }
    bfd_apply(bgp, addr)
}

/// `set router bgp neighbor X bfd echo-receive-interval <ms>`.
fn config_peer_bfd_echo_rx(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let addr = args.addr()?;
    let interval = args.u32()?;
    {
        let peer = bgp.peers.get_mut(&addr)?;
        peer.config.bfd.echo_receive_ms = op.is_set().then_some(interval);
    }
    bfd_apply(bgp, addr)
}

/// `set router bgp neighbor X bfd detect-offload <bool>` — offload
/// control-packet expiration detection (RFC 5880 §6.8.4) to the
/// XDP data plane once the session is Up. Single-hop only
/// (inert on multihop sessions).
fn config_peer_bfd_detect_offload(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let addr = args.addr()?;
    let offload = args.boolean()?;
    {
        let peer = bgp.peers.get_mut(&addr)?;
        // `None` ⇒ inherit `router bgp { bfd { detect-offload } }`;
        // `Some(false)` explicitly opts this neighbor out.
        peer.config.bfd.detect_offload = op.is_set().then_some(offload);
    }
    bfd_apply(bgp, addr)
}

/// Release the BFD session peer `ident` tracks, before the peer leaves
/// the map. The BFD reconcile only visits peers still present, so
/// nothing else would unsubscribe the key. Shared by the addressed
/// ([`remove_peer_full`]), dynamic-neighbor reaper and
/// interface-neighbor peer removals.
pub(super) fn bfd_release_ident(bgp: &Bgp, ident: usize) {
    let Some(key) = bgp.peers.get_by_idx(ident).and_then(|p| p.bfd_session_key) else {
        return;
    };
    if let Some(client_tx) = bgp.bfd_client_tx.as_ref() {
        let _ = client_tx.send(ClientReq::Unsubscribe {
            client: "bgp".to_string(),
            key,
        });
    }
}

/// Unregister every policy, prefix-set and TCP-AO key-chain watch peer
/// `ident` holds with the policy actor, before the peer leaves the map.
/// The binding leaves can't do it: the commit diff deletes a neighbor
/// entry before its leaves, whose deletes then find no peer, and a
/// dynamic or interface-neighbor peer has no leaves of its own. Left
/// registered, the actor keeps every one of them for good and answers
/// each edit of those policies for a peer that is gone.
pub(super) fn policy_release_ident(bgp: &mut Bgp, ident: usize) {
    use policy::PolicyType;
    let Some(peer) = bgp.peers.get_mut_by_idx(ident) else {
        return;
    };
    let types = [
        PolicyType::PolicyListIn,
        PolicyType::PolicyListOut,
        PolicyType::PrefixSetIn,
        PolicyType::PrefixSetOut,
    ];
    let families: std::collections::BTreeSet<AfiSafi> = peer
        .policy_list
        .keys()
        .chain(peer.prefix_set.keys())
        .copied()
        .collect();
    for afi_safi in families {
        for policy_type in types {
            apply_peer_afi_policy_ref(&bgp.policy_tx, peer, afi_safi, policy_type, None);
        }
    }
    for policy_type in types {
        apply_peer_policy_ref(&bgp.policy_tx, peer, policy_type, None);
    }
    let chain = peer
        .config
        .transport
        .ao_config
        .as_ref()
        .map(|ao| ao.key_chain.clone())
        .filter(|s| !s.is_empty());
    policy_attach_msgs(
        &bgp.policy_tx,
        ident,
        PolicyType::KeyChain(policy::KeyChainScope::BgpNeighbor),
        chain,
        None,
    );
}

/// Re-reconcile BFD for every neighbor — used by the instance-level
/// `router bgp { bfd {} }` callbacks, whose defaults (notably a blanket
/// `enabled`) affect neighbors that set nothing of their own, and by the
/// `RibRx::AddrAdd`/`AddrDel` handlers, whose connected-interface knowledge
/// feeds the single-hop session key's ifindex. `bfd_apply` is a per-neighbor
/// reconcile that diffs against the recorded session key, so this is just a
/// fan-out (a no-op per neighbor when nothing changed).
pub(super) fn bfd_reconcile_all(bgp: &mut Bgp) {
    for ident in bgp.peers.idents() {
        bfd_apply_ident(bgp, ident);
    }
}

// ---- instance-level `router bgp { bfd { ... } }` defaults -------------------

/// `router bgp bfd enable <bool>` — blanket-enable BFD on every neighbor
/// (a per-neighbor `bfd { enabled false }` opts one out).
fn config_bgp_bfd_enable(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let enable = args.boolean()?;
    bgp.bfd.enable = op.is_set().then_some(enable);
    bfd_reconcile_all(bgp);
    Some(())
}

/// `router bgp bfd echo-mode <transmit|receive|both>` — instance default.
fn config_bgp_bfd_echo_mode(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let value = args.string()?;
    bgp.bfd.echo_mode = parse_bfd_echo_mode(&value, op)?;
    bfd_reconcile_all(bgp);
    Some(())
}

/// `router bgp bfd echo-transmit-interval <ms>` — instance default.
fn config_bgp_bfd_echo_tx(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let interval = args.u32()?;
    bgp.bfd.echo_transmit_ms = op.is_set().then_some(interval);
    Some(())
}

/// `router bgp bfd echo-receive-interval <ms>` — instance default.
fn config_bgp_bfd_echo_rx(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let interval = args.u32()?;
    bgp.bfd.echo_receive_ms = op.is_set().then_some(interval);
    Some(())
}

/// `router bgp bfd detect-offload <bool>` — instance default for offloading
/// expiration detection to the XDP helper (overridable per neighbor).
fn config_bgp_bfd_detect_offload(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let offload = args.boolean()?;
    bgp.bfd.detect_offload = op.is_set().then_some(offload);
    bfd_reconcile_all(bgp);
    Some(())
}

/// Pick an unspecified local address whose family matches `remote`.
/// Used when the peer has no `update-source` set — BFD's SessionKey
/// just needs *something* in the `local` slot to demux against, and
/// 0.0.0.0 / :: are unambiguous within a single (local, remote, ifindex)
/// tuple.
fn unspecified_for(remote: &IpAddr) -> IpAddr {
    match remote {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    }
}

fn config_afi_safi(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let addr = args.addr()?;
    let key: AfiSafi = args.afi_safi()?;
    let enabled = args.boolean();

    let (ident, bounce) = {
        let peer = bgp.peers.get_mut(&addr)?;

        // Snapshot the effective MP family set so we can tell whether this
        // statement actually changes it (a redundant set must not bounce).
        let before: std::collections::BTreeSet<AfiSafi> =
            peer.config.mp.0.keys().copied().collect();

        // Record the verbatim statement, then re-resolve the effective MP
        // set through the default < group < explicit precedence. A Delete
        // simply forgets the statement: IPv4 unicast falls back to the
        // built-in default (or the group's opinion), other families to
        // off (or the group's opinion). The `mup` name expands to
        // both the IPv4 and IPv6 MUP families (draft-ietf-bess-mup-safi).
        if op.is_set() {
            let enabled = enabled?;
            for fam in super::neighbor_group::mp_family_expand(key) {
                peer.config.mp_explicit.insert(fam, enabled);
            }
        } else {
            for fam in super::neighbor_group::mp_family_expand(key) {
                peer.config.mp_explicit.remove(&fam);
            }
        }
        super::neighbor_group::recompute_peer_mp(&bgp.neighbor_groups, &mut peer.config);

        // An AFI/SAFI is a Multiprotocol *capability*, advertised once in
        // the OPEN — the negotiated set is fixed for the life of the
        // session. So changing the family set once our OPEN is out has no
        // effect until the session renegotiates: bounce it with
        // `Event::Stop` (the `clear bgp ... hard` teardown) to force a
        // reconnect that carries the new capability set. That includes a
        // peer in OpenSent or OpenConfirm, which would otherwise come up
        // on the OPEN already sent. A peer that has not sent one yet
        // builds it from the new set, so startup config — applied before
        // the connection is up — never bounces.
        let after: std::collections::BTreeSet<AfiSafi> = peer.config.mp.0.keys().copied().collect();
        let bounce = before != after && peer.open_sent();
        (peer.ident, bounce)
    };

    if bounce {
        bgp.stop_peer(ident);
    }
    Some(())
}

fn config_network(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let afi_safi: AfiSafi = args.afi_safi()?;
    // The `network` key is a union of ipv4-prefix / ipv6-prefix; parse it
    // as the address family the afi-safi selects. An ipv6-prefix under a
    // v4 family (or vice versa) fails to parse and the command is
    // rejected, which is the desired behavior.
    match (afi_safi.afi, afi_safi.safi) {
        (Afi::Ip, Safi::Unicast) => {
            let network = args.v4net()?;
            if op.is_set() {
                bgp.route_add(network);
            } else {
                bgp.route_del(network);
            }
        }
        (Afi::Ip6, Safi::Unicast) => {
            let network = args.v6net()?;
            if op.is_set() {
                bgp.route_add_v6(network);
            } else {
                bgp.route_del_v6(network);
            }
        }
        (Afi::Ip, Safi::MplsLabel) => {
            let network = args.v4net()?;
            if op.is_set() {
                bgp.route_add_label_v4(network);
            } else {
                bgp.route_del_label_v4(network);
            }
        }
        (Afi::Ip6, Safi::MplsLabel) => {
            let network = args.v6net()?;
            if op.is_set() {
                bgp.route_add_label_v6(network);
            } else {
                bgp.route_del_label_v6(network);
            }
        }
        _ => return None,
    }
    Some(())
}

fn config_kernel_route_exchange(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let afi_safi: AfiSafi = args.afi_safi()?;
    if afi_safi.afi != Afi::L2vpn || afi_safi.safi != Safi::Evpn {
        return None;
    }
    let enabled = if op.is_set() { args.boolean()? } else { false };
    let _ = bgp
        .ctx
        .rib
        .send(crate::rib::Message::KernelRouteExchange(enabled));
    Some(())
}

fn config_advertise_all_vni(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let afi_safi: AfiSafi = args.afi_safi()?;
    // The leaf only carries meaning for evpn; ignore on other
    // AFI/SAFIs. The YANG `advertise-all-vni` extension is augmented
    // into the global afi-safi list which spans every AF, so we have
    // to filter at the callback.
    if afi_safi.afi != Afi::L2vpn || afi_safi.safi != Safi::Evpn {
        return None;
    }
    let was_enabled = bgp.advertise_all_vni;
    let enabled = if op.is_set() { args.boolean()? } else { false };
    bgp.advertise_all_vni = enabled;

    // Replay the local FDB cache across the gate transition. The
    // false→true case fixes the cold-boot race: fib_dump's FdbAdd
    // events arrive on `rib_rx` before `config.load_config` lands the
    // advertise-all-vni Set on `cm.rx`, so on the live ingest path
    // every entry was dropped at the gate inside `evpn_originate_macip`.
    // The true→false case mirrors what an operator-driven runtime
    // toggle should do — clear the originated routes from peers.
    if !was_enabled && enabled {
        let entries: Vec<FdbEntry> = bgp.local_fdb.values().cloned().collect();
        for entry in entries {
            bgp.evpn_originate_macip(&entry);
        }
        let vxlans: Vec<(u32, std::net::IpAddr)> =
            bgp.local_vxlans.iter().map(|(k, v)| (*k, *v)).collect();
        for (vni, vtep_local) in vxlans {
            bgp.evpn_originate_imet(vni, vtep_local);
        }
    } else if was_enabled && !enabled {
        let entries: Vec<FdbEntry> = bgp.local_fdb.values().cloned().collect();
        for entry in entries {
            bgp.evpn_withdraw_macip(&entry);
        }
        let vxlans: Vec<(u32, std::net::IpAddr)> =
            bgp.local_vxlans.iter().map(|(k, v)| (*k, *v)).collect();
        for (vni, vtep_local) in vxlans {
            bgp.evpn_withdraw_imet(vni, vtep_local);
        }
    }
    Some(())
}

/// `router bgp afi-safi evpn vtep-source <ip>`: the VTEP advertised as
/// the next hop of originated EVPN routes whose VNI has no local VXLAN
/// device (a VPWS E-Line under `encapsulation vxlan` — the way a
/// v6-underlay E-Line names its VTEP). Changing it moves the next hop of
/// every such route, so re-originate them all.
fn config_evpn_vtep_source(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let afi_safi: AfiSafi = args.afi_safi()?;
    if afi_safi.afi != Afi::L2vpn || afi_safi.safi != Safi::Evpn {
        return None;
    }
    let source = if op.is_set() {
        Some(args.addr()?)
    } else {
        None
    };
    if bgp.evpn_vtep_source == source {
        return Some(());
    }
    // The source is part of some route KEYS (an MPLS IMET's Originating
    // Router IP, an ES route's originator), not just a next hop — those
    // must be withdrawn under the OLD source or they linger as originated
    // ghosts. Type-2/Type-5/VPWS Type-1 keys don't carry it, so their
    // re-origination below updates them in place.
    let old_source = bgp.evpn_local_source();
    if bgp.evpn_encap.is_mpls() && bgp.advertise_all_vni {
        let evis: Vec<u32> = bgp.evpn_evis.keys().copied().collect();
        for evi in evis {
            bgp.evpn_withdraw_imet(evi, old_source);
        }
    }
    let segments: Vec<[u8; 10]> = bgp
        .ethernet_segments
        .values()
        .filter_map(|es| es.esi)
        .collect();
    for esi in &segments {
        bgp.evpn_withdraw_es_routes(*esi, old_source);
    }
    bgp.evpn_vtep_source = source;
    bgp.evpn_vteps_sync();
    if bgp.advertise_all_vni {
        let entries: Vec<FdbEntry> = bgp.local_fdb.values().cloned().collect();
        for entry in entries {
            bgp.evpn_originate_macip(&entry);
        }
    }
    reoriginate_all_imet(bgp);
    es_df_election_changed(bgp);
    bgp.vpws_reencap();
    // The E-Tree leaf-label route's next hop is the EVPN source.
    bgp.evpn_originate_etree_leaf_ad();
    Some(())
}

/// `router bgp afi-safi evpn encapsulation {vxlan|srv6|mpls}`.
/// With `srv6` (RFC 9252), Type-2 routes carry a per-VNI End.DT2U SID and
/// Type-3 IMETs an End.DT2M SID (SRv6 L2 Service TLVs), both carved from
/// the BGP SRv6 locator; received MACs install against the peer's SIDs.
/// With `mpls` (RFC 7432) they carry a per-EVI MPLS service label instead.
/// Toggling re-originates the local FDB, the IMETs, the VPWS Type-1s and the
/// Ethernet Segments' Type-4 and Ethernet A-D routes, per ES and per EVI, so
/// the SIDs, the labels and the Encapsulation EC are attached/dropped in
/// place.
fn config_evpn_encapsulation(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let afi_safi: AfiSafi = args.afi_safi()?;
    if afi_safi.afi != Afi::L2vpn || afi_safi.safi != Safi::Evpn {
        return None;
    }
    // Delete falls back to the YANG default rather than to "not SRv6".
    let encap = if op.is_set() {
        EvpnEncap::parse(args.string()?.as_str())?
    } else {
        EvpnEncap::default()
    };
    if bgp.evpn_encap == encap {
        return Some(());
    }
    bgp.evpn_encap = encap;
    // Entering MPLS mode gives every EVI a service label + decap ILM;
    // leaving it hands them back (the routes now carry a VNI or an SRv6 SID,
    // and a stale ILM would decap traffic the label no longer owns).
    bgp.evi_reconcile();
    // ... and every Ethernet Segment an ESI label (RFC 7432 §8.3), likewise
    // handed back on the way out, and the E-Tree leaf label (RFC 8317
    // §4.2.1).
    bgp.es_label_reconcile();
    // The ES routes name the encapsulation, label or not.
    bgp.evpn_originate_es_routes_all();
    bgp.etree_label_reconcile();
    // Re-originate under the new encapsulation (the config-load gate replay
    // covers cold boot, where this leaf lands before the FdbAdds arrive).
    bgp.evpn_reoriginate_l2();
    // VPWS Type-1s carry the encapsulation too (End.DX2 SID vs VNI+EC) —
    // unbind under the old flavor and re-originate under the new one.
    bgp.vpws_reencap();
    Some(())
}

/// `router bgp afi-safi evpn igmp-mld-proxy <bool>` (RFC 9251 §6).
/// When enabled, the Multicast Flags Extended Community (IGMP + MLD
/// proxy capability) is attached to every originated Type-3 IMET
/// route. Toggling re-originates all IMET so the EC is added/removed;
/// `evpn_originate_imet` replaces the Originated path in place.
fn config_igmp_mld_proxy(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let afi_safi: AfiSafi = args.afi_safi()?;
    if afi_safi.afi != Afi::L2vpn || afi_safi.safi != Safi::Evpn {
        return None;
    }
    let enabled = if op.is_set() { args.boolean()? } else { false };
    if bgp.igmp_mld_proxy == enabled {
        return Some(());
    }
    bgp.igmp_mld_proxy = enabled;
    // Re-originate IMET (the Multicast Flags EC rides it), then replay
    // the snooped-membership cache across the gate transition: on
    // enable, originate a SMET per cached (*,G)/(S,G); on disable,
    // withdraw them all.
    reoriginate_all_imet(bgp);
    let memberships: Vec<(u32, IpAddr, Option<IpAddr>, IpAddr)> = bgp
        .local_smet
        .iter()
        .map(|((vni, group, source), vtep)| (*vni, *group, *source, *vtep))
        .collect();
    for (vni, group, source, vtep_local) in memberships {
        if enabled {
            bgp.evpn_originate_smet(vni, vtep_local, group, source);
            // A selective S-PMSI rides the same snoop membership when
            // segmentation is on (the originate is a no-op otherwise).
            bgp.evpn_originate_spmsi(vni, vtep_local, group, source);
        } else {
            bgp.evpn_withdraw_smet(vni, vtep_local, group, source);
            bgp.evpn_withdraw_spmsi(vni, vtep_local, group, source);
        }
    }
    Some(())
}

/// `router bgp afi-safi evpn ethernet-segment <name>` (RFC 7432) — create or
/// delete a locally-configured Ethernet Segment. Deleting an ES that had an
/// ESI withdraws its Type-4 route.
fn config_ethernet_segment(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let afi_safi: AfiSafi = args.afi_safi()?;
    if afi_safi.afi != Afi::L2vpn || afi_safi.safi != Safi::Evpn {
        return None;
    }
    let name = args.string()?;
    match op {
        ConfigOp::Set => {
            bgp.ethernet_segments.entry(name).or_default();
        }
        ConfigOp::Delete => {
            let vtep = bgp.evpn_local_source();
            if let Some(esi) = bgp.ethernet_segments.get(&name).and_then(|es| es.esi) {
                bgp.evpn_withdraw_es_routes(esi, vtep);
            }
            bgp.es_label_release(&name);
            bgp.ethernet_segments.remove(&name);
        }
        _ => {}
    }
    // A VPWS service naming this segment resolves through it for its ESI and
    // redundancy mode; deleting it makes those services single-homed again.
    bgp.vpws_resync_es();
    // MACs already learned on the segment's access port carry its ESI on their
    // Type-2s, so adding or removing the segment changes what we advertise.
    bgp.evpn_resync_macip_esi();
    // ... and the per-EVI A-D routes that let a remote PE alias toward us
    // for MACs on the segment it has not learned itself (RFC 7432 §8.4).
    bgp.evpn_resync_ad_evi();
    // ... and the DF roles the cradle datapath enforces (a segment, its ESI
    // or its port changing moves what is teed, or removes it).
    bgp.evpn_es_df_sync();
    Some(())
}

/// `router bgp afi-safi evpn ethernet-segment <name> esi <value>` — the
/// 10-octet ESI (colon-hex or 20 hex digits). A malformed or reserved value
/// (`check_es_esi`) is refused at commit; one only the startup config can
/// still bring in leaves the segment without an ESI.
/// Setting the ESI originates the ES routes (Type-4 + per-ES Type-1 A-D);
/// changing or clearing it withdraws the previous ones first.
fn config_ethernet_segment_esi(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let afi_safi: AfiSafi = args.afi_safi()?;
    if afi_safi.afi != Afi::L2vpn || afi_safi.safi != Safi::Evpn {
        return None;
    }
    let name = args.string()?;
    let new_esi = if op.is_set() {
        let value = args.string()?;
        match super::ethernet_segment::check_es_esi(&value) {
            Ok(esi) => Some(esi),
            Err(e) => {
                tracing::warn!(
                    proto = "bgp",
                    category = "evpn",
                    es = %name,
                    esi = %value,
                    error = %e,
                    "ethernet-segment esi refused; segment left without an ESI"
                );
                None
            }
        }
    } else {
        None
    };
    let vtep = bgp.evpn_local_source();
    // Withdraw the ES routes for the previously-configured ESI (if any), then
    // set the new one and originate under it.
    if let Some(old) = bgp.ethernet_segments.get(&name).and_then(|es| es.esi) {
        bgp.evpn_withdraw_es_routes(old, vtep);
    }
    let single_active = {
        let es = bgp.ethernet_segments.entry(name.clone()).or_default();
        es.esi = new_esi;
        es.redundancy_mode.single_active()
    };
    // RFC 7432 §8.3: under MPLS the segment needs its ESI label before the
    // per-ES A-D below goes out; without an ESI it needs none.
    if new_esi.is_some() {
        bgp.es_label_reconcile();
    } else {
        bgp.es_label_release(&name);
    }
    if let Some(esi) = new_esi {
        // Joining the segment starts its startup hold, when one is
        // configured. Arm before originating so the origination below finds
        // the gate already closed — on a reboot this is what keeps a
        // just-booted PE out of the other PEs' candidate sets.
        bgp.es_arm_hold(&name);
        bgp.evpn_originate_es_routes(esi, vtep, single_active);
    } else {
        // No segment left to hold out of an election.
        bgp.es_hold_leave(&name);
    }
    // The ESI is part of a VPWS Type-1's NLRI key, so services on this
    // segment must be re-originated under the new one.
    bgp.vpws_resync_es();
    // Type-2s carry the ESI on the path rather than in the key, so they only
    // need refreshing under the new value — not withdrawing first.
    bgp.evpn_resync_macip_esi();
    // ... and the per-EVI A-D routes that let a remote PE alias toward us
    // for MACs on the segment it has not learned itself (RFC 7432 §8.4).
    bgp.evpn_resync_ad_evi();
    // ... and the DF roles the cradle datapath enforces (a segment, its ESI
    // or its port changing moves what is teed, or removes it).
    bgp.evpn_es_df_sync();
    Some(())
}

/// `router bgp afi-safi evpn ethernet-segment <name> redundancy-mode
/// <all-active|single-active>` (default all-active).
fn config_ethernet_segment_redundancy_mode(
    bgp: &mut Bgp,
    mut args: Args,
    op: ConfigOp,
) -> Option<()> {
    let afi_safi: AfiSafi = args.afi_safi()?;
    if afi_safi.afi != Afi::L2vpn || afi_safi.safi != Safi::Evpn {
        return None;
    }
    let name = args.string()?;
    let mode = if op.is_set() {
        super::ethernet_segment::EsRedundancyMode::from_keyword(&args.string()?)
    } else {
        super::ethernet_segment::EsRedundancyMode::default()
    };
    let esi = {
        let es = bgp.ethernet_segments.entry(name).or_default();
        es.redundancy_mode = mode;
        es.esi
    };
    // The redundancy mode rides the per-ES A-D's ESI Label EC flag, so
    // re-originate the ES routes with the new mode (a no-op for the Type-4,
    // an in-place update for the per-ES A-D).
    if let Some(esi) = esi {
        let vtep = bgp.evpn_local_source();
        bgp.evpn_originate_es_routes(esi, vtep, mode.single_active());
    }
    // Single-active carves one primary per service instance where all-active
    // makes every attached PE primary, so the mode changes the P/B bits the
    // segment's VPWS services advertise (RFC 8214 §5) — and, when the
    // segment signals its E-LAN role, whether its per-EVI A-Ds carry P/B at
    // all.
    bgp.vpws_resync_es();
    // The mode is also what the datapath gate is made of: a single-active
    // non-DF blocks its access port in both directions, an all-active one
    // only filters BUM (`Message::EsRole.single_active`). Marking the
    // segment dirty and draining re-runs the E-LAN DF sync — which re-tees
    // the gate — and the per-EVI A-D role reconcile together, so what this
    // PE forwards and what it advertises can never be left describing
    // different modes. Without it the tee kept the previous mode until some
    // unrelated BGP event happened to drain: after all-active → single-active
    // the standby port would still only filter BUM while we advertised
    // Backup, and after the reverse it would go on blocking both directions
    // with the P/B bits already gone.
    if let Some(esi) = esi {
        super::route::vpws_mark_df_dirty(&mut bgp.local_rib, &esi);
    }
    bgp.vpws_df_drain();
    Some(())
}

/// `router bgp afi-safi evpn ethernet-segment <name> role-signaling
/// <inferred|l2-attr>` — whether this single-active segment advertises its
/// elected role in the per-EVI Ethernet A-D's Layer-2 Attributes EC
/// (rfc7432bis §7.11.1) or leaves remote PEs to infer the forwarder from
/// MAC origination. Changing it re-originates the segment's per-EVI A-Ds so
/// the bits appear or disappear at once.
fn config_es_role_signaling(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let afi_safi: AfiSafi = args.afi_safi()?;
    if afi_safi.afi != Afi::L2vpn || afi_safi.safi != Safi::Evpn {
        return None;
    }
    let name = args.string()?;
    let mode = if op.is_set() {
        super::ethernet_segment::RoleSignaling::from_keyword(&args.string()?)
    } else {
        super::ethernet_segment::RoleSignaling::default()
    };
    let esi = {
        let es = bgp.ethernet_segments.entry(name).or_default();
        es.role_signaling = mode;
        es.esi
    };
    // The bits ride routes that are already advertised, so the change is an
    // in-place re-origination of the segment's per-EVI A-Ds.
    if esi.is_some() {
        bgp.evpn_reconcile_ad_evi_roles();
    }
    Some(())
}

/// `router bgp afi-safi evpn ethernet-segment <name> df-election preference
/// <0..65535>` — this PE's bid under a preference-based DF election
/// (RFC 9785). With no `algorithm` configured, setting it also selects Alg 2;
/// clearing it then reverts to service carving. Under an explicitly
/// configured preference algorithm, clearing it falls back to the RFC's
/// default bid of 32767 rather than leaving the algorithm. Either way the
/// Type-4 is re-originated so peers see the new bid, and the VPWS services
/// on the segment re-elect against it.
fn config_es_df_preference(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let afi_safi: AfiSafi = args.afi_safi()?;
    if afi_safi.afi != Afi::L2vpn || afi_safi.safi != Safi::Evpn {
        return None;
    }
    let name = args.string()?;
    let pref = if op.is_set() {
        Some(args.u32()? as u16)
    } else {
        None
    };
    let es = bgp.ethernet_segments.entry(name).or_default();
    es.df_preference = pref;
    es_df_election_changed(bgp);
    Some(())
}

/// `router bgp afi-safi evpn ethernet-segment <name> df-election algorithm
/// <default|hrw|preference|lowest-preference>` — the DF election algorithm
/// this segment advertises and runs: RFC 7432 §8.5 service carving (Alg 0),
/// RFC 8584 §3 Highest Random Weight (Alg 1), or RFC 9785 Highest- /
/// Lowest-Preference (Alg 2 / Alg 3).
///
/// A configured `preference` still overrides the `default` and `hrw` arms,
/// as it did before this leaf had preference arms — changing that would move
/// the DF across an upgrade, since a PE advertising Alg 1 to peers still on
/// Alg 2 fails the RFC 8584 unanimity check and drops the whole segment to
/// carving. Beside the two preference arms a value simply selects which of
/// them bids. The Type-4 is re-originated so peers see the algorithm, and
/// the segment re-elects.
fn config_es_df_algorithm(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let afi_safi: AfiSafi = args.afi_safi()?;
    if afi_safi.afi != Afi::L2vpn || afi_safi.safi != Safi::Evpn {
        return None;
    }
    let name = args.string()?;
    let alg = if op.is_set() {
        super::ethernet_segment::DfAlgorithm::from_keyword(&args.string()?)
    } else {
        None
    };
    let es = bgp.ethernet_segments.entry(name).or_default();
    es.df_algorithm = alg;
    es_df_election_changed(bgp);
    Some(())
}

/// `router bgp afi-safi evpn ethernet-segment <name> df-election
/// fast-recovery` — RFC 9722 synchronized service carving: the Type-4 carries
/// the T capability, a join announces the instant it will carve at, and role
/// changes governed by an announced instant are held until it.
///
/// Turning it off drops any pending announcement, so the segment goes back to
/// carving as soon as its election moves.
fn config_es_fast_recovery(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let afi_safi: AfiSafi = args.afi_safi()?;
    if afi_safi.afi != Afi::L2vpn || afi_safi.safi != Safi::Evpn {
        return None;
    }
    let name = args.string()?;
    let esi = {
        let es = bgp.ethernet_segments.entry(name).or_default();
        es.fast_recovery = op.is_set();
        es.esi
    };
    if !op.is_set()
        && let Some(esi) = esi
    {
        bgp.es_carve.remove(&esi);
        bgp.es_carve_done.remove(&esi);
        bgp.es_sct_reject.remove(&esi);
    }
    // The capability rides the Type-4, and the pending-carve state feeds the
    // DF sync, so both have to be republished.
    es_df_election_changed(bgp);
    Some(())
}

/// `router bgp afi-safi evpn ethernet-segment <name> df-election
/// fast-recovery peering-time <1..60>` — seconds between announcing a carving
/// instant and carving at it, and the window inside which a peer's
/// announcement is accepted.
fn config_es_peering_time(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let afi_safi: AfiSafi = args.afi_safi()?;
    if afi_safi.afi != Afi::L2vpn || afi_safi.safi != Safi::Evpn {
        return None;
    }
    let name = args.string()?;
    let secs = if op.is_set() {
        Some(args.u32()? as u16)
    } else {
        None
    };
    let es = bgp.ethernet_segments.entry(name).or_default();
    es.peering_time = secs;
    es_df_election_changed(bgp);
    Some(())
}

/// `router bgp afi-safi evpn ethernet-segment <name> df-election
/// fast-recovery skew <1..1000>` — milliseconds by which an outgoing
/// Designated Forwarder steps down ahead of the announced instant.
fn config_es_skew(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let afi_safi: AfiSafi = args.afi_safi()?;
    if afi_safi.afi != Afi::L2vpn || afi_safi.safi != Safi::Evpn {
        return None;
    }
    let name = args.string()?;
    let ms = if op.is_set() {
        Some(args.u32()? as u16)
    } else {
        None
    };
    let es = bgp.ethernet_segments.entry(name).or_default();
    es.skew_ms = ms;
    es_df_election_changed(bgp);
    Some(())
}

/// `router bgp afi-safi evpn ethernet-segment <name> df-election
/// dont-preempt` — advertise the RFC 9785 §3 "Don't Preempt" (DP)
/// capability. On a preference tie this PE ranks ahead of one that does not
/// set the bit. Only advertised under a preference-based algorithm, which is
/// where the RFC defines it.
///
/// The tie-break alone is not RFC 9785 §4.3 non-revertive operation: with
/// the bit on every PE at equal preference the tie still falls through to
/// the address, so the lower-address PE reclaims the role on recovery.
fn config_es_dont_preempt(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let afi_safi: AfiSafi = args.afi_safi()?;
    if afi_safi.afi != Afi::L2vpn || afi_safi.safi != Safi::Evpn {
        return None;
    }
    let name = args.string()?;
    let es = bgp.ethernet_segments.entry(name).or_default();
    es.dont_preempt = op.is_set();
    es_df_election_changed(bgp);
    Some(())
}

/// `router bgp afi-safi evpn ethernet-segment <name> df-election ac-df` —
/// advertise the RFC 8584 §2.2 AC-Influenced DF election capability bit.
fn config_es_ac_df(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let afi_safi: AfiSafi = args.afi_safi()?;
    if afi_safi.afi != Afi::L2vpn || afi_safi.safi != Safi::Evpn {
        return None;
    }
    let name = args.string()?;
    let es = bgp.ethernet_segments.entry(name).or_default();
    es.ac_df = op.is_set();
    es_df_election_changed(bgp);
    Some(())
}

/// `router bgp afi-safi evpn ethernet-segment <name> df-election
/// startup-delay <1..3600>` — hold this PE out of the segment's DF election
/// for that many seconds after it joins, so a just-booted PE does not elect
/// itself DF against a candidate set BGP has not populated yet and start
/// duplicating traffic the incumbent DF is already forwarding.
///
/// Setting it on a segment that already has an ESI arms the hold
/// immediately: a commit may apply this leaf either side of `esi`, and the
/// hold has to arm whichever order that happens in. The consequence is that
/// re-configuring the delay on a live segment does retract it for the new
/// duration — asking for a hold gets you one. Clearing the leaf ends any
/// hold in flight at once.
fn config_es_startup_delay(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let afi_safi: AfiSafi = args.afi_safi()?;
    if afi_safi.afi != Afi::L2vpn || afi_safi.safi != Safi::Evpn {
        return None;
    }
    let name = args.string()?;
    let delay = if op.is_set() {
        Some(args.u32()? as u16)
    } else {
        None
    };
    let has_esi = {
        let es = bgp.ethernet_segments.entry(name.clone()).or_default();
        es.startup_delay = delay;
        es.esi.is_some()
    };
    match delay {
        Some(_) if has_esi => bgp.es_arm_hold(&name),
        Some(_) => {}
        None => bgp.es_hold_leave(&name),
    }
    Some(())
}

/// Re-originate every configured segment's ES routes and re-elect the VPWS
/// services sitting on them. The DF Election EC rides the Type-4, so any
/// change to the algorithm or preference has to reach peers *and* re-run the
/// local election — our own Type-4 is one of the election's candidates.
fn es_df_election_changed(bgp: &mut Bgp) {
    bgp.evpn_originate_es_routes_all();
    for (esi, _) in bgp.evpn_segments() {
        // The candidate set did not change, but its contents did: mark the
        // services on this ESI so the drain re-elects against the new
        // preference / algorithm.
        super::route::vpws_mark_df_dirty(&mut bgp.local_rib, &esi);
    }
    bgp.vpws_df_drain();
}

/// `router bgp afi-safi evpn ethernet-segment <name> interface <name>` — the
/// CE-facing access port bound to this ES. This is also what a VPWS service
/// matches its AC against to infer its segment, so setting it can bind (or
/// unbind) services that name no segment of their own.
fn config_ethernet_segment_interface(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let afi_safi: AfiSafi = args.afi_safi()?;
    if afi_safi.afi != Afi::L2vpn || afi_safi.safi != Safi::Evpn {
        return None;
    }
    let name = args.string()?;
    let interface = if op.is_set() {
        Some(args.string()?)
    } else {
        None
    };
    bgp.ethernet_segments.entry(name).or_default().interface = interface;
    bgp.vpws_resync_es();
    // This leaf is what decides whether a learned MAC's port is on a segment
    // at all, so it moves Type-2s between single- and multi-homed.
    bgp.evpn_resync_macip_esi();
    // ... and the per-EVI A-D routes that let a remote PE alias toward us
    // for MACs on the segment it has not learned itself (RFC 7432 §8.4).
    bgp.evpn_resync_ad_evi();
    // ... and the DF roles the cradle datapath enforces (a segment, its ESI
    // or its port changing moves what is teed, or removes it).
    bgp.evpn_es_df_sync();
    Some(())
}

/// `router bgp afi-safi evpn etree leaf-interface <name>` — an EVPN E-Tree
/// leaf attachment circuit (RFC 8317). Every AC not listed is a root.
///
/// A role change is an attribute change on each MAC already learned on the
/// AC: re-originating them is an implicit replace, with no MAC-mobility
/// sequence bump (RFC 8317 §4.1). The cradle supervisor reads this config
/// too and programs the datapath role; this side only colours Type-2s.
fn config_etree_leaf_interface(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let afi_safi: AfiSafi = args.afi_safi()?;
    if afi_safi.afi != Afi::L2vpn || afi_safi.safi != Safi::Evpn {
        return None;
    }
    let name = args.string()?;
    let changed = if op.is_set() {
        bgp.etree_leaf_ifs.insert(name)
    } else {
        bgp.etree_leaf_ifs.remove(&name)
    };
    if changed {
        bgp.evpn_resync_macip_esi();
        // Under MPLS, the leaf label and its route follow the leaf ACs.
        bgp.etree_label_reconcile();
    }
    Some(())
}

/// `router bgp afi-safi evpn evi <id>` — declare or remove an EVPN Instance.
///
/// The VXLAN and SRv6 paths read a local VXLAN device's VNI to learn which
/// bridge domains to advertise; an MPLS EVI has no VNI, so the operator names
/// it here. See [`EviConfig`].
fn config_evi(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let afi_safi: AfiSafi = args.afi_safi()?;
    if afi_safi.afi != Afi::L2vpn || afi_safi.safi != Safi::Evpn {
        return None;
    }
    let evi: u32 = args.u32()?;
    match op {
        ConfigOp::Set => {
            bgp.evpn_evis.entry(evi).or_default();
            // Give it a service label + decap ILM if we are in MPLS mode.
            bgp.evi_reconcile();
        }
        ConfigOp::Delete => {
            let label = bgp.evpn_evis.remove(&evi).and_then(|cfg| cfg.label);
            bgp.evi_release(evi, label);
        }
        _ => {}
    }
    // The segments' A-D routes drop a deleted EVI.
    bgp.evpn_resync_ad_evi();
    // An EVI with a leaf AC is in the leaf-label route's RTs.
    bgp.etree_label_reconcile();
    Some(())
}

/// `router bgp afi-safi evpn evi <id> bridge <ifname>` — the bridge interface
/// whose L2 domain this EVI carries.
fn config_evi_bridge(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let afi_safi: AfiSafi = args.afi_safi()?;
    if afi_safi.afi != Afi::L2vpn || afi_safi.safi != Safi::Evpn {
        return None;
    }
    let evi: u32 = args.u32()?;
    let bridge = if op.is_set() {
        Some(args.string()?)
    } else {
        None
    };
    let entry = bgp.evpn_evis.entry(evi).or_default();
    if entry.bridge == bridge {
        return Some(());
    }
    entry.bridge = bridge;
    // Ports enslaved to that bridge just gained (or lost) this EVI: their
    // per-EVI A-D routes and the DF roles / ESI-label slots teed for them
    // follow (`Bgp::port_evis`).
    bgp.evpn_resync_ad_evi();
    bgp.evpn_es_df_sync();
    // ... and so do the leaf ACs' EVIs (the leaf label, its route and the
    // leaf slots).
    bgp.etree_label_reconcile();
    Some(())
}

/// `router bgp afi-safi evpn vpws <name>` (RFC 8214) — create or delete a
/// VPWS E-Line service. Deleting withdraws its Type-1, unbinds the AC
/// cross-connect, and releases its End.DX2 SID.
fn config_vpws(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let afi_safi: AfiSafi = args.afi_safi()?;
    if afi_safi.afi != Afi::L2vpn || afi_safi.safi != Safi::Evpn {
        return None;
    }
    let name = args.string()?;
    match op {
        ConfigOp::Set => {
            bgp.local_rib.evpn_vpws.services.entry(name).or_default();
        }
        ConfigOp::Delete => {
            bgp.vpws_teardown(&name);
            bgp.local_rib.evpn_vpws.services.remove(&name);
            // The deleted service may have been the VNI owner a parked
            // sibling was waiting on.
            bgp.vpws_retry_conflicts();
        }
        _ => {}
    }
    Some(())
}

/// Shared body for the VPWS leaf handlers: mutate one field, then
/// reconcile the service (withdraw + re-originate + re-push the AC
/// cross-connect as needed). Two invariants ride here so every leaf gets
/// them: a live binding whose `(vid, VLAN-table)` scoping or local VNI
/// decap identity changed (vlan, evi or vni edits) is unbound under its
/// OLD values first — the reconcile's re-add can't reach the stale cradle
/// entry — and a vlan-presence flip releases the End.DX2/DX2V SID so the
/// re-originate allocates one with the right behavior.
fn config_vpws_leaf(
    bgp: &mut Bgp,
    mut args: Args,
    op: ConfigOp,
    set: impl FnOnce(&mut super::vpws::VpwsService, Option<u32>),
    parse_u32: bool,
) -> Option<()> {
    let afi_safi: AfiSafi = args.afi_safi()?;
    if afi_safi.afi != Afi::L2vpn || afi_safi.safi != Safi::Evpn {
        return None;
    }
    let name = args.string()?;
    let value = if op.is_set() && parse_u32 {
        Some(args.u32()?)
    } else {
        None
    };
    let svc = bgp
        .local_rib
        .evpn_vpws
        .services
        .entry(name.clone())
        .or_default();
    let old_bound = svc.remote.is_some().then(|| svc.interface.clone());
    let old_vt = svc.vid_table();
    let old_vlan_set = svc.vlan.is_some();
    let old_local_vni = svc.local_vni;
    let old_local_label = svc.local_label;
    set(svc, value);
    let new_vt = svc.vid_table();
    let vlan_flipped = svc.vlan.is_some() != old_vlan_set;
    // What the re-originate will advertise (and the tee re-program) as the
    // local VNI decap identity — an edit that moves it (vni, or evi while
    // the vni leaf defaults) must unbind under the old one.
    let new_local_vni = bgp
        .evpn_encap
        .is_vxlan()
        .then(|| svc.vni_or_evi())
        .flatten();
    if (old_vt != new_vt || old_local_vni != new_local_vni)
        && let Some(Some(ifname)) = old_bound
    {
        let local_sid = bgp.local_rib.evpn_vpws.sids.get(&name).map(|(a, _)| *a);
        let _ = bgp.ctx.rib.send(crate::rib::Message::XconnectDel {
            ifname,
            local_sid,
            local_vni: old_local_vni,
            local_label: old_local_label,
            vid: old_vt.0,
            table: old_vt.1,
        });
    }
    if vlan_flipped {
        bgp.free_vpws_dx2_sid(&name);
    }
    bgp.vpws_reconcile(&name);
    // A vni/evi move may have released the VNI a parked sibling waits on.
    bgp.vpws_retry_conflicts();
    Some(())
}

/// `router bgp afi-safi evpn vpws <name> evi <1..16777215>`.
fn config_vpws_evi(bgp: &mut Bgp, args: Args, op: ConfigOp) -> Option<()> {
    config_vpws_leaf(bgp, args, op, |svc, v| svc.evi = v, true)
}

/// `router bgp afi-safi evpn vpws <name> local-service-id <id>` — the
/// Ethernet Tag of our Type-1. A commit refuses an id that is another
/// Type-1's tag (`check_service_id`); one only the startup config can still
/// bring in leaves the service without an id, so it advertises nothing.
fn config_vpws_local_service_id(bgp: &mut Bgp, args: Args, op: ConfigOp) -> Option<()> {
    config_vpws_leaf(
        bgp,
        args,
        op,
        |svc, v| svc.local_service_id = v.filter(|id| super::vpws::check_service_id(*id).is_ok()),
        true,
    )
}

/// `router bgp afi-safi evpn vpws <name> remote-service-id <id>` — the
/// Ethernet Tag expected on the remote PE's Type-1; checked as the local
/// one.
fn config_vpws_remote_service_id(bgp: &mut Bgp, args: Args, op: ConfigOp) -> Option<()> {
    config_vpws_leaf(
        bgp,
        args,
        op,
        |svc, v| svc.remote_service_id = v.filter(|id| super::vpws::check_service_id(*id).is_ok()),
        true,
    )
}

/// `router bgp afi-safi evpn vpws <name> mtu <0..65535>` — the L2 MTU
/// signalled in the Type-1's Layer-2 Attributes EC (RFC 8214 §3.1);
/// 0 (or unset) disables the MTU check.
fn config_vpws_mtu(bgp: &mut Bgp, args: Args, op: ConfigOp) -> Option<()> {
    config_vpws_leaf(bgp, args, op, |svc, v| svc.mtu = v.map(|m| m as u16), true)
}

/// `router bgp afi-safi evpn vpws <name> vlan <1..4094>` — scope the AC to
/// one 802.1Q VID (RFC 8214 VLAN-based E-Line, End.DX2V). The shared leaf
/// body unbinds the old scoping and re-allocates the SID on a flip.
fn config_vpws_vlan(bgp: &mut Bgp, args: Args, op: ConfigOp) -> Option<()> {
    config_vpws_leaf(bgp, args, op, |svc, v| svc.vlan = v.map(|x| x as u16), true)
}

/// `router bgp afi-safi evpn vpws <name> vni <1..16777215>` — the VNI
/// advertised in the Type-1's label field under `encapsulation vxlan`
/// (RFC 8365 §6). Unset = the EVI.
fn config_vpws_vni(bgp: &mut Bgp, args: Args, op: ConfigOp) -> Option<()> {
    config_vpws_leaf(bgp, args, op, |svc, v| svc.vni = v, true)
}

/// `router bgp afi-safi evpn vpws <name> ethernet-segment <es-name>` — bind
/// the service's AC to a multihomed Ethernet Segment (RFC 8214 §5). The
/// segment supplies the ESI carried in this service's Type-1 and the
/// redundancy mode driving DF election; `vpws_resync_es` resolves the
/// reference and reconciles, so a name pointing at a segment that does not
/// exist (yet) simply leaves the service single-homed until it does.
fn config_vpws_ethernet_segment(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let afi_safi: AfiSafi = args.afi_safi()?;
    if afi_safi.afi != Afi::L2vpn || afi_safi.safi != Safi::Evpn {
        return None;
    }
    let name = args.string()?;
    let es_name = if op.is_set() {
        Some(args.string()?)
    } else {
        None
    };
    bgp.local_rib
        .evpn_vpws
        .services
        .entry(name)
        .or_default()
        .ethernet_segment = es_name;
    bgp.vpws_resync_es();
    Some(())
}

/// `router bgp afi-safi evpn vpws <name> interface <name>` — the
/// attachment circuit. Changing (or clearing) it unbinds the old AC's
/// cross-connect first.
fn config_vpws_interface(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let afi_safi: AfiSafi = args.afi_safi()?;
    if afi_safi.afi != Afi::L2vpn || afi_safi.safi != Safi::Evpn {
        return None;
    }
    let name = args.string()?;
    let interface = if op.is_set() {
        Some(args.string()?)
    } else {
        None
    };
    let svc = bgp
        .local_rib
        .evpn_vpws
        .services
        .entry(name.clone())
        .or_default();
    let old = std::mem::replace(&mut svc.interface, interface);
    let (vid, table) = svc.vid_table();
    let local_vni = svc.local_vni;
    let local_label = svc.local_label;
    if old != svc.interface
        && svc.remote.is_some()
        && let Some(old_ifname) = old
    {
        let local_sid = bgp.local_rib.evpn_vpws.sids.get(&name).map(|(a, _)| *a);
        let _ = bgp.ctx.rib.send(crate::rib::Message::XconnectDel {
            ifname: old_ifname,
            local_sid,
            local_vni,
            local_label,
            vid,
            table,
        });
    }
    bgp.vpws_reconcile(&name);
    // The AC is what infers the segment, so moving it can move the service
    // onto (or off) one — even though no `ethernet-segment` leaf changed.
    bgp.vpws_resync_es();
    Some(())
}

/// `router bgp afi-safi evpn segmentation <bool>` (RFC 9572 §8). When
/// enabled, the Multicast Flags Extended Community's segmentation-support
/// bit (bit 8) is attached to every originated Type-3 IMET route, telling
/// peers / Regional Border Routers that this PE supports BUM tunnel
/// segmentation. Toggling re-originates all IMET so the bit is added/removed.
fn config_segmentation(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let afi_safi: AfiSafi = args.afi_safi()?;
    if afi_safi.afi != Afi::L2vpn || afi_safi.safi != Safi::Evpn {
        return None;
    }
    let enabled = if op.is_set() { args.boolean()? } else { false };
    if bgp.segmentation == enabled {
        return Some(());
    }
    bgp.segmentation = enabled;
    reoriginate_all_imet(bgp);
    // Replay snooped memberships so existing flows gain/lose their selective
    // S-PMSI (Type-10) tunnel on the segmentation toggle.
    let memberships: Vec<(u32, IpAddr, Option<IpAddr>, IpAddr)> = bgp
        .local_smet
        .iter()
        .map(|((vni, group, source), vtep)| (*vni, *group, *source, *vtep))
        .collect();
    for (vni, group, source, vtep_local) in memberships {
        if enabled {
            bgp.evpn_originate_spmsi(vni, vtep_local, group, source);
        } else {
            bgp.evpn_withdraw_spmsi(vni, vtep_local, group, source);
        }
    }
    Some(())
}

// --- MUP controller config (router bgp mup-c) ---------------
//
// `router bgp mup-c { enable; controller-address;
// pfcp { node-id; listen-address; port }; srv6 { locator }; architecture }`
// (augmented in by zebra-bgp-mup-controller.yang, directly under the BGP
// instance — no `afi-safi` wrapper). Every callback mutates the staged
// `mup_c_config`, marking it dirty. The spawn / teardown / reconfigure of
// the controller task happens at CommitEnd in
// `Bgp::apply_mup_c_commit_diff` — these only stage config.

/// `… mup-c enable <bool>` — the controller master switch.
fn config_mup_c_enable(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let enabled = if op.is_set() { args.boolean()? } else { false };
    bgp.mup_c_config.enable = enabled;
    bgp.mup_c_dirty = true;
    Some(())
}

/// `… mup-c controller-address <ipv6>` — next-hop on originated ST routes.
fn config_mup_c_controller_address(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    bgp.mup_c_config.controller_address = if op.is_set() {
        Some(args.v6addr()?)
    } else {
        None
    };
    bgp.mup_c_dirty = true;
    Some(())
}

/// `… mup-c upf-address <ip>` — Core (N6) endpoint for ST2 routes when the
/// session carries no core-side GTP tunnel.
fn config_mup_c_upf_address(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    bgp.mup_c_config.upf_address = if op.is_set() {
        Some(args.addr()?)
    } else {
        None
    };
    bgp.mup_c_dirty = true;
    Some(())
}

/// `… mup-c upf-teid <u32>` — Core (N6) TEID paired with `upf-address` for ST2
/// routes when the session carries no core-side F-TEID.
fn config_mup_c_upf_teid(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    bgp.mup_c_config.upf_teid = if op.is_set() { Some(args.u32()?) } else { None };
    bgp.mup_c_dirty = true;
    Some(())
}

/// `… mup-c pfcp node-id <ip>` — our PFCP Node ID for responses.
fn config_mup_c_pfcp_node_id(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    bgp.mup_c_config.node_id = if op.is_set() {
        Some(args.addr()?)
    } else {
        None
    };
    bgp.mup_c_dirty = true;
    Some(())
}

/// `… mup-c pfcp listen-address <ip>` — PFCP bind address (default `::`).
fn config_mup_c_pfcp_listen_address(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    bgp.mup_c_config.listen_address = if op.is_set() {
        Some(args.addr()?)
    } else {
        None
    };
    bgp.mup_c_dirty = true;
    Some(())
}

/// `… mup-c pfcp port <0-65535>` — PFCP bind port (default 8805).
fn config_mup_c_pfcp_port(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    bgp.mup_c_config.port = if op.is_set() { Some(args.u16()?) } else { None };
    bgp.mup_c_dirty = true;
    Some(())
}

/// `… mup-c srv6 locator <name>` — locator SIDs are drawn from (route phase).
fn config_mup_c_srv6_locator(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    bgp.mup_c_config.locator = if op.is_set() {
        Some(args.string()?)
    } else {
        None
    };
    bgp.mup_c_dirty = true;
    Some(())
}

/// `… mup-c architecture <enum>` — mobile architecture (informational).
fn config_mup_c_architecture(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    bgp.mup_c_config.architecture = if op.is_set() {
        Some(args.string()?)
    } else {
        None
    };
    bgp.mup_c_dirty = true;
    Some(())
}

/// Re-originate every per-VNI Type-3 IMET route so a changed Assisted
/// Replication role / AR-IP is reflected in the PMSI Tunnel attribute and
/// next hop. `evpn_originate_imet` replaces the existing Originated path
/// in place (the prefix key is the local VTEP, which does not change) and
/// re-advertises to peers. No-op unless `advertise-all-vni` is on.
pub(super) fn reoriginate_all_imet(bgp: &mut Bgp) {
    if !bgp.advertise_all_vni {
        return;
    }
    // Under MPLS there is no VXLAN device to enumerate: the configured EVIs
    // are the local L2 services, and the router-id stands in for the VTEP
    // (it is the BGP next hop the transport LSP resolves on).
    let services: Vec<(u32, IpAddr)> = if bgp.evpn_encap.is_mpls() {
        let orig = bgp.evpn_local_source();
        bgp.evpn_evis.keys().map(|evi| (*evi, orig)).collect()
    } else {
        bgp.local_vxlans.iter().map(|(k, v)| (*k, *v)).collect()
    };
    for (vni, vtep_local) in services {
        bgp.evpn_originate_imet(vni, vtep_local);
    }
}

/// `router bgp afi-safi evpn assisted-replication role {none|replicator|leaf}`
/// (RFC 9574). Stored on `LocalRib.evpn_flood`; drives both IMET origination
/// (`evpn_originate_imet`) and the BUM flood-list reconcile.
fn config_assisted_replication_role(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let afi_safi: AfiSafi = args.afi_safi()?;
    if afi_safi.afi != Afi::L2vpn || afi_safi.safi != Safi::Evpn {
        return None;
    }
    let role = if op.is_set() {
        match args.string()?.as_str() {
            "replicator" => AssistedReplicationRole::Replicator,
            "leaf" => AssistedReplicationRole::Leaf,
            _ => AssistedReplicationRole::None,
        }
    } else {
        AssistedReplicationRole::None
    };
    if bgp.local_rib.evpn_flood.role == role {
        return Some(());
    }
    bgp.local_rib.evpn_flood.role = role;
    reoriginate_all_imet(bgp);
    bgp.evpn_reconcile_all_flood();
    Some(())
}

/// `router bgp afi-safi evpn assisted-replication replicator-ip <ip>` —
/// the AR-IP advertised in the Replicator-AR route's next hop (RFC 9574).
fn config_assisted_replication_ip(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let afi_safi: AfiSafi = args.afi_safi()?;
    if afi_safi.afi != Afi::L2vpn || afi_safi.safi != Safi::Evpn {
        return None;
    }
    let ip = if op.is_set() {
        Some(args.addr()?)
    } else {
        None
    };
    if bgp.local_rib.evpn_flood.ar_ip == ip {
        return Some(());
    }
    bgp.local_rib.evpn_flood.ar_ip = ip;
    reoriginate_all_imet(bgp);
    Some(())
}

/// `router bgp afi-safi evpn assisted-replication selective <bool>` (RFC
/// 9574). Toggles the L flag in our Replicator-AR route (selective mode);
/// re-originates the IMET so the flag change reaches peers.
fn config_assisted_replication_selective(
    bgp: &mut Bgp,
    mut args: Args,
    op: ConfigOp,
) -> Option<()> {
    let afi_safi: AfiSafi = args.afi_safi()?;
    if afi_safi.afi != Afi::L2vpn || afi_safi.safi != Safi::Evpn {
        return None;
    }
    let on = if op.is_set() { args.boolean()? } else { false };
    if bgp.local_rib.evpn_flood.selective == on {
        return Some(());
    }
    bgp.local_rib.evpn_flood.selective = on;
    reoriginate_all_imet(bgp);
    Some(())
}

/// `router bgp afi-safi evpn dup-addr-detection …`: apply one leaf to the
/// current settings. Deleting a leaf restores its default.
fn config_evpn_dad(
    bgp: &mut Bgp,
    mut args: Args,
    op: ConfigOp,
    apply: impl FnOnce(&mut super::evpn_dad::DadConfig, Option<&mut Args>) -> Option<()>,
) -> Option<()> {
    let afi_safi: AfiSafi = args.afi_safi()?;
    if afi_safi.afi != Afi::L2vpn || afi_safi.safi != Safi::Evpn {
        return None;
    }
    let mut config = bgp.local_rib.evpn_dad.config;
    apply(&mut config, op.is_set().then_some(&mut args))?;
    bgp.evpn_dad_configure(config);
    Some(())
}

/// `router bgp afi-safi evpn dup-addr-detection enabled <bool>`.
fn config_evpn_dad_enabled(bgp: &mut Bgp, args: Args, op: ConfigOp) -> Option<()> {
    config_evpn_dad(bgp, args, op, |config, args| {
        config.enabled = match args {
            Some(args) => args.boolean()?,
            None => true,
        };
        Some(())
    })
}

/// `router bgp afi-safi evpn dup-addr-detection max-moves <2-1000>`.
fn config_evpn_dad_max_moves(bgp: &mut Bgp, args: Args, op: ConfigOp) -> Option<()> {
    config_evpn_dad(bgp, args, op, |config, args| {
        config.max_moves = match args {
            Some(args) => args.u32()?,
            None => super::evpn_dad::DEFAULT_MAX_MOVES,
        };
        Some(())
    })
}

/// `router bgp afi-safi evpn dup-addr-detection time <2-1800>`.
fn config_evpn_dad_time(bgp: &mut Bgp, args: Args, op: ConfigOp) -> Option<()> {
    config_evpn_dad(bgp, args, op, |config, args| {
        config.time = match args {
            Some(args) => args.u32()?,
            None => super::evpn_dad::DEFAULT_TIME,
        };
        Some(())
    })
}

/// `router bgp afi-safi evpn dup-addr-detection freeze <permanent|30-3600>`.
fn config_evpn_dad_freeze(bgp: &mut Bgp, args: Args, op: ConfigOp) -> Option<()> {
    use super::evpn_dad::Freeze;
    config_evpn_dad(bgp, args, op, |config, args| {
        config.freeze = match args {
            Some(args) => match args.string()?.as_str() {
                "permanent" => Freeze::Permanent,
                secs => Freeze::For(secs.parse().ok()?),
            },
            None => Freeze::Off,
        };
        Some(())
    })
}

/// `router bgp afi-safi evpn pruned-flood-list broadcast-multicast <bool>`
/// (RFC 9574). Sets the BM flag in this node's own Type-3 IMET to ask peers
/// to prune it from the broadcast/multicast flood list.
fn config_pruned_flood_bm(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let afi_safi: AfiSafi = args.afi_safi()?;
    if afi_safi.afi != Afi::L2vpn || afi_safi.safi != Safi::Evpn {
        return None;
    }
    let on = if op.is_set() { args.boolean()? } else { false };
    if bgp.local_rib.evpn_flood.prune_bm == on {
        return Some(());
    }
    bgp.local_rib.evpn_flood.prune_bm = on;
    reoriginate_all_imet(bgp);
    Some(())
}

/// `router bgp afi-safi evpn pruned-flood-list unknown-unicast <bool>`
/// (RFC 9574). Sets the U flag in this node's own Type-3 IMET.
fn config_pruned_flood_unknown(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let afi_safi: AfiSafi = args.afi_safi()?;
    if afi_safi.afi != Afi::L2vpn || afi_safi.safi != Safi::Evpn {
        return None;
    }
    let on = if op.is_set() { args.boolean()? } else { false };
    if bgp.local_rib.evpn_flood.prune_unknown == on {
        return Some(());
    }
    bgp.local_rib.evpn_flood.prune_unknown = on;
    reoriginate_all_imet(bgp);
    Some(())
}

/// `router bgp afi-safi evpn bum-tunnel-type <ingress-replication|
/// sr-mpls-p2mp|srv6-p2mp>` — the inclusive BUM P-tunnel advertised in the
/// Type-3 IMET PMSI. The SR P2MP modes bind BUM delivery to an RFC 9524
/// replication tree (draft-ietf-bess-mvpn-evpn-sr-p2mp).
fn config_evpn_bum_tunnel_type(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let afi_safi: AfiSafi = args.afi_safi()?;
    if afi_safi.afi != Afi::L2vpn || afi_safi.safi != Safi::Evpn {
        return None;
    }
    let bum = if op.is_set() {
        match args.string()?.as_str() {
            "sr-mpls-p2mp" => EvpnBumTunnel::SrMplsP2mp,
            "srv6-p2mp" => EvpnBumTunnel::SrV6P2mp,
            _ => EvpnBumTunnel::IngressReplication,
        }
    } else {
        EvpnBumTunnel::IngressReplication
    };
    if bgp.local_rib.evpn_flood.bum_tunnel == bum {
        return Some(());
    }
    bgp.local_rib.evpn_flood.bum_tunnel = bum;
    reoriginate_all_imet(bgp);
    // The flood model is mode-dependent: SR P2MP suppresses the VXLAN
    // head-end FDB and programs a replication segment instead, so a mode
    // change must reconcile every VNI's dataplane (withdraw stale VXLAN IR
    // entries / emit or withdraw the ReplSeg).
    bgp.evpn_reconcile_all_flood();
    Some(())
}

// ---- redistribute -----------------------------------------------------
//
// Per-AFI redistribution sources (zebra-bgp-redistribute.yang). Each
// source is a presence container with modifier leaves; storage is a
// BTreeMap<(AfiSafi, Source), BgpRedistribute> on the Bgp instance.
// `Bgp::route_redist_add` originates what the RIB delivers through the
// row of each family (`Bgp::redist_apply`): its `metric` and `policy`.
// The families of one AFI share the RIB subscription of a source
// (`send_redist`).

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum BgpRedistSource {
    Kernel,
    Connected,
    Static,
    Isis,
    Ospf,
    Dhcp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum BgpRedistIsisLevel {
    L1,
    L2,
    L1InterArea,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum BgpRedistOspfMatch {
    Internal,
    External1,
    External2,
    NssaExternal1,
    NssaExternal2,
}

#[derive(Debug, Default, Clone)]
pub struct BgpRedistribute {
    /// The name `policy` binds; its definition comes from the policy
    /// task (`PolicyType::Redistribute`) into `policy_list`.
    pub policy: Option<String>,
    /// What `policy` resolved to. `None` while a bound name does not
    /// resolve, or before the policy task has answered: every route of
    /// the row is then denied, as under a neighbor's unresolved policy.
    pub policy_list: Option<crate::policy::PolicyList>,
    pub metric: Option<u32>,
    /// Populated only when source == Isis. Empty set means "no filter".
    pub isis_levels: std::collections::BTreeSet<BgpRedistIsisLevel>,
    /// Populated only when source == Ospf. Empty set means "no filter".
    pub ospf_match: std::collections::BTreeSet<BgpRedistOspfMatch>,
}

/// Only AFs BGP actually originates from are valid redistribute
/// targets. The YANG augment attaches the container to every
/// afi-safi list entry, so we filter at the callback. Returns `None`
/// for AFs we don't support — the callback in turn returns `None` and
/// libyang surfaces it as a commit failure.
fn redist_afi_valid(afi_safi: &bgp_packet::AfiSafi) -> bool {
    use bgp_packet::{Afi, Safi};
    matches!(
        (afi_safi.afi, afi_safi.safi),
        (Afi::Ip, Safi::Unicast)
            | (Afi::Ip6, Safi::Unicast)
            | (Afi::Ip, Safi::MplsLabel)
            | (Afi::Ip6, Safi::MplsLabel)
    )
}

/// Map the BGP-side `AfiSafi` (afi+safi) to the wire-side `RedistAfi`
/// (afi only — SAFI is irrelevant to RIB's per-AFI table choice).
fn wire_afi(afi_safi: &bgp_packet::AfiSafi) -> crate::rib::RedistAfi {
    use bgp_packet::Afi;
    match afi_safi.afi {
        Afi::Ip => crate::rib::RedistAfi::Ipv4,
        Afi::Ip6 => crate::rib::RedistAfi::Ipv6,
        // redist_afi_valid filters everything else above, so we never
        // reach this in practice. Default keeps the fn total.
        _ => crate::rib::RedistAfi::Ipv4,
    }
}

fn wire_rtype(src: BgpRedistSource) -> crate::rib::RibType {
    match src {
        BgpRedistSource::Kernel => crate::rib::RibType::Kernel,
        BgpRedistSource::Connected => crate::rib::RibType::Connected,
        BgpRedistSource::Static => crate::rib::RibType::Static,
        BgpRedistSource::Isis => crate::rib::RibType::Isis,
        BgpRedistSource::Ospf => crate::rib::RibType::Ospf,
        BgpRedistSource::Dhcp => crate::rib::RibType::Dhcp,
    }
}

/// Translate the BGP-side subtype filters (IS-IS levels, OSPF match
/// types) into the RIB-side `RibSubType` set. Non-(IS-IS|OSPF)
/// sources have no subtype dimension so always wildcard.
///
/// Caveat for `BgpRedistIsisLevel::L1InterArea`: our `RibSubType`
/// currently models L1 as a single bucket (`IsisLevel1` +
/// `IsisIntraArea`), so the explicit "L1 inter-area" distinction
/// from IOS-XR maps to the same set as plain `L1`. Refining the
/// `RibSubType` enum to separate L1 intra vs L1 inter-area is a
/// follow-up; for now `level 1` and `level 1-inter-area` yield
/// identical filter sets.
fn wire_subtypes(
    src: BgpRedistSource,
    entry: &BgpRedistribute,
) -> std::collections::BTreeSet<crate::rib::RibSubType> {
    use crate::rib::RibSubType;
    let mut out = std::collections::BTreeSet::new();
    match src {
        BgpRedistSource::Isis => {
            if entry.isis_levels.is_empty() {
                return out; // wildcard
            }
            for lvl in &entry.isis_levels {
                match lvl {
                    BgpRedistIsisLevel::L1 | BgpRedistIsisLevel::L1InterArea => {
                        out.insert(RibSubType::IsisLevel1);
                        out.insert(RibSubType::IsisIntraArea);
                    }
                    BgpRedistIsisLevel::L2 => {
                        out.insert(RibSubType::IsisLevel2);
                    }
                }
            }
        }
        BgpRedistSource::Ospf => {
            if entry.ospf_match.is_empty() {
                return out; // wildcard
            }
            for m in &entry.ospf_match {
                match m {
                    BgpRedistOspfMatch::Internal => {
                        out.insert(RibSubType::Default);
                        out.insert(RibSubType::OspfIa);
                    }
                    BgpRedistOspfMatch::External1 => {
                        out.insert(RibSubType::OspfExternal1);
                    }
                    BgpRedistOspfMatch::External2 => {
                        out.insert(RibSubType::OspfExternal2);
                    }
                    BgpRedistOspfMatch::NssaExternal1 => {
                        out.insert(RibSubType::OspfNssa1);
                    }
                    BgpRedistOspfMatch::NssaExternal2 => {
                        out.insert(RibSubType::OspfNssa2);
                    }
                }
            }
        }
        // Kernel / Connected / Static / Dhcp have no subtype dimension → always wildcard.
        _ => {}
    }
    out
}

/// Whether the `redistribute` row of `src` admits a route of
/// `subtype`: its IS-IS levels or OSPF route types, every route for a
/// row without them.
pub(super) fn redist_admits(
    src: BgpRedistSource,
    row: &BgpRedistribute,
    subtype: &crate::rib::RibSubType,
) -> bool {
    crate::rib::redist::subtype_matches(&wire_subtypes(src, row), subtype)
}

/// Bring the RIB subscription for `afi` and `src` in step with the rows.
/// What has been asked of the RIB is kept in `Bgp::redist_subscribed`:
/// the first row asks with `RedistAdd`, whatever made the row — its
/// container, or a leaf of it applied first.
///
/// The RIB knows one subscription per AFI and source, and the families
/// of the AFI share it: unicast and labeled unicast. It carries the union
/// of their rows' filters — every subtype if one row has no filter — and
/// goes only with the last row. Each family keeps out, at origination,
/// what its own row's filter does not admit (`Bgp::redist_origination`).
fn send_redist(bgp: &mut Bgp, afi: Afi, src: BgpRedistSource) {
    let subscribed = bgp.redist_subscribed.contains(&(afi, src));
    let rows: Vec<&BgpRedistribute> = REDIST_FAMILIES
        .iter()
        .filter(|fam| fam.afi == afi)
        .filter_map(|fam| bgp.redistribute.get(&(*fam, src)))
        .collect();
    let wire = wire_afi(&AfiSafi::new(afi, Safi::Unicast));
    let rtype = wire_rtype(src);
    let proto = "bgp".to_string();
    let msg = if rows.is_empty() {
        if !bgp.redist_subscribed.remove(&(afi, src)) {
            return;
        }
        crate::rib::Message::RedistDel {
            proto,
            afi: wire,
            rtype,
        }
    } else {
        let filters: Vec<_> = rows.iter().map(|row| wire_subtypes(src, row)).collect();
        let subtypes = if filters.iter().any(|f| f.is_empty()) {
            Default::default()
        } else {
            filters.into_iter().flatten().collect()
        };
        bgp.redist_subscribed.insert((afi, src));
        if subscribed {
            crate::rib::Message::RedistUpdate {
                proto,
                afi: wire,
                rtype,
                subtypes,
            }
        } else {
            crate::rib::Message::RedistAdd {
                proto,
                afi: wire,
                rtype,
                subtypes,
            }
        }
    };
    let _ = bgp.ctx.rib.send(msg);
}

fn bgp_redist_set_presence(
    bgp: &mut Bgp,
    mut args: Args,
    op: ConfigOp,
    src: BgpRedistSource,
) -> Option<()> {
    let afi_safi: bgp_packet::AfiSafi = args.afi_safi()?;
    if !redist_afi_valid(&afi_safi) {
        return None;
    }
    if op.is_set() {
        bgp.redistribute.entry((afi_safi, src)).or_default();
    } else if let Some(row) = bgp.redistribute.remove(&(afi_safi, src)) {
        policy_attach_msgs(
            &bgp.policy_tx,
            redist_policy_ident(afi_safi, src)?,
            policy::PolicyType::Redistribute,
            row.policy,
            None,
        );
    } else {
        return Some(());
    }
    // The routes the other family of the AFI has the RIB deliver are this
    // family's too: a row that comes takes them, a row that goes gives
    // them back — no RIB replay or withdrawal comes for a subscription
    // that stays.
    bgp.redist_resync_pending.insert((afi_safi, src));
    send_redist(bgp, afi_safi.afi, src);
    Some(())
}

/// `subtype_relevant = true` means the mutation may have changed the
/// wire-level subtype set (only the `isis level` and `ospf match`
/// callbacks today), triggering a RedistUpdate to RIB. Other modifier
/// leaves (policy, metric) are consumer-side overrides
/// and don't need to flip the RIB filter.
fn bgp_redist_with<F>(
    bgp: &mut Bgp,
    mut args: Args,
    op: ConfigOp,
    src: BgpRedistSource,
    subtype_relevant: bool,
    f: F,
) -> Option<()>
where
    F: FnOnce(&mut BgpRedistribute, &mut Args, ConfigOp) -> Option<()>,
{
    let afi_safi: bgp_packet::AfiSafi = args.afi_safi()?;
    if !redist_afi_valid(&afi_safi) {
        return None;
    }
    let entry = if op.is_set() {
        bgp.redistribute.entry((afi_safi, src)).or_default()
    } else {
        // The row went with its container; a leaf deleted after it must
        // not bring it back.
        let Some(entry) = bgp.redistribute.get_mut(&(afi_safi, src)) else {
            return Some(());
        };
        entry
    };
    f(entry, &mut args, op)?;
    if subtype_relevant {
        // The family's own filter changed: its routes are run again,
        // whatever the union of the filters does.
        bgp.redist_resync_pending.insert((afi_safi, src));
        send_redist(bgp, afi_safi.afi, src);
    }
    Some(())
}

/// The four families BGP redistributes into, in the order of
/// [`redist_policy_ident`].
const REDIST_FAMILIES: [AfiSafi; 4] = [
    AfiSafi {
        afi: Afi::Ip,
        safi: Safi::Unicast,
    },
    AfiSafi {
        afi: Afi::Ip6,
        safi: Safi::Unicast,
    },
    AfiSafi {
        afi: Afi::Ip,
        safi: Safi::MplsLabel,
    },
    AfiSafi {
        afi: Afi::Ip6,
        safi: Safi::MplsLabel,
    },
];

/// The sources, in the order of [`redist_policy_ident`].
const REDIST_SOURCES: [BgpRedistSource; 6] = [
    BgpRedistSource::Kernel,
    BgpRedistSource::Connected,
    BgpRedistSource::Static,
    BgpRedistSource::Isis,
    BgpRedistSource::Ospf,
    BgpRedistSource::Dhcp,
];

/// The policy watch `ident` of the `redistribute` row of `afi_safi` and
/// `src`: one per row, so that two rows bound to one name each hear of
/// it, and unbinding one leaves the other's watch.
pub(super) fn redist_policy_ident(afi_safi: AfiSafi, src: BgpRedistSource) -> Option<usize> {
    let fam = REDIST_FAMILIES.iter().position(|f| *f == afi_safi)?;
    let src = REDIST_SOURCES.iter().position(|s| *s == src)?;
    Some(fam * REDIST_SOURCES.len() + src)
}

/// Inverse of [`redist_policy_ident`].
pub(super) fn redist_policy_ident_decode(ident: usize) -> Option<(AfiSafi, BgpRedistSource)> {
    let fam = REDIST_FAMILIES.get(ident / REDIST_SOURCES.len())?;
    Some((*fam, REDIST_SOURCES[ident % REDIST_SOURCES.len()]))
}

/// `afi-safi <af> redistribute <source> policy <name>`: bind the
/// policy the routes of the row are run through before they are
/// originated. The name is registered with the policy task, whose
/// answer brings its definition and runs the routes of the row again
/// (`Bgp::process_policy_msg`); until then a new route of the row is
/// denied, and the ones already originated stay. Taking the name away
/// originates every route of the row as it comes, at the end of the
/// commit (`Bgp::redist_commit_end`).
fn bgp_redist_policy(
    bgp: &mut Bgp,
    mut args: Args,
    op: ConfigOp,
    src: BgpRedistSource,
) -> Option<()> {
    let afi_safi: AfiSafi = args.afi_safi()?;
    if !redist_afi_valid(&afi_safi) {
        return None;
    }
    let ident = redist_policy_ident(afi_safi, src)?;
    let new = if op.is_set() {
        Some(args.string()?)
    } else {
        None
    };
    let row = if op.is_set() {
        bgp.redistribute.entry((afi_safi, src)).or_default()
    } else {
        // The row went with its container: nothing is bound any more.
        let Some(row) = bgp.redistribute.get_mut(&(afi_safi, src)) else {
            return Some(());
        };
        row
    };
    if row.policy == new {
        return Some(());
    }
    let prior = std::mem::replace(&mut row.policy, new.clone());
    row.policy_list = None;
    policy_attach_msgs(
        &bgp.policy_tx,
        ident,
        policy::PolicyType::Redistribute,
        prior,
        new.clone(),
    );
    if new.is_none() {
        bgp.redist_resync_pending.insert((afi_safi, src));
    }
    Some(())
}

/// `afi-safi <af> redistribute <source> metric <n>`: the MED of the
/// routes of the row, in place of the RIB's cost. A change runs the
/// routes of the row again at the end of the commit.
fn bgp_redist_metric(
    bgp: &mut Bgp,
    mut args: Args,
    op: ConfigOp,
    src: BgpRedistSource,
) -> Option<()> {
    let afi_safi: AfiSafi = args.afi_safi()?;
    if !redist_afi_valid(&afi_safi) {
        return None;
    }
    let metric = if op.is_set() { Some(args.u32()?) } else { None };
    let row = if op.is_set() {
        bgp.redistribute.entry((afi_safi, src)).or_default()
    } else {
        let Some(row) = bgp.redistribute.get_mut(&(afi_safi, src)) else {
            return Some(());
        };
        row
    };
    if row.metric == metric {
        return Some(());
    }
    row.metric = metric;
    bgp.redist_resync_pending.insert((afi_safi, src));
    Some(())
}
fn bgp_set_isis_level(e: &mut BgpRedistribute, a: &mut Args, op: ConfigOp) -> Option<()> {
    let v = match a.string()?.as_str() {
        "level-1" => BgpRedistIsisLevel::L1,
        "level-2" => BgpRedistIsisLevel::L2,
        "level-1-inter-area" => BgpRedistIsisLevel::L1InterArea,
        _ => return None,
    };
    if op.is_set() {
        e.isis_levels.insert(v);
    } else {
        e.isis_levels.remove(&v);
    }
    Some(())
}
fn bgp_set_ospf_match(e: &mut BgpRedistribute, a: &mut Args, op: ConfigOp) -> Option<()> {
    let v = match a.string()?.as_str() {
        "internal" => BgpRedistOspfMatch::Internal,
        "external-1" => BgpRedistOspfMatch::External1,
        "external-2" => BgpRedistOspfMatch::External2,
        "nssa-external-1" => BgpRedistOspfMatch::NssaExternal1,
        "nssa-external-2" => BgpRedistOspfMatch::NssaExternal2,
        _ => return None,
    };
    if op.is_set() {
        e.ospf_match.insert(v);
    } else {
        e.ospf_match.remove(&v);
    }
    Some(())
}

// Per-source presence + modifier wrappers. Mirrors the IS-IS shape.
pub(super) fn config_redistribute_kernel(bgp: &mut Bgp, args: Args, op: ConfigOp) -> Option<()> {
    bgp_redist_set_presence(bgp, args, op, BgpRedistSource::Kernel)
}
pub(super) fn config_redistribute_kernel_policy(
    bgp: &mut Bgp,
    args: Args,
    op: ConfigOp,
) -> Option<()> {
    bgp_redist_policy(bgp, args, op, BgpRedistSource::Kernel)
}
pub(super) fn config_redistribute_kernel_metric(
    bgp: &mut Bgp,
    args: Args,
    op: ConfigOp,
) -> Option<()> {
    bgp_redist_metric(bgp, args, op, BgpRedistSource::Kernel)
}

pub(super) fn config_redistribute_dhcp(bgp: &mut Bgp, args: Args, op: ConfigOp) -> Option<()> {
    bgp_redist_set_presence(bgp, args, op, BgpRedistSource::Dhcp)
}
pub(super) fn config_redistribute_dhcp_policy(
    bgp: &mut Bgp,
    args: Args,
    op: ConfigOp,
) -> Option<()> {
    bgp_redist_policy(bgp, args, op, BgpRedistSource::Dhcp)
}
pub(super) fn config_redistribute_dhcp_metric(
    bgp: &mut Bgp,
    args: Args,
    op: ConfigOp,
) -> Option<()> {
    bgp_redist_metric(bgp, args, op, BgpRedistSource::Dhcp)
}

pub(super) fn config_redistribute_connected(bgp: &mut Bgp, args: Args, op: ConfigOp) -> Option<()> {
    bgp_redist_set_presence(bgp, args, op, BgpRedistSource::Connected)
}
pub(super) fn config_redistribute_connected_policy(
    bgp: &mut Bgp,
    args: Args,
    op: ConfigOp,
) -> Option<()> {
    bgp_redist_policy(bgp, args, op, BgpRedistSource::Connected)
}
pub(super) fn config_redistribute_connected_metric(
    bgp: &mut Bgp,
    args: Args,
    op: ConfigOp,
) -> Option<()> {
    bgp_redist_metric(bgp, args, op, BgpRedistSource::Connected)
}

pub(super) fn config_redistribute_static(bgp: &mut Bgp, args: Args, op: ConfigOp) -> Option<()> {
    bgp_redist_set_presence(bgp, args, op, BgpRedistSource::Static)
}
pub(super) fn config_redistribute_static_policy(
    bgp: &mut Bgp,
    args: Args,
    op: ConfigOp,
) -> Option<()> {
    bgp_redist_policy(bgp, args, op, BgpRedistSource::Static)
}
pub(super) fn config_redistribute_static_metric(
    bgp: &mut Bgp,
    args: Args,
    op: ConfigOp,
) -> Option<()> {
    bgp_redist_metric(bgp, args, op, BgpRedistSource::Static)
}

pub(super) fn config_redistribute_isis(bgp: &mut Bgp, args: Args, op: ConfigOp) -> Option<()> {
    bgp_redist_set_presence(bgp, args, op, BgpRedistSource::Isis)
}
pub(super) fn config_redistribute_isis_policy(
    bgp: &mut Bgp,
    args: Args,
    op: ConfigOp,
) -> Option<()> {
    bgp_redist_policy(bgp, args, op, BgpRedistSource::Isis)
}
pub(super) fn config_redistribute_isis_metric(
    bgp: &mut Bgp,
    args: Args,
    op: ConfigOp,
) -> Option<()> {
    bgp_redist_metric(bgp, args, op, BgpRedistSource::Isis)
}
// `level <N>` flips the wire-level subtype set (BGP-from-IS-IS level
// filter); pass `subtype_relevant: true` so the callback emits a
// `RedistUpdate` to RIB.
pub(super) fn config_redistribute_isis_level(
    bgp: &mut Bgp,
    args: Args,
    op: ConfigOp,
) -> Option<()> {
    bgp_redist_with(
        bgp,
        args,
        op,
        BgpRedistSource::Isis,
        true,
        bgp_set_isis_level,
    )
}

pub(super) fn config_redistribute_ospf(bgp: &mut Bgp, args: Args, op: ConfigOp) -> Option<()> {
    bgp_redist_set_presence(bgp, args, op, BgpRedistSource::Ospf)
}
pub(super) fn config_redistribute_ospf_policy(
    bgp: &mut Bgp,
    args: Args,
    op: ConfigOp,
) -> Option<()> {
    bgp_redist_policy(bgp, args, op, BgpRedistSource::Ospf)
}
pub(super) fn config_redistribute_ospf_metric(
    bgp: &mut Bgp,
    args: Args,
    op: ConfigOp,
) -> Option<()> {
    bgp_redist_metric(bgp, args, op, BgpRedistSource::Ospf)
}
// `match { type … }` flips the wire-level subtype set; set
// `subtype_relevant: true` so the callback emits a `RedistUpdate`.
pub(super) fn config_redistribute_ospf_match_type(
    bgp: &mut Bgp,
    args: Args,
    op: ConfigOp,
) -> Option<()> {
    bgp_redist_with(
        bgp,
        args,
        op,
        BgpRedistSource::Ospf,
        true,
        bgp_set_ospf_match,
    )
}

/// Families `table-map` accepts today. The YANG augment attaches the
/// leaf to every afi-safi list entry, so filter at the callback —
/// returning `None` surfaces as a commit failure. v4 + v6 unicast;
/// the labeled / VPN / EVPN families install through their own paths
/// and have no table-map hook.
fn table_map_afi_valid(afi_safi: &AfiSafi) -> bool {
    matches!(
        (afi_safi.afi, afi_safi.safi),
        (Afi::Ip, Safi::Unicast) | (Afi::Ip6, Safi::Unicast)
    )
}

/// `ident` slot a table-map binding uses on the policy watch
/// registry: there's no peer behind it, so the AFI/SAFI itself is
/// encoded. The codec already spans v6 for the follow-up.
pub(super) fn table_map_ident(afi_safi: &AfiSafi) -> Option<usize> {
    match (afi_safi.afi, afi_safi.safi) {
        (Afi::Ip, Safi::Unicast) => Some(0),
        (Afi::Ip6, Safi::Unicast) => Some(1),
        _ => None,
    }
}

pub(super) fn table_map_ident_decode(ident: usize) -> Option<AfiSafi> {
    match ident {
        0 => Some(AfiSafi::new(Afi::Ip, Safi::Unicast)),
        1 => Some(AfiSafi::new(Afi::Ip6, Safi::Unicast)),
        _ => None,
    }
}

/// Low bits of a per-neighbor policy `ident` carry the AFI/SAFI the
/// binding belongs to; the high bits carry the peer index. The policy
/// watch registry treats `ident` as an opaque token and echoes it back
/// on resolve, so [`process_policy_msg`](super::Bgp::process_policy_msg)
/// recovers both halves. Tag `0` means the legacy peer-wide binding
/// (top-level `policy {in,out}` / neighbor-group inheritance), which has
/// no family of its own. A real family's code is `(afi << 8) | safi`,
/// always ≥ 257, so it never collides with the legacy tag.
const POLICY_AFI_BITS: u32 = 24;
const POLICY_AFI_MASK: usize = (1 << POLICY_AFI_BITS) - 1;

fn policy_afi_code(afi_safi: AfiSafi) -> usize {
    ((u16::from(afi_safi.afi) as usize) << 8) | (u8::from(afi_safi.safi) as usize)
}

/// Encode `(peer_idx, family)` into a policy-watch `ident`. `family ==
/// None` ⇒ the legacy peer-wide slot.
pub(super) fn peer_policy_ident(peer_idx: usize, afi_safi: Option<AfiSafi>) -> usize {
    debug_assert!(peer_idx < (1 << (usize::BITS - POLICY_AFI_BITS)));
    (peer_idx << POLICY_AFI_BITS) | afi_safi.map(policy_afi_code).unwrap_or(0)
}

/// Inverse of [`peer_policy_ident`]. Returns the peer index and the
/// family the binding targets (`None` ⇒ the legacy peer-wide slot).
pub(super) fn peer_policy_ident_decode(ident: usize) -> (usize, Option<AfiSafi>) {
    let code = ident & POLICY_AFI_MASK;
    let peer_idx = ident >> POLICY_AFI_BITS;
    let afi_safi = if code == 0 {
        None
    } else {
        Some(AfiSafi::new(
            Afi::from((code >> 8) as u16),
            Safi::from((code & 0xff) as u8),
        ))
    };
    (peer_idx, afi_safi)
}

/// `set/delete router bgp suppress-fib-pending <bool>`.
///
/// Turning it OFF must flush the pending set and advertise everything in
/// it. Otherwise those prefixes stay suppressed forever by a feature
/// that is no longer enabled — invisible, because "not advertised" looks
/// like nothing at all from the outside.
fn config_suppress_fib_pending(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let value = op.is_set() && args.boolean()?;
    if bgp.local_rib.suppress_fib_pending == value {
        return Some(());
    }
    bgp.local_rib.suppress_fib_pending = value;
    if !value {
        let held: Vec<ipnet::IpNet> = bgp.local_rib.fib_pending.keys().copied().collect();
        bgp.local_rib.fib_pending.clear();
        for prefix in held {
            bgp.fib_pending_release(prefix);
        }
    }
    Some(())
}

/// Push the instance-level graceful-restart state onto every peer and
/// bounce the sessions that need to renegotiate.
///
/// GR is advertised in the OPEN (RFC 4724 §3), so a change only reaches
/// an Established session by reconnecting it. That is disruptive, which
/// is exactly why it is diff-gated: re-applying an unchanged value must
/// not bounce anything.
///
/// `graceful-restart-disable` outranks `enabled`, so the two leaves can
/// arrive in either order and the result is the same.
fn graceful_restart_resync(bgp: &mut Bgp) {
    let resolved = bgp.gr_global_resolved();

    let mut stops: Vec<usize> = Vec::new();
    for (_, peer) in bgp.peers.iter_mut_all() {
        if peer.config.gr_global == resolved {
            continue;
        }
        peer.config.gr_global = resolved;
        // An Idle peer carries the new capability in its first OPEN, so
        // only a session that has already negotiated needs restarting —
        // the same rule `sweep_members` applies to the inheritable
        // session knobs.
        if !matches!(peer.state, super::peer::State::Idle) {
            stops.push(peer.ident);
        }
    }
    for ident in stops {
        bgp.stop_peer(ident);
    }
}

/// `set/delete router bgp graceful-restart enabled <bool>`.
fn config_gr_enabled(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    bgp.graceful_restart.enabled = op.is_set() && args.boolean()?;
    graceful_restart_resync(bgp);
    Some(())
}

/// `set/delete router bgp graceful-restart restart-time <secs>`.
///
/// Delete restores the default rather than 0: a Restart Time of zero
/// tells the peer to flush our routes immediately, which is the opposite
/// of what removing a tuning knob should mean.
fn config_gr_restart_time(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    bgp.graceful_restart.restart_time = if op.is_set() { Some(args.u32()?) } else { None };
    graceful_restart_resync(bgp);
    Some(())
}

/// `set/delete router bgp graceful-restart preserve-fw-state <bool>`.
fn config_gr_preserve_fw_state(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    bgp.graceful_restart.preserve_fw_state = op.is_set() && args.boolean()?;
    graceful_restart_resync(bgp);
    Some(())
}

/// `set/delete router bgp graceful-restart disable <bool>` — hard off,
/// outranking `enabled`.
fn config_gr_disable(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    bgp.graceful_restart_disable = op.is_set() && args.boolean()?;
    graceful_restart_resync(bgp);
    Some(())
}

/// `set/delete router bgp long-lived-graceful-restart stale-time <secs>`.
fn config_gr_llgr_stale_time(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    bgp.graceful_restart.llgr_stale_time = if op.is_set() { Some(args.u32()?) } else { None };
    graceful_restart_resync(bgp);
    Some(())
}

#[cfg(test)]
#[path = "tests/evpn_default_encap.rs"]
mod evpn_default_encap_tests;

#[cfg(test)]
#[path = "tests/med_config_review.rs"]
mod med_config_review_tests;

/// `set/delete router bgp bestpath always-compare-med <bool>`
/// (zebra-bgp-bestpath.yang).
fn config_bestpath_always_compare_med(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let always_compare = op.is_set() && args.boolean()?;
    bestpath_med_apply(
        bgp,
        super::route::MedPolicy {
            always_compare,
            ..bgp.bestpath_med
        },
    );
    Some(())
}

/// `set/delete router bgp bestpath med missing-as-worst <bool>`
/// (zebra-bgp-bestpath.yang).
fn config_bestpath_med_missing_as_worst(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let missing_as_worst = op.is_set() && args.boolean()?;
    bestpath_med_apply(
        bgp,
        super::route::MedPolicy {
            missing_as_worst,
            ..bgp.bestpath_med
        },
    );
    Some(())
}

/// Record and install a new MED policy, then re-run best-path selection
/// for every learned route so the new rule takes effect now rather than
/// at each prefix's next change. A no-op when nothing changed.
fn bestpath_med_apply(bgp: &mut Bgp, policy: super::route::MedPolicy) {
    if bgp.bestpath_med == policy {
        return;
    }
    bgp.bestpath_med = policy;
    policy.install();
    bgp.bestpath_recompute_all();
}

/// The table for a unicast family's multipath policy, or `None` for a
/// family that has no multipath (VPN / EVPN / flowspec resolve their own
/// transport and install through other paths).
fn multipath_cfg_mut(bgp: &mut Bgp, afi_safi: AfiSafi) -> Option<&mut super::route::MultipathCfg> {
    use bgp_packet::{Afi, Safi};
    match (afi_safi.afi, afi_safi.safi) {
        (Afi::Ip, Safi::Unicast) => Some(&mut bgp.shard.v4.2),
        (Afi::Ip6, Safi::Unicast) => Some(&mut bgp.shard.v6.2),
        _ => None,
    }
}

/// `set/delete router bgp afi-safi <af> maximum-paths <n>`.
///
/// Delete restores 1 (best path only), which is exactly today's
/// behaviour, so removing the statement cannot leave a stale ECMP set
/// installed.
fn config_maximum_paths(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let afi_safi: AfiSafi = args.afi_safi()?;
    let value = if op.is_set() { args.u32()?.max(1) } else { 1 };
    let cfg = multipath_cfg_mut(bgp, afi_safi)?;
    if cfg.max_paths == value {
        return Some(());
    }
    cfg.max_paths = value;
    // Both directions need it: raising discovers legs never selected,
    // lowering withdraws legs that no longer fit.
    bgp.multipath_resync(afi_safi);
    Some(())
}

/// `set/delete router bgp afi-safi <af> maximum-paths-ibgp <n>` —
/// FRR's `maximum-paths ibgp`, a distinct cap for iBGP-learned sets.
///
/// Delete restores inheritance from `maximum-paths` rather than 1:
/// the leaf's absence means "one knob for both peer types", not "no
/// iBGP multipath".
fn config_maximum_paths_ibgp(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let afi_safi: AfiSafi = args.afi_safi()?;
    let value = if op.is_set() {
        Some(args.u32()?.max(1))
    } else {
        None
    };
    let cfg = multipath_cfg_mut(bgp, afi_safi)?;
    if cfg.max_paths_ibgp == value {
        return Some(());
    }
    cfg.max_paths_ibgp = value;
    bgp.multipath_resync(afi_safi);
    Some(())
}

/// `set/delete router bgp afi-safi <af> bestpath as-path
/// multipath-relax <bool>`.
fn config_multipath_relax(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let afi_safi: AfiSafi = args.afi_safi()?;
    let value = op.is_set() && args.boolean()?;
    let cfg = multipath_cfg_mut(bgp, afi_safi)?;
    if cfg.relax == value {
        return Some(());
    }
    cfg.relax = value;
    bgp.multipath_resync(afi_safi);
    Some(())
}

/// `router bgp afi-safi <af> table-map <policy>`
/// (zebra-bgp-table-map.yang). Stores the binding on
/// `local_rib.table_map`, (un)registers the policy watch via
/// [`policy_attach_msgs`], and reconciles the FIB. Set defers the
/// resync to the `PolicyRx` reply — always sent for
/// `PolicyType::TableMap`, even when the name doesn't resolve — so
/// the FIB flips exactly once, on the definitive answer. Delete
/// resyncs immediately (nothing will reply).
pub(super) fn config_table_map(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let afi_safi: AfiSafi = args.afi_safi()?;
    if !table_map_afi_valid(&afi_safi) {
        return None;
    }
    let ident = table_map_ident(&afi_safi)?;
    if op.is_set() {
        let new = args.string()?;
        let tm = bgp.local_rib.table_map.entry(afi_safi).or_default();
        let prior = tm.name.replace(new.clone());
        policy_attach_msgs(
            &bgp.policy_tx,
            ident,
            policy::PolicyType::TableMap,
            prior,
            Some(new),
        );
    } else {
        let Some(tm) = bgp.local_rib.table_map.remove(&afi_safi) else {
            return Some(());
        };
        policy_attach_msgs(
            &bgp.policy_tx,
            ident,
            policy::PolicyType::TableMap,
            tm.name,
            None,
        );
        bgp.table_map_resync(afi_safi);
    }
    Some(())
}

/// A neighbor's `afi-safi <name> maximum-prefix` leaf.
fn config_maximum_prefix(
    bgp: &mut Bgp,
    mut args: Args,
    op: ConfigOp,
    set: super::max_prefix::LeafSetter,
) -> Option<()> {
    let addr = args.addr()?;
    let afi_safi: AfiSafi = args.afi_safi()?;
    let peer = bgp.peers.get_mut(&addr)?;
    super::max_prefix::stage_leaf(&mut peer.config, afi_safi, op, &mut args, set)?;
    super::max_prefix::refresh(&bgp.neighbor_groups, peer);
    Some(())
}

super::max_prefix::max_prefix_callbacks! { config_maximum_prefix:
    config_maximum_prefix_limit => set_limit,
    config_maximum_prefix_warning_threshold => set_warning_threshold,
    config_maximum_prefix_warning_only => set_warning_only,
    config_maximum_prefix_force => set_force,
    config_maximum_prefix_restart => set_restart,
}

/// `set/delete router bgp neighbor <addr> afi-safi <name> add-path
/// <mode>`.
///
/// The pure setter records the verbatim statement and the effective
/// value; re-resolving afterwards matters for the delete case, where the
/// effective mode must fall back to a referenced neighbor-group's
/// opinion instead of vanishing.
///
/// ADD-PATH is a capability, sent once in the OPEN (RFC 7911 §4), so a
/// session whose OPEN is out cannot adopt a changed mode without
/// renegotiating: it is bounced, as the group's `add-path` and the family
/// set already do. A statement that leaves the effective mode as it was,
/// or one made before the OPEN is built, does not bounce.
fn config_add_path(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let addr = args.addr()?;
    let afi_safi: AfiSafi = args.afi_safi()?;
    let (ident, bounce) = {
        let peer = bgp.peers.get_mut(&addr)?;
        let before = peer.config.effective_add_path();
        super::afi_knob::set_add_path(&mut peer.config, afi_safi, op, &mut args)?;
        super::neighbor_group::apply_resolved_add_path(
            &bgp.neighbor_groups,
            &mut peer.config,
            afi_safi,
        );
        let changed = before != peer.config.effective_add_path();
        (peer.ident, changed && peer.open_sent())
    };
    if bounce {
        bgp.stop_peer(ident);
    }
    Some(())
}

/// `set/delete router bgp neighbor <addr> afi-safi <name>
/// graceful-restart enabled <bool>` (RFC 4724). `enabled` is a boolean
/// leaf, so honor the value — `enabled false` must NOT enable GR, which
/// the old `op.is_set()`-only check got wrong. On enable, store the
/// default Restart Time in seconds ([`GR_RESTART_TIME_DEFAULT`]); the
/// old code stored a bare `1`, which the OPEN advertised verbatim, so
/// the peer's helper flushed retained routes after ~1 s and graceful
/// restart provided no forwarding continuity (review finding #15).
///
/// Graceful Restart is a capability, sent once in the OPEN, so a session
/// whose OPEN is out is bounced when the statement changes what the next
/// OPEN would carry ([`config_peer_restart_knob`]).
fn config_restart(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let addr = args.addr()?;
    let afi_safi: AfiSafi = args.afi_safi()?;
    config_peer_restart_knob(bgp, addr, |config| {
        super::afi_knob::set_graceful_restart(config, afi_safi, op, &mut args)
    })
}

/// Apply one per-family graceful-restart statement of a neighbor (`set`)
/// and bounce its session when that changed what its OPEN is built from.
///
/// The Graceful Restart and Long-Lived Graceful Restart capabilities are
/// sent once in the OPEN (RFC 4724 §3, RFC 9494 §3), so a session whose
/// OPEN is out cannot adopt the change without renegotiating; it used to
/// keep the old capability until the next reset. A statement that leaves
/// the settings as they were, or one made before the OPEN is built, does
/// not bounce. The instance-level statements bounce through
/// [`graceful_restart_resync`].
fn config_peer_restart_knob(
    bgp: &mut Bgp,
    addr: IpAddr,
    set: impl FnOnce(&mut super::peer::PeerConfig) -> Option<()>,
) -> Option<()> {
    let (ident, bounce) = {
        let peer = bgp.peers.get_mut(&addr)?;
        let before = peer.config.effective_graceful_restart();
        set(&mut peer.config)?;
        let changed = before != peer.config.effective_graceful_restart();
        (peer.ident, changed && peer.open_sent())
    };
    if bounce {
        bgp.stop_peer(ident);
    }
    Some(())
}

/// `set/delete router bgp neighbor <addr> afi-safi <name> encapsulation-type
/// <srv6|srv6-relax>`. Records the per-neighbor, per-AFI/SAFI SRv6
/// encapsulation mode on the peer's [`PeerSubConfig`]. The YANG `when`
/// guard restricts the leaf to `afi-safi ipv6`, so in practice `afi_safi`
/// is always IPv6 unicast here. The mode is enforced on the advertise /
/// accept paths — see [`AfiSafiEncapType`].
fn config_encapsulation_type(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let addr = args.addr()?;
    let afi_safi: AfiSafi = args.afi_safi()?;
    let peer = bgp.peers.get_mut(&addr)?;
    super::afi_knob::set_encapsulation_type(&mut peer.config, afi_safi, op, &mut args)
}

/// `set/delete router bgp neighbor <addr> afi-safi evpn
/// default-encapsulation <vxlan|mpls>`. The session's reader takes it when
/// the session starts, and a route already read as MPLS has lost the low
/// bits of its VNI, so a change of the effective value resets the session.
/// Without this statement the neighbor-group's applies.
fn config_default_encapsulation(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    use super::peer::EvpnDefaultEncap;
    let addr = args.addr()?;
    let afi_safi: AfiSafi = args.afi_safi()?;
    let encap = if op.is_set() {
        Some(EvpnDefaultEncap::parse(&args.string()?)?)
    } else {
        None
    };
    let (ident, bounce) = {
        let peer = bgp.peers.get_mut(&addr)?;
        let sub = peer.config.sub.entry(afi_safi).or_default();
        sub.default_encapsulation = encap;
        let bounce = super::neighbor_group::refresh_evpn_default_encap(&bgp.neighbor_groups, peer);
        (peer.ident, bounce)
    };
    if bounce {
        bgp.stop_peer(ident);
    }
    Some(())
}

/// `set/delete router bgp neighbor <addr> afi-safi <name> next-hop-self
/// <true|false>`. Records the per-neighbor, per-AFI/SAFI next-hop-self
/// flag on the peer's [`PeerSubConfig`]. Honored on the Labeled-Unicast
/// advertise paths ([`route_update_labelv4`](super::route::route_update_labelv4)
/// / `…v6`) and on the VPNv4 advertise path
/// ([`route_update_ipv4`](super::route::route_update_ipv4)): an Inter-AS
/// Option C ASBR sets it on the iBGP-LU session to its PE so re-advertised
/// eBGP-LU routes carry the ASBR as next-hop; an Option B ASBR sets it on
/// the iBGP-VPNv4 session for the same reason (the re-advertised route also
/// gets a fresh local label + swap ILM).
fn config_next_hop_self(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let addr = args.addr()?;
    let afi_safi: AfiSafi = args.afi_safi()?;
    let peer = bgp.peers.get_mut(&addr)?;

    // Record the verbatim statement, then resolve through the
    // neighbor-group precedence — a Delete falls back to the group's
    // per-family opinion (or the off default).
    super::afi_knob::set_next_hop_self_explicit(&mut peer.config, afi_safi, op, &mut args)?;
    let value =
        super::neighbor_group::resolve_next_hop_self(&bgp.neighbor_groups, &peer.config, afi_safi);
    let slot = peer.config.sub.entry(afi_safi).or_default();
    let changed = slot.next_hop_self != value;
    slot.next_hop_self = value;
    if changed {
        queue_vpnv6_knob_resync(bgp, addr, afi_safi);
    }
    Some(())
}

/// A `vpnv6 next-hop-self` / `next-hop-unchanged` change on a live peer
/// must reach the wire at commit end. The unicast / VPNv4 / EVPN knobs get
/// there through the update-group signature (`regroup_stale_peers` moves
/// the peer and re-syncs it), but VPNv6 has no update groups, so queue the
/// peer for the same commit-end re-sync directly; `route_soft_out_peer`
/// walks VPNv6 (review follow-up on #8: with another peer keeping transit
/// enabled the transit flag does not flip, so the reconcile alone
/// re-advertised nothing and the changed peer kept a stale next-hop/label).
fn queue_vpnv6_knob_resync(bgp: &mut Bgp, addr: IpAddr, afi_safi: AfiSafi) {
    if afi_safi != AfiSafi::new(Afi::Ip6, Safi::MplsVpn) {
        return;
    }
    if let Some(peer) = bgp.peers.get(&addr)
        && peer.state.is_established()
    {
        bgp.regroup_resync.insert(peer.ident);
    }
}

fn config_next_hop_unchanged(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let addr = args.addr()?;
    let afi_safi: AfiSafi = args.afi_safi()?;
    let peer = bgp.peers.get_mut(&addr)?;
    let before = peer.next_hop_unchanged(afi_safi.afi, afi_safi.safi);
    super::afi_knob::set_next_hop_unchanged(&mut peer.config, afi_safi, op, &mut args)?;
    if peer.next_hop_unchanged(afi_safi.afi, afi_safi.safi) != before {
        queue_vpnv6_knob_resync(bgp, addr, afi_safi);
    }
    Some(())
}

fn config_llgr(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let addr = args.addr()?;
    let afi_safi: AfiSafi = args.afi_safi()?;
    config_peer_restart_knob(bgp, addr, |config| {
        super::afi_knob::set_llgr(config, afi_safi, op, &mut args)
    })
}

fn config_llgr_restart_time(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let addr = args.addr()?;
    let afi_safi: AfiSafi = args.afi_safi()?;
    config_peer_restart_knob(bgp, addr, |config| {
        super::afi_knob::set_llgr_restart_time(config, afi_safi, op, &mut args)
    })
}

fn config_local_identifier(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let addr = if let Some(addr) = args.v4addr() {
        IpAddr::V4(addr)
    } else {
        let addr = args.v6addr()?;
        IpAddr::V6(addr)
    };
    let identifier = if op == ConfigOp::Set {
        Some(args.v4addr()?)
    } else {
        // Delete reverts the peer to the instance identifier instead
        // of keeping the per-peer override forever.
        None
    };
    if let Some(peer) = bgp.peers.get_mut(&addr) {
        peer.local_identifier = identifier;
        peer.start();
    }
    Some(())
}

/// `neighbor X enabled <bool>`: administrative shutdown. `false` ends the
/// session (the same teardown `clear bgp ... hard` uses) and holds the peer
/// in Idle, neither dialing nor accepting; `true`, or deleting the
/// statement, lets it start again. A statement that changes nothing does
/// nothing, so re-applying `enabled true` never bounces a session.
fn config_peer_enabled(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let addr = args.addr()?;
    let shutdown = if op.is_set() { !args.boolean()? } else { false };

    if let Some(peer) = bgp.peers.get_mut(&addr) {
        if peer.config.shutdown == shutdown {
            return Some(());
        }
        peer.config.shutdown = shutdown;
        if shutdown {
            // Not `active` any more, so the `start` that re-enables it arms
            // the idle-hold timer again; and no timer left to fire meanwhile.
            peer.active = false;
            peer.timer.idle_hold_timer = None;
            tracing::info!(peer = %addr, "bgp: neighbor administratively shut down");
            let _ = bgp.tx.try_send(super::inst::Message::Event(
                peer.ident,
                super::peer::Event::Stop,
            ));
        } else {
            tracing::info!(peer = %addr, "bgp: neighbor administratively enabled");
            peer.start();
        }
    }

    Some(())
}

fn config_transport_passive(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let addr = args.addr()?;
    // Per-neighbor `transport passive-mode` is a boolean leaf: Set
    // carries the value, Delete forgets the statement.
    let passive = if op.is_set() {
        Some(args.boolean()?)
    } else {
        None
    };

    if let Some(peer) = bgp.peers.get_mut(&addr) {
        // Record the verbatim statement, then resolve through the
        // neighbor-group precedence: the explicit statement wins, a
        // Delete falls back to the group's opinion (or the off
        // default).
        peer.config.knobs_explicit.passive = passive;
        let want =
            super::neighbor_group::resolve_knob(&bgp.neighbor_groups, &peer.config, |k| k.passive)
                .unwrap_or(false);
        apply_passive(peer, want);
    }

    Some(())
}

/// Write a resolved `passive` value onto the peer, preserving the
/// per-neighbor ritual. Never bounces (returns `false`): a passive
/// flip changes only which side dials, applied live by re-running the
/// timer reconciler. Shared by the per-neighbor callback and the
/// neighbor-group sweep.
///
/// Dynamic (listen-range) members are ALWAYS passive — they only exist
/// because an inbound connection matched a range and must never dial
/// back out (see `try_dynamic_accept`, which forces it at
/// materialization). The resolved opinion is clamped to `true` for such
/// peers regardless of the group's value.
///
/// Make the flag effective now, not at the next idle-hold tick. A
/// started peer parked in Idle has an idle-hold timer armed toward its
/// first dial (commonly because `remote-as` in the same commit fired
/// `start()` a moment before this leaf): re-running the timer
/// reconciler flips it straight to Active — listening, never dialing.
/// Without this, an inbound connection landing in that ≤5s Idle window
/// is dropped by `handle_peer_connection` (Idle refuses connections)
/// and the remote parks on its 120s connect-retry timer.
pub(super) fn apply_passive(peer: &mut Peer, want: bool) -> bool {
    // Dynamic listen-range peers are passive-only, no matter the group.
    let want = want || matches!(peer.origin, super::peer_key::PeerOrigin::Dynamic { .. });
    peer.config.transport.passive = want;
    if peer.config.transport.passive
        && peer.active
        && matches!(peer.state, super::peer::State::Idle)
    {
        timer::update_timers(peer);
    }
    false
}

/// `router bgp neighbor <addr> update-source <addr|ifname>`, and the
/// IETF spelling `transport local-address`: the same statement.
fn config_transport_local_address(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let peer_addr = if let Some(addr) = args.v4addr() {
        IpAddr::V4(addr)
    } else {
        let addr = args.v6addr()?;
        IpAddr::V6(addr)
    };

    let ident = {
        let peer = bgp.peers.get_mut(&peer_addr)?;

        // Record the verbatim statement, then resolve through the
        // neighbor-group precedence — a Delete falls back to the
        // group's source (or none).
        if op == ConfigOp::Set {
            let source = UpdateSource::parse(&args.string()?);
            // Address family of a source address must match the peer;
            // an invalid statement is refused outright (not recorded).
            // An interface gives the peer its own family's address.
            if let UpdateSource::Addr(addr) = &source
                && addr.is_ipv4() != peer_addr.is_ipv4()
            {
                return None;
            }
            peer.config.knobs_explicit.update_source = Some(source);
        } else {
            peer.config.knobs_explicit.update_source = None;
        }
        let want = super::neighbor_group::resolve_knob(&bgp.neighbor_groups, &peer.config, |k| {
            k.update_source.clone()
        });
        apply_update_source(peer, want.as_ref());
        peer.ident
    };

    // An interface name is only a name so far: find what it gives.
    update_source_resolve(bgp, ident);

    // IOS-XR semantics: an async BFD session inherits the neighbor's
    // update-source as its local address (see `bfd_apply`, which reads
    // `transport.update_source`). Reconcile here so changing or clearing
    // update-source on a peer that already has BFD enabled rebuilds the
    // session with the new local address instead of leaving it stale at
    // the wildcard (0.0.0.0 / ::) until the next `/bfd/*` leaf change.
    // Order-independent, mirroring the `/bfd/*` callbacks; a no-op when
    // BFD isn't enabled, since `bfd_apply` diffs against the recorded
    // session key.
    bfd_apply(bgp, peer_addr)
}

/// Write a resolved `update-source` statement onto the peer. The
/// connect path reads it at dial time, so no bounce — parity with the
/// per-neighbor callback, which has never bounced on a source change.
///
/// An address lands in `transport.update_source` as it is. An
/// interface name lands in `transport.update_source_if` and leaves the
/// address empty — the neighbor is pending — until the caller runs
/// [`update_source_resolve`], which needs the instance's interface
/// table and so cannot run here, under the peer borrow. A name that is
/// already in force keeps the address it resolved to.
///
/// A statement that does not apply to this member gives it no source,
/// with a warning: a group serves IPv4 and IPv6 members alike, so a v4
/// address is not for a v6 member, nor an interface for a member
/// reached over a link-local address
/// ([`Peer::update_source_interface_applies`]). No source, not the one
/// it had: the source an earlier statement gave is not what the
/// configuration says now.
///
/// Returns `true` when what is stored changed — the caller owes
/// [`update_source_resolve`] and a `bfd_apply` reconcile.
pub(super) fn apply_update_source(peer: &mut Peer, want: Option<&UpdateSource>) -> bool {
    let (addr, ifname) = match want {
        None => (None, None),
        Some(UpdateSource::Addr(source)) => {
            if source.is_ipv4() == peer.address.is_ipv4() {
                (Some(*source), None)
            } else {
                tracing::warn!(
                    peer = %peer.display_name(),
                    source = %source,
                    "bgp: update-source address family does not match the peer; not applied to this member",
                );
                (None, None)
            }
        }
        Some(UpdateSource::Interface(name)) => {
            if peer.update_source_interface_applies() {
                // The address stays for an unchanged name; a new name
                // has given none yet.
                let transport = &peer.config.transport;
                let addr = (transport.update_source_if.as_deref() == Some(name.as_str()))
                    .then_some(transport.update_source)
                    .flatten();
                (addr, Some(name.clone()))
            } else {
                tracing::warn!(
                    peer = %peer.display_name(),
                    interface = %name,
                    "bgp: update-source by interface does not apply to a link-local neighbor; not applied to this member",
                );
                (None, None)
            }
        }
    };
    let transport = &mut peer.config.transport;
    if transport.update_source == addr && transport.update_source_if == ifname {
        return false;
    }
    transport.update_source = addr;
    transport.update_source_if = ifname;
    true
}

/// Find the address an `update-source <interface>` gives one neighbor
/// now, and store it as the neighbor's source. Nothing to do for a
/// neighbor with the address form or no statement.
///
/// To be run whenever what [`super::update_source::resolve`] reads may
/// have changed: the statement (the config callbacks and the
/// neighbor-group sweep, after [`apply_update_source`]), the interface
/// table or an interface's addresses (the `RibRx` link and address
/// events, through [`update_source_resolve_all`]).
///
/// A neighbor that was held for want of an address (`fsm_start` parks
/// it in Active) is sent `Event::Start`, so it dials the moment the
/// interface gives one; a session that is up is left alone
/// ([`super::update_source::adopt`]).
///
/// Returns `true` when the source changed; the caller owes a
/// `bfd_apply` reconcile then (the BFD session is keyed by it).
pub(super) fn update_source_resolve(bgp: &mut Bgp, ident: usize) -> bool {
    use super::update_source::Adopted;
    let Some((ifname, address)) = bgp.peers.get_by_idx(ident).and_then(|peer| {
        let ifname = peer.config.transport.update_source_if.clone()?;
        Some((ifname, peer.address))
    }) else {
        return false;
    };
    // By the name of a link that exists now: `link_index_by_name` alone
    // also answers for a deleted or renamed link, with an ifindex that
    // another link may hold since.
    let want = bgp
        .live_link_index(&ifname)
        .and_then(|ifindex| super::update_source::resolve(&bgp.interface_addrs, ifindex, address));
    let Some(peer) = bgp.peers.get_mut_by_idx(ident) else {
        return false;
    };
    match super::update_source::adopt(peer, want) {
        Adopted::Unchanged => false,
        Adopted::Changed { start } => {
            if start {
                let _ = bgp.tx.try_send(Message::Event(ident, Event::Start));
            }
            true
        }
    }
}

/// [`update_source_resolve`] for every neighbor, and a BFD reconcile
/// for each one whose source moved. For the events that change what an
/// interface gives — a link or an address coming or going — and for
/// the end of a commit, which catches a statement that reached a
/// neighbor by a path that did not resolve it.
pub(super) fn update_source_resolve_all(bgp: &mut Bgp) {
    for ident in bgp.peers.idents() {
        if update_source_resolve(bgp, ident) {
            let _ = bfd_apply_ident(bgp, ident);
        }
    }
}

/// `[no] router bgp neighbor <addr> ttl-security` — enable GTSM (RFC
/// 5082) for a directly-connected peer. The node is a presence container, so
/// presence (Set) turns it on and Delete turns it off; no value is
/// read. The socket options themselves are installed when the TCP
/// session is set up (`fsm_connected`), so a change to an already
/// running session is bounced with `Event::Stop` — the same teardown
/// `clear bgp ... hard` uses — to force a reconnect under the new TTL
/// policy. A peer still Idle is left to pick the option up on its first
/// connect.
fn config_ttl_security(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let addr = args.addr()?;
    let (ident, bounce) = {
        let peer = bgp.peers.get_mut(&addr)?;
        // Record the verbatim statement, then resolve through the
        // neighbor-group precedence: the explicit statement wins, a
        // Delete falls back to the group's opinion (or the off
        // default).
        peer.config.knobs_explicit.ttl_security = op.is_set().then_some(true);
        let want = super::neighbor_group::resolve_knob(&bgp.neighbor_groups, &peer.config, |k| {
            k.ttl_security
        })
        .unwrap_or(false);
        (peer.ident, apply_ttl_security(peer, want))
    };
    if bounce {
        bgp.stop_peer(ident);
    }
    Some(())
}

/// Write a resolved `ttl-security` value onto the peer, preserving the
/// per-neighbor ritual: the ebgp-multihop mutual-exclusion guard, the
/// no-change diff-gate, `start()` for a dormant peer, and the
/// bounce-if-live decision (returned to the caller, which owns the
/// `Event::Stop` send — only an established / in-progress session
/// needs the explicit bounce; bouncing an Idle peer here could race
/// the idle-hold timer `start()` just armed and strand it). Shared by
/// the per-neighbor callback and the neighbor-group sweep.
///
/// GTSM pins the TTL to 255 and filters the received TTL, while
/// ebgp-multihop permits a decremented TTL — refusing to enable GTSM
/// on a peer that already has ebgp-multihop keeps the existing
/// setting; the operator must remove ebgp-multihop first.
pub(super) fn apply_ttl_security(peer: &mut Peer, want: bool) -> bool {
    if want && peer.config.transport.ebgp_multihop.is_some() {
        tracing::warn!(
            peer = %peer.display_name(),
            "bgp: ttl-security and ebgp-multihop are mutually exclusive; ignoring ttl-security (remove ebgp-multihop on this neighbor first)",
        );
        return false;
    }
    if peer.config.transport.ttl_security == want {
        // No actual change — don't disturb a live session.
        return false;
    }
    peer.config.transport.ttl_security = want;
    peer.start();
    !matches!(peer.state, super::peer::State::Idle)
}

/// `[no] router bgp neighbor <addr> ebgp-multihop <1-255>` — raise the
/// egress TTL for an eBGP session so a peer up to N hops away is
/// reachable (RFC 4271 operational practice). The value is resolved
/// into the session TTL by [`super::peer::Peer::session_ttl`] (ignored
/// for iBGP) and applied at connect / `fsm_connected`. Mutually
/// exclusive with ttl-security: setting it on a GTSM peer is refused
/// with a warning. A change to a live session is bounced (`Event::Stop`,
/// like `clear bgp ... hard`) so the new TTL takes effect on reconnect;
/// an Idle peer picks it up on its first connect.
fn config_ebgp_multihop(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let addr = args.addr()?;
    // On delete the value (if echoed in the path) is irrelevant — clear
    // unconditionally. On set, read the 1..255 hop count.
    let want = if op.is_set() { Some(args.u8()?) } else { None };
    let (ident, bounce) = {
        let peer = bgp.peers.get_mut(&addr)?;
        // Record the verbatim statement, then resolve through the
        // neighbor-group precedence: the explicit statement wins, a
        // Delete falls back to the group's opinion (or off — `None`).
        peer.config.knobs_explicit.ebgp_multihop = want;
        let want = super::neighbor_group::resolve_knob(&bgp.neighbor_groups, &peer.config, |k| {
            k.ebgp_multihop
        });
        (peer.ident, apply_ebgp_multihop(peer, want))
    };
    if bounce {
        bgp.stop_peer(ident);
    }
    Some(())
}

/// Write a resolved `ebgp-multihop` value onto the peer, preserving the
/// per-neighbor ritual: the ttl-security mutual-exclusion guard, the
/// no-change diff-gate, `start()` for a dormant peer, and the
/// bounce-if-live decision (returned to the caller, which owns the
/// `Event::Stop` send — only an established / in-progress session needs
/// the explicit bounce; bouncing an Idle peer here could race the
/// idle-hold timer `start()` just armed and strand it). Shared by the
/// per-neighbor callback and the neighbor-group sweep.
///
/// Mutually exclusive with ttl-security (GTSM pins the TTL to 255 while
/// ebgp-multihop permits a decremented TTL): refusing to raise the TTL
/// on a peer that already has GTSM keeps the existing setting; the
/// operator must remove ttl-security first.
pub(super) fn apply_ebgp_multihop(peer: &mut Peer, want: Option<u8>) -> bool {
    if want.is_some() && peer.config.transport.ttl_security {
        tracing::warn!(
            peer = %peer.display_name(),
            "bgp: ebgp-multihop and ttl-security are mutually exclusive; ignoring ebgp-multihop (remove ttl-security on this neighbor first)",
        );
        return false;
    }
    if peer.config.transport.ebgp_multihop == want {
        return false;
    }
    peer.config.transport.ebgp_multihop = want;
    peer.start();
    !matches!(peer.state, super::peer::State::Idle)
}

/// `[no] router bgp neighbor <addr> tcp-mss <1-65535>` — cap the TCP
/// Maximum Segment Size for this neighbor's connection. Stored on the
/// peer (read at connect time by `peer_connect` for the active socket)
/// and reconciled onto the shared listener via
/// [`apply_tcp_mss_refresh_all`] so passively-accepted connections
/// inherit the clamp. Both apply before the TCP handshake — see
/// [`super::mss`].
///
/// Unlike ttl-security / ebgp-multihop, a change does **not** bounce a
/// live session: matching FRR, the new MSS takes effect on the next
/// connect, so `show bgp neighbor` may report a configured value that
/// differs from the synced one until the operator resets the session
/// (`clear bgp <peer>`). `peer.start()` covers the first-config case
/// (a freshly created, still-Idle peer begins connecting).
fn config_tcp_mss(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let addr = args.addr()?;
    let changed = {
        let peer = bgp.peers.get_mut(&addr)?;
        // Record the verbatim statement, then resolve through the
        // neighbor-group precedence — a Delete falls back to the
        // group's clamp (or none).
        peer.config.knobs_explicit.tcp_mss = if op.is_set() { Some(args.u16()?) } else { None };
        let want =
            super::neighbor_group::resolve_knob(&bgp.neighbor_groups, &peer.config, |k| k.tcp_mss);
        apply_tcp_mss(peer, want)
    };
    if changed {
        apply_tcp_mss_refresh_all(bgp);
    }
    Some(())
}

/// Write a resolved `tcp-mss` onto the peer, preserving the
/// per-neighbor ritual: the no-change diff-gate and `start()` for a
/// dormant peer. Never bounces — the clamp is read at connect time;
/// the operator clears the session for immediate effect. Returns
/// `true` when the value changed, in which case the caller owes one
/// [`apply_tcp_mss_refresh_all`] so the shared listener re-derives
/// its per-AF minimum.
pub(super) fn apply_tcp_mss(peer: &mut Peer, want: Option<u16>) -> bool {
    if peer.config.transport.tcp_mss == want {
        // No actual change — leave the live session and listener alone.
        return false;
    }
    peer.config.transport.tcp_mss = want;
    peer.start();
    true
}

/// Reconcile the shared BGP listener's TCP MSS. A listening socket
/// carries a single `TCP_MAXSEG` that every passively-accepted child
/// inherits on its SYN-ACK, so — like FRR's `bgp_tcp_mss_set` — install
/// the **minimum** configured `tcp-mss` across this address family's
/// peers; `0` clears it back to the kernel (path-MTU) default when no
/// peer of that family sets one. The active connect path applies each
/// peer's own value precisely in `peer_connect`, so only the passive
/// path needs this shared approximation. Safe to call repeatedly; silent
/// when a listener fd is not bound yet — `listen()` re-runs it once the
/// bind completes.
pub(super) fn apply_tcp_mss_refresh_all(bgp: &mut Bgp) {
    let mut min_v4: Option<u16> = None;
    let mut min_v6: Option<u16> = None;
    // Every peer regardless of key variant: an interface-keyed
    // (unnumbered) peer's configured `tcp-mss` must fold into the
    // listener-wide minimum like any other. The session family comes
    // from `peer.address` (a v6 link-local for unnumbered peers).
    for ident in bgp.peers.idents() {
        let Some(peer) = bgp.peers.get_by_idx(ident) else {
            continue;
        };
        let Some(mss) = peer.config.transport.tcp_mss else {
            continue;
        };
        let slot = if peer.address.is_ipv4() {
            &mut min_v4
        } else {
            &mut min_v6
        };
        *slot = Some(slot.map_or(mss, |cur| cur.min(mss)));
    }
    for (fd, min) in [(bgp.listen_fd_v4, min_v4), (bgp.listen_fd_v6, min_v6)] {
        let Some(fd) = fd else { continue };
        // 0 resets the user MSS to the kernel default.
        let value = min.unwrap_or(0);
        if let Err(e) = super::mss::set_tcp_mss(fd, value) {
            if value == 0 && super::mss::is_reset_unsupported(&e) {
                // Older kernels (Ubuntu 16.04's 4.4) reject TCP_MAXSEG = 0
                // instead of treating it as "clear the clamp". No peer
                // configures `tcp-mss`, so there is nothing to clamp and
                // the listener simply keeps the MSS it has (the kernel
                // default, unless a clamp was applied earlier in this
                // daemon's life). Say so once, not on every reconcile.
                if !MSS_RESET_UNSUPPORTED_LOGGED.swap(true, std::sync::atomic::Ordering::Relaxed) {
                    tracing::info!(
                        error = %e,
                        "bgp: kernel rejects resetting TCP MSS to default; \
                         BGP listener keeps its current MSS",
                    );
                }
                continue;
            }
            tracing::warn!(
                error = %e,
                mss = value,
                "bgp: failed to set TCP MSS on BGP listener",
            );
        }
    }
}

/// Set once the listener reconciler has learned that this kernel rejects
/// `TCP_MAXSEG = 0`, so the notice is logged a single time rather than on
/// every config change that re-derives the listener MSS.
static MSS_RESET_UNSUPPORTED_LOGGED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// `[no] router bgp neighbor <addr> port <1-65535>` — TCP destination
/// port used when this router actively dials the neighbor; deleting the
/// leaf returns to the IANA default 179 ([`BGP_PORT`]). The value is
/// read by `peer_start_connection` when the connect task is spawned.
/// Inbound connections are matched by source address only, so the
/// local listener is unaffected (that side moves with the
/// instance-level `router bgp port`). Like FRR (`PEER_FLAG_PORT` is a
/// `peer_change_reset` flag), a change on a live session bounces it
/// (`Event::Stop`, the `clear bgp ... hard` teardown) so the session
/// re-establishes on the new port immediately; an Idle peer just picks
/// the port up on its first connect.
fn config_peer_port(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let addr = args.addr()?;
    // On delete the echoed value (if any) is irrelevant — back to 179.
    let want = if op.is_set() { Some(args.u16()?) } else { None };
    let (ident, bounce) = {
        let peer = bgp.peers.get_mut(&addr)?;
        // Record the verbatim statement, then resolve through the
        // neighbor-group precedence: the explicit statement wins, a
        // Delete falls back to the group's opinion (or the 179
        // default — `None`).
        peer.config.knobs_explicit.port = want;
        let want =
            super::neighbor_group::resolve_knob(&bgp.neighbor_groups, &peer.config, |k| k.port);
        (peer.ident, apply_port(peer, want))
    };
    if bounce {
        bgp.stop_peer(ident);
    }
    Some(())
}

/// Write a resolved `port` onto the peer, preserving the per-neighbor
/// ritual: the no-change diff-gate, `start()` for a dormant peer, and
/// the bounce-if-live decision (returned to the caller, which owns the
/// `Event::Stop` send — only an established / in-progress session needs
/// the explicit bounce; bouncing an Idle peer here could race the
/// idle-hold timer `start()` just armed and strand it). Shared by the
/// per-neighbor callback and the neighbor-group sweep.
pub(super) fn apply_port(peer: &mut Peer, want: Option<u16>) -> bool {
    if peer.config.transport.port == want {
        // No actual change — don't disturb a live session.
        return false;
    }
    peer.config.transport.port = want;
    peer.start();
    !matches!(peer.state, super::peer::State::Idle)
}

/// `[no] router bgp port <0-65535>` — TCP port the BGP listener binds;
/// 0 disables listening entirely and deleting the leaf returns to the
/// IANA default 179 ([`BGP_PORT`]). The bind itself is async while
/// config callbacks are sync, so the callback only records the value
/// and queues [`super::inst::Message::Relisten`]; the event loop then
/// closes the current listeners and reopens them on the new port (or
/// leaves them closed for 0) in [`Bgp::relisten`]. Established
/// sessions are not touched — only the server socket cycles. FRR
/// exposes this as the `-p/--bgp_port` startup option only; here it
/// is runtime-changeable.
fn config_global_port(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let want = if op.is_set() { args.u16()? } else { BGP_PORT };
    if bgp.port == want {
        // No actual change — don't cycle a healthy listener.
        return Some(());
    }
    bgp.port = want;
    let _ = bgp.tx.try_send(super::inst::Message::Relisten);
    Some(())
}

/// `[no] router bgp neighbor <addr> disable-connected-check` — exempt a
/// single-hop eBGP neighbor from the directly-connected-network check, so
/// a session toward a non-connected address (typically a loopback one L2
/// hop away) is dialed while the egress TTL stays at 1. No-op for iBGP and
/// for multihop / GTSM sessions (the check never applies there). The flag
/// is consulted by [`super::peer::Peer::connected_check_ok`] at
/// connect-initiation time. Like the sibling TTL knobs, a change on a live
/// session bounces it (`Event::Stop`, as `clear bgp ... hard` does): on
/// enable a peer held by the check reconnects on the next start; on
/// disable an established but non-connected session is reset (FRR's
/// `peer_change_reset`). An Idle peer just picks it up on its first connect.
fn config_disable_connected_check(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let addr = args.addr()?;
    let (ident, bounce) = {
        let peer = bgp.peers.get_mut(&addr)?;
        // Record the verbatim statement (a presence flag: presence
        // means "on"), then resolve through the neighbor-group
        // precedence: the explicit statement wins, a Delete falls back
        // to the group's opinion (or the off default).
        peer.config.knobs_explicit.disable_connected_check = op.is_set().then_some(true);
        let want = super::neighbor_group::resolve_knob(&bgp.neighbor_groups, &peer.config, |k| {
            k.disable_connected_check
        })
        .unwrap_or(false);
        (peer.ident, apply_disable_connected_check(peer, want))
    };
    if bounce {
        bgp.stop_peer(ident);
    }
    Some(())
}

/// Write a resolved `disable-connected-check` value onto the peer,
/// preserving the per-neighbor ritual: the no-change diff-gate,
/// `start()` for a dormant peer, and the bounce-if-live decision
/// (returned to the caller, which owns the `Event::Stop` send — only an
/// established / in-progress session needs the explicit bounce;
/// bouncing an Idle peer here could race the idle-hold timer `start()`
/// just armed and strand it. A held (Active) peer is bounced too, so it
/// leaves Active and re-dials on the next idle-hold rather than waiting
/// out the connect-retry backstop). Shared by the per-neighbor callback
/// and the neighbor-group sweep.
pub(super) fn apply_disable_connected_check(peer: &mut Peer, want: bool) -> bool {
    if peer.config.transport.disable_connected_check == want {
        // No actual change — don't disturb a live session.
        return false;
    }
    peer.config.transport.disable_connected_check = want;
    peer.start();
    !matches!(peer.state, super::peer::State::Idle)
}

/// `[no] router bgp neighbor <addr> ip-transparent` (presence container,
/// FRR 10.4) — set IP_TRANSPARENT / IPV6_TRANSPARENT on this
/// neighbor's TCP socket so the session can use a local address the
/// host does not own (the address itself comes from `update-source`;
/// the two are used together). Consumed at connect time by
/// `peer_connect` (before bind, gated on update-source — FRR's
/// both-flags gate) and reconciled onto the shared listeners by
/// [`apply_ip_transparent_refresh_all`] so a TPROXY-steered passive
/// session to a non-local address can be answered. Like the sibling
/// TTL knobs, a change on a live session bounces it (`Event::Stop`,
/// FRR `peer_change_reset`): the option must be on the socket before
/// bind()/connect(), so only a reconnect can apply it. An Idle peer
/// picks it up on its first connect.
fn config_ip_transparent(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let addr = args.addr()?;
    let (ident, bounce) = {
        let peer = bgp.peers.get_mut(&addr)?;
        // Record the verbatim statement (a presence flag: presence
        // means "on"), then resolve through the neighbor-group
        // precedence: the explicit statement wins, a Delete falls back
        // to the group's opinion (or the off default).
        peer.config.knobs_explicit.ip_transparent = op.is_set().then_some(true);
        let want = super::neighbor_group::resolve_knob(&bgp.neighbor_groups, &peer.config, |k| {
            k.ip_transparent
        })
        .unwrap_or(false);
        (peer.ident, apply_ip_transparent(peer, want))
    };
    // Reconcile the listeners unconditionally — cheap, idempotent, and
    // immune to the diff-gate (the per-AF union may change even when
    // this peer's resolved value did not, e.g. a redundant statement
    // after a group flip).
    apply_ip_transparent_refresh_all(bgp);
    if bounce {
        bgp.stop_peer(ident);
    }
    Some(())
}

/// Write a resolved `ip-transparent` value onto the peer, preserving
/// the per-neighbor ritual: the no-change diff-gate, `start()` for a
/// dormant peer, and the bounce-if-live decision (returned to the
/// caller, which owns the `Event::Stop` send — only an established /
/// in-progress session needs the explicit bounce; bouncing an Idle peer
/// here could race the idle-hold timer `start()` just armed and strand
/// it). Shared by the per-neighbor callback and the neighbor-group
/// sweep.
pub(super) fn apply_ip_transparent(peer: &mut Peer, want: bool) -> bool {
    if peer.config.transport.ip_transparent == want {
        // No actual change — don't disturb a live session.
        return false;
    }
    peer.config.transport.ip_transparent = want;
    peer.start();
    !matches!(peer.state, super::peer::State::Idle)
}

/// Reconcile IP_TRANSPARENT / IPV6_TRANSPARENT on the shared BGP
/// listeners: set while any neighbor of the address family resolves
/// `ip-transparent` on, cleared when none does. A listening socket
/// carries one flag for all peers, so this is the per-AF union — the
/// option is inert for ordinary inbound connections, it only also
/// permits TPROXY-steered connections destined to non-local addresses
/// to be accepted and answered. A neighbor-group opinion counts toward
/// both families: a dynamic (listen-range) member inherits it and must
/// find the flag on the listener *before* its SYN arrives — i.e.
/// before any member peer exists. Safe to call repeatedly; silent when
/// a listener fd is not bound yet — `listen()` re-runs it once the
/// bind completes.
pub(super) fn apply_ip_transparent_refresh_all(bgp: &mut Bgp) {
    let mut want_v4 = false;
    let mut want_v6 = false;
    for (_, peer) in bgp.peers.iter_all() {
        if peer.config.transport.ip_transparent {
            if peer.address.is_ipv4() {
                want_v4 = true;
            } else {
                want_v6 = true;
            }
        }
    }
    if bgp
        .neighbor_groups
        .values()
        .any(|g| g.knobs.ip_transparent == Some(true))
    {
        want_v4 = true;
        want_v6 = true;
    }
    for (fd, is_v4, want) in [
        (bgp.listen_fd_v4, true, want_v4),
        (bgp.listen_fd_v6, false, want_v6),
    ] {
        let Some(fd) = fd else { continue };
        if let Err(e) = super::transparent::set_ip_transparent(fd, is_v4, want) {
            tracing::warn!(
                error = %e,
                want,
                "bgp: failed to set IP_TRANSPARENT on BGP listener (CAP_NET_ADMIN required)",
            );
        }
    }
}

fn config_peer_tcp_md5_password(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let addr = if let Some(addr) = args.v4addr() {
        IpAddr::V4(addr)
    } else {
        let addr = args.v6addr()?;
        IpAddr::V6(addr)
    };

    // Record the verbatim statement on the peer if it exists, then
    // resolve through the neighbor-group precedence — a Delete falls
    // back to the group's password (or none). The peer may not be in
    // the map yet if the per-leaf callbacks fire in deeper-first
    // order (`/password` before `/neighbor`); in that case we just
    // skip the record — the peer will be created momentarily and a
    // follow-up `apply_md5_refresh_all` will catch up. The earlier
    // `?` short-circuit also skipped the listener install, which is
    // the actual bug that left passive peers unauthenticated.
    let explicit = if op == ConfigOp::Set {
        Some(args.string()?)
    } else {
        None
    };
    let mut bounce_ident = None;
    if let Some(peer) = bgp.peers.get_mut(&addr) {
        peer.config.knobs_explicit.password = explicit;
        let want = super::neighbor_group::resolve_knob(&bgp.neighbor_groups, &peer.config, |k| {
            k.password.clone()
        });
        // A password change resets the session (FRR's `peer_change_reset`):
        // the listener / connect-socket key only takes effect on a fresh
        // connection, so a session authenticated under the old key would
        // otherwise survive a new, removed, or mismatched password until
        // the hold timer eventually expires. Bounce a live session with
        // `Event::Stop` (the `clear … hard` teardown); an Idle peer picks
        // the new key up on its first connect.
        if apply_md5_password(peer, want) && !matches!(peer.state, super::peer::State::Idle) {
            bounce_ident = Some(peer.ident);
        }
    }

    // Reconcile the listener state for this peer regardless of
    // whether the field-store branch fired. The reconciler reads from
    // peer.config.transport.md5_password, so callers later in the
    // commit can still get the install when the peer materializes
    // (we run apply_md5_refresh_all from config_peer too).
    apply_md5_refresh_for(bgp, addr);

    if let Some(ident) = bounce_ident {
        bgp.stop_peer(ident);
    }

    Some(())
}

/// Write a resolved TCP MD5 password onto the peer. The active
/// connect path reads it at dial time and the listener key is owned
/// by [`apply_md5_refresh_for`]. Returns `true` when the stored value
/// changed — the caller owes a listener re-key for this peer's address
/// and, for a live session, a reset (`Event::Stop`) so the new key
/// takes effect on the next connection (the per-neighbor callback and
/// the group inherit sweep both honour this).
pub(super) fn apply_md5_password(peer: &mut Peer, want: Option<String>) -> bool {
    if peer.config.transport.md5_password == want {
        return false;
    }
    peer.config.transport.md5_password = want;
    true
}

/// Adopt an inherited TCP-AO config onto a peer. An explicit
/// per-neighbor `tcp-ao` always wins: `resolve_knob` has already
/// preferred the peer's own statement, so `want` is what should be in
/// effect. Returns whether anything changed, so the caller can
/// re-run the listener sweep and bounce a live session.
pub(super) fn apply_ao_config(peer: &mut Peer, want: Option<super::auth::AoConfig>) -> bool {
    if peer.config.transport.ao_config == want {
        return false;
    }
    peer.config.transport.ao_config = want;
    true
}

/// Reconcile the listener TCP MD5 key for a single peer. Reads
/// `peer.config.transport.md5_password` and installs (or removes,
/// with an empty key) on the appropriate listening socket. Silent
/// when there is no listener fd yet — `apply_md5_refresh_all` from
/// `listen()` will fill in once the bind completes.
pub(super) fn apply_md5_refresh_for(bgp: &mut Bgp, addr: IpAddr) {
    match bgp.peers.get(&addr).map(|p| p.ident) {
        Some(ident) => apply_md5_refresh_for_ident(bgp, ident),
        // Peer absent (defensive delete path): clear any stale listener
        // key for this address with an empty key.
        None => md5_set_on_listener(bgp, addr, &[]),
    }
}

/// Reconcile the listener TCP MD5 key for one peer by its stable
/// ident. Reads the source address from `peer.address`, so an
/// interface-keyed (unnumbered) peer is serviced too — its link-local
/// is not a map key, so an addr re-lookup would silently drop it. A
/// dormant peer (unspecified address, no session yet) is skipped:
/// there is no source address to key the listener on.
pub(super) fn apply_md5_refresh_for_ident(bgp: &mut Bgp, ident: usize) {
    let Some(peer) = bgp.peers.get_by_idx(ident) else {
        return;
    };
    let addr = peer.address;
    if addr.is_unspecified() {
        return;
    }
    let password_bytes: Vec<u8> = peer
        .config
        .transport
        .md5_password
        .as_ref()
        .map(|s| s.as_bytes().to_vec())
        .unwrap_or_default();
    md5_set_on_listener(bgp, addr, &password_bytes);
}

/// Install (or, with an empty key, remove) the listener TCP MD5 entry
/// for `addr` on the address-family-matching listening socket. Silent
/// when there is no listener fd yet — the post-bind reconciler in
/// `listen()` fills it in.
fn md5_set_on_listener(bgp: &Bgp, addr: IpAddr, password_bytes: &[u8]) {
    let listen_fd = match addr {
        IpAddr::V4(_) => bgp.listen_fd_v4,
        IpAddr::V6(_) => bgp.listen_fd_v6,
    };
    let Some(fd) = listen_fd else {
        // Listener not bound yet. The startup reconciler in `listen()`
        // will install the key once the fd is captured.
        return;
    };

    match super::auth::set_tcp_md5_key(fd, addr, password_bytes) {
        Ok(()) => {
            if !password_bytes.is_empty() {
                tracing::debug!(
                    peer = %addr,
                    keylen = password_bytes.len(),
                    "bgp: TCP MD5 installed on listener for peer",
                );
            }
        }
        Err(e) => {
            // Removing a key that was never on this socket is a no-op,
            // not a failure: the kernel answers ENOENT. It happens for
            // every password-less peer when the post-(re)bind sweep
            // (`listen()` / `relisten()`) reconciles a fresh listener,
            // so only a failed install — or a failed removal of a key
            // that could really be present — deserves the warning.
            if super::auth::md5_nothing_to_remove(password_bytes, &e) {
                return;
            }
            tracing::warn!(
                peer = %addr,
                error = %e,
                "TCP MD5 setsockopt on listener failed; incoming SYNs from this peer will be dropped"
            );
        }
    }
}

/// Iterate every peer with an MD5 password configured and install its
/// key on the matching listener fd. Mirrors `apply_ao_refresh_all`.
/// Safe to call repeatedly — `setsockopt(TCP_MD5SIG)` is idempotent
/// for the same (addr, key) tuple.
pub(super) fn apply_md5_refresh_all(bgp: &mut Bgp) {
    for ident in bgp.peers.idents() {
        apply_md5_refresh_for_ident(bgp, ident);
    }
}

fn config_peer_tcp_md5_encoding(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let addr = if let Some(addr) = args.v4addr() {
        IpAddr::V4(addr)
    } else {
        let addr = args.v6addr()?;
        IpAddr::V6(addr)
    };

    let peer = bgp.peers.get_mut(&addr)?;

    if op == ConfigOp::Set {
        let encoding = args.string()?;
        peer.config.transport.md5_encoding = match encoding.as_str() {
            "clear" => PasswordEncoding::Clear,
            "encrypted" => PasswordEncoding::Encrypted,
            _ => return None,
        };
    } else {
        peer.config.transport.md5_encoding = PasswordEncoding::Clear;
    }

    Some(())
}

/// Re-resolve TCP-AO keys for every peer whose `ao_config` is set
/// and reconcile the listener state. If the previously installed
/// (send_id, recv_id) pair differs from the newly resolved one (or
/// disappears), the old entry is removed via
/// `setsockopt(TCP_AO_DEL_KEY)` before the new one is installed —
/// the kernel keys MKTs by (address, send_id, recv_id) and has no
/// wildcard delete.
///
/// Called from every TCP-AO callback (peer-side and key-chain-side)
/// after the change has been absorbed into `Bgp`.
///
/// A live (non-Idle) session whose *resolved* key materially changes —
/// new algorithm, key material, SendID/RecvID, or include-tcp-options —
/// is bounced with `Event::Stop`. The MKT is installed on the listener
/// and inherited by the established child socket, so re-installing a
/// rotated key here does not reset the connection by itself; without the
/// bounce the session would keep authenticating with the old key until
/// the hold timer expired. This single, delta-gated check covers every
/// caller: a per-neighbor key-chain *name* change, a key-chain *content*
/// rotation pushed through the policy actor, and an include-tcp-options
/// edit all funnel through here, and repeated calls are idempotent (the
/// second sees `resolved_ao_key` already updated, so no delta).
pub(super) fn apply_ao_refresh_all(bgp: &mut Bgp) {
    let fd_v4 = bgp.listen_fd_v4;
    let fd_v6 = bgp.listen_fd_v6;
    // Snapshot key_chains to release the immutable borrow before
    // iterating peers mutably.
    let key_chains = bgp.key_chains.clone();

    // Peers whose resolved key changed under a live session; bounced
    // after the loop so `bgp.tx` is borrowed clear of the peer iteration.
    let mut bounce: Vec<usize> = Vec::new();

    // Every peer regardless of key variant. The listener entry is
    // keyed by the peer's source address read from `peer.address`, so
    // an interface-keyed (unnumbered) peer is serviced too — it cannot
    // be round-tripped through `get(&addr)`. A dormant peer
    // (unspecified address, no session yet) is skipped: there is no
    // source address to key on.
    for ident in bgp.peers.idents() {
        let Some(peer) = bgp.peers.get_mut_by_idx(ident) else {
            continue;
        };
        let addr = peer.address;
        if addr.is_unspecified() {
            continue;
        }

        let fd = match addr {
            IpAddr::V4(_) => fd_v4,
            IpAddr::V6(_) => fd_v6,
        };

        let resolved = peer
            .config
            .transport
            .ao_config
            .as_ref()
            .and_then(|ao| ao.resolve(&key_chains));

        // Did the resolved key materially change from what we last
        // cached? Drives both the live-session bounce and the
        // del-before-set below. Captured before we overwrite the cache.
        let changed = peer.config.transport.resolved_ao_key != resolved;

        // Queue a bounce if a session is live under a key that just
        // changed. An Idle peer just adopts the new key on its next
        // connect.
        if changed && !matches!(peer.state, super::peer::State::Idle) {
            bounce.push(ident);
        }
        peer.config.transport.resolved_ao_key = resolved.clone();

        let new_ids = resolved.as_ref().map(|r| (r.send_id, r.recv_id));

        // Remove the stale listener entry when the resolved key
        // disappears, switches SendID/RecvID, OR rotates its material
        // under the *same* SendID/RecvID. The kernel keys MKTs by
        // (address, send_id, recv_id) and `TCP_AO_ADD_KEY` returns
        // EEXIST on a duplicate, so a same-id rotation must del before it
        // can re-add — otherwise the listener keeps serving the old key.
        if let (Some(prev_ids), Some(fd)) = (peer.last_ao_installed, fd)
            && (new_ids != Some(prev_ids) || changed)
        {
            if let Err(e) = super::auth::del_tcp_ao_key(fd, addr, prev_ids.0, prev_ids.1) {
                tracing::warn!(
                    peer = %addr,
                    send_id = prev_ids.0,
                    recv_id = prev_ids.1,
                    error = %e,
                    "TCP-AO del on listener failed; entry may be stale",
                );
            }
            peer.last_ao_installed = None;
        }

        let Some(r) = resolved else {
            continue;
        };
        let Some(fd) = fd else {
            continue;
        };
        // Already installed and unchanged: skip the redundant
        // `TCP_AO_ADD_KEY`, which would only return EEXIST. Any real
        // change cleared `last_ao_installed` in the del step above.
        if peer.last_ao_installed == Some((r.send_id, r.recv_id)) {
            continue;
        }
        match super::auth::set_tcp_ao_key(
            fd,
            addr,
            r.alg_name,
            &r.key_material,
            r.send_id,
            r.recv_id,
            r.include_tcp_options,
        ) {
            Ok(()) => peer.last_ao_installed = Some((r.send_id, r.recv_id)),
            Err(e) => {
                tracing::warn!(
                    peer = %addr,
                    error = %e,
                    "TCP-AO setsockopt on listener failed; incoming SYNs from this peer will be dropped"
                );
            }
        }
    }

    // Bounce the sessions whose key changed. `Event::Stop` is the
    // `clear … hard` teardown; the peer re-handshakes from Idle under
    // the new key.
    for ident in bounce {
        bgp.stop_peer(ident);
    }
}

// ---------- TCP-AO per-neighbor callbacks ----------

fn config_peer_tcp_ao_key_chain(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let addr = if let Some(addr) = args.v4addr() {
        IpAddr::V4(addr)
    } else {
        let addr = args.v6addr()?;
        IpAddr::V6(addr)
    };

    let (peer_ident, prior, new) = {
        let peer = bgp.peers.get_mut(&addr)?;
        let ident = peer.ident;
        let prior = peer
            .config
            .transport
            .ao_config
            .as_ref()
            .map(|ao| ao.key_chain.clone())
            .filter(|s| !s.is_empty());
        if op == ConfigOp::Set {
            let chain_name = args.string()?;
            let ao = peer
                .config
                .transport
                .ao_config
                .get_or_insert_with(AoConfig::default);
            ao.key_chain = chain_name.clone();
            (ident, prior, Some(chain_name))
        } else {
            // Leave `resolved_ao_key` for `apply_ao_refresh_all` to
            // clear: dropping it here would hide the Some→None delta it
            // uses to bounce a live session off a removed key.
            peer.config.transport.ao_config = None;
            (ident, prior, None)
        }
    };
    // Subscribe (or rebind) the peer's interest in the chain so the
    // policy actor pushes future `PolicyRx::KeyChain` updates for it.
    // `apply_ao_refresh_all` then reconciles the live listener entries
    // and bounces the session if its resolved key changed — a key-chain
    // *name* change here, a removal, or an in-chain content rotation
    // pushed through the policy actor all funnel through that one
    // delta-gated check, so this callback no longer resets the session
    // itself.
    policy_attach_msgs(
        &bgp.policy_tx,
        peer_ident,
        policy::PolicyType::KeyChain(policy::KeyChainScope::BgpNeighbor),
        prior,
        new,
    );
    apply_ao_refresh_all(bgp);
    Some(())
}

fn config_peer_tcp_ao_include_tcp_options(
    bgp: &mut Bgp,
    mut args: Args,
    op: ConfigOp,
) -> Option<()> {
    let addr = if let Some(addr) = args.v4addr() {
        IpAddr::V4(addr)
    } else {
        let addr = args.v6addr()?;
        IpAddr::V6(addr)
    };

    {
        let peer = bgp.peers.get_mut(&addr)?;
        let ao = peer
            .config
            .transport
            .ao_config
            .get_or_insert_with(AoConfig::default);
        if op == ConfigOp::Set {
            ao.include_tcp_options = args.boolean()?;
        } else {
            ao.include_tcp_options = true;
        }
    }
    apply_ao_refresh_all(bgp);
    Some(())
}

impl Bgp {
    fn callback_peer(&mut self, path: &str, cb: Callback) {
        let prefix = String::from("/router/bgp/neighbor");
        self.callbacks.insert(prefix + path, cb);
    }

    fn timer(&mut self, path: &str, cb: Callback) {
        let prefix = String::from("/router/bgp/neighbor/timers");
        self.callbacks.insert(prefix + path, cb);
    }

    pub fn callback_build(&mut self) {
        self.callback_add("/router/bgp/global/as", config_global_asn);
        self.callback_add("/router/bgp/global/router-id", config_global_router_id);
        // `hostname`, `no-fib-install` and `fast-external-failover` were
        // hoisted out of the `global` container to be direct children of
        // `bgp` (ietf-bgp.yang), so the paths dropped the `/global`
        // segment. The handlers are unchanged — `global` is a presence
        // container with no key, so it never contributed an arg.
        self.callback_add("/router/bgp/hostname", config_global_hostname);
        self.callback_add("/router/bgp/no-fib-install", config_global_no_fib_install);
        self.callback_add(
            "/router/bgp/fast-external-failover",
            config_global_fast_external_failover,
        );
        self.callback_add("/router/bgp/as-sets-withdraw", config_as_sets_withdraw);
        // `router bgp port <0-65535>` (zebra-bgp-transport.yang): the
        // listener port; 0 disables listening.
        self.callback_add("/router/bgp/port", config_global_port);
        self.callback_add(
            "/router/bgp/segment-routing/srv6/locator",
            config_srv6_locator,
        );
        self.callback_add(
            "/router/bgp/segment-routing/srv6/ipv6-unicast",
            config_srv6_ipv6_unicast,
        );
        self.callback_add(
            "/router/bgp/segment-routing/srv6/transposition",
            config_srv6_transposition,
        );
        // Embedded Lua scripting (zebra-bgp-lua.yang): define scripts and
        // bind the IPv4-unicast Adj-RIB-In → Loc-RIB import hook.
        self.callback_add("/router/bgp/lua-script", config_lua_script);
        self.callback_add(
            "/router/bgp/lua-script/source-path",
            config_lua_script_source_path,
        );
        self.callback_add(
            "/router/bgp/loc-rib-hook/ipv4-unicast/import",
            config_loc_rib_hook_import_v4,
        );
        self.callback_add(
            "/router/bgp/loc-rib-hook/ipv4-unicast/withdraw",
            config_loc_rib_hook_withdraw_v4,
        );
        self.callback_add(
            "/router/bgp/loc-rib-hook/l2vpn-evpn/import",
            config_loc_rib_hook_import_evpn,
        );
        self.callback_add(
            "/router/bgp/loc-rib-hook/l2vpn-evpn/withdraw",
            config_loc_rib_hook_withdraw_evpn,
        );
        self.callback_add(
            "/router/bgp/adj-rib-out-hook/ipv4-unicast/export",
            config_adj_rib_out_hook_export_v4,
        );
        self.callback_add(
            "/router/bgp/adj-rib-out-hook/l2vpn-evpn/export",
            config_adj_rib_out_hook_export_evpn,
        );
        self.callback_add("/router/bgp/lua-map", config_lua_map);
        self.callback_add(
            "/router/bgp/lua-map/source-path",
            config_lua_map_source_path,
        );
        self.callback_peer("", config_peer);
        self.callback_peer("/remote-as", config_remote_as);
        // Per-peer reference to a `neighbor-group`: stores the
        // back-reference and resolves the inheritable attributes
        // (remote-as, afi-safi).
        self.callback_peer("/neighbor-group", config_peer_neighbor_group);
        // Free-form operator note; storage-only, shown by
        // `show bgp neighbors`.
        self.callback_peer("/description", config_peer_description);
        self.callback_peer("/enabled", config_peer_enabled);
        // `set router bgp neighbor-group <name> [...]`.
        self.callback_add(
            "/router/bgp/neighbor-group",
            super::neighbor_group::config_neighbor_group,
        );
        self.callback_add(
            "/router/bgp/neighbor-group/remote-as",
            super::neighbor_group::config_neighbor_group_remote_as,
        );
        self.callback_add(
            "/router/bgp/neighbor-group/afi-safi",
            super::neighbor_group::config_neighbor_group_afi_safi,
        );
        self.callback_add(
            "/router/bgp/neighbor-group/afi-safi/enabled",
            super::neighbor_group::config_neighbor_group_afi_safi_enabled,
        );
        self.callback_add(
            "/router/bgp/neighbor-group/afi-safi/add-path",
            super::neighbor_group::config_neighbor_group_afi_safi_add_path,
        );
        self.callback_add(
            "/router/bgp/neighbor-group/afi-safi/next-hop-self",
            super::neighbor_group::config_neighbor_group_afi_safi_next_hop_self,
        );
        self.callback_add(
            "/router/bgp/neighbor-group/afi-safi/default-encapsulation",
            super::neighbor_group::config_neighbor_group_afi_safi_default_encapsulation,
        );
        self.callback_add(
            "/router/bgp/neighbor-group/afi-safi/maximum-prefix/limit",
            super::neighbor_group::config_neighbor_group_maximum_prefix_limit,
        );
        self.callback_add(
            "/router/bgp/neighbor-group/afi-safi/maximum-prefix/warning-threshold",
            super::neighbor_group::config_neighbor_group_maximum_prefix_warning_threshold,
        );
        self.callback_add(
            "/router/bgp/neighbor-group/afi-safi/maximum-prefix/warning-only",
            super::neighbor_group::config_neighbor_group_maximum_prefix_warning_only,
        );
        self.callback_add(
            "/router/bgp/neighbor-group/afi-safi/maximum-prefix/restart",
            super::neighbor_group::config_neighbor_group_maximum_prefix_restart,
        );
        self.callback_add(
            "/router/bgp/neighbor-group/afi-safi/maximum-prefix/force",
            super::neighbor_group::config_neighbor_group_maximum_prefix_force,
        );
        self.callback_add(
            "/router/bgp/neighbor-group/ttl-security",
            super::neighbor_group::config_neighbor_group_ttl_security,
        );
        self.callback_add(
            "/router/bgp/neighbor-group/port",
            super::neighbor_group::config_neighbor_group_port,
        );
        self.callback_add(
            "/router/bgp/neighbor-group/ebgp-multihop",
            super::neighbor_group::config_neighbor_group_ebgp_multihop,
        );
        self.callback_add(
            "/router/bgp/neighbor-group/disable-connected-check",
            super::neighbor_group::config_neighbor_group_disable_connected_check,
        );
        self.callback_add(
            "/router/bgp/neighbor-group/ip-transparent",
            super::neighbor_group::config_neighbor_group_ip_transparent,
        );
        self.callback_add(
            "/router/bgp/neighbor-group/passive",
            super::neighbor_group::config_neighbor_group_passive,
        );
        self.callback_add(
            "/router/bgp/neighbor-group/allowas-in",
            super::neighbor_group::config_neighbor_group_allowas_in,
        );
        self.callback_add(
            "/router/bgp/neighbor-group/allowas-in/count",
            super::neighbor_group::config_neighbor_group_allowas_in_count,
        );
        self.callback_add(
            "/router/bgp/neighbor-group/allowas-in/origin",
            super::neighbor_group::config_neighbor_group_allowas_in_origin,
        );
        self.callback_add(
            "/router/bgp/neighbor-group/as-override",
            super::neighbor_group::config_neighbor_group_as_override,
        );
        self.callback_add(
            "/router/bgp/neighbor-group/remove-private-as",
            super::neighbor_group::config_neighbor_group_remove_private_as,
        );
        self.callback_add(
            "/router/bgp/neighbor-group/remove-private-as/all",
            super::neighbor_group::config_neighbor_group_remove_private_as_all,
        );
        self.callback_add(
            "/router/bgp/neighbor-group/remove-private-as/replace-as",
            super::neighbor_group::config_neighbor_group_remove_private_as_replace_as,
        );
        self.callback_add(
            "/router/bgp/neighbor-group/enforce-first-as",
            super::neighbor_group::config_neighbor_group_enforce_first_as,
        );
        self.callback_add(
            "/router/bgp/neighbor-group/route-server-client",
            super::neighbor_group::config_neighbor_group_route_server_client,
        );
        self.callback_add(
            "/router/bgp/neighbor-group/otc-local-role",
            super::neighbor_group::config_neighbor_group_otc_local_role,
        );
        self.callback_add(
            "/router/bgp/neighbor-group/rpki/accept-state-community",
            super::neighbor_group::config_neighbor_group_rpki_accept_state_community,
        );
        self.callback_add(
            "/router/bgp/neighbor-group/rpki/send-state-community",
            super::neighbor_group::config_neighbor_group_rpki_send_state_community,
        );
        self.callback_add(
            "/router/bgp/neighbor-group/otc-local-role/strict",
            super::neighbor_group::config_neighbor_group_otc_local_role_strict,
        );
        self.callback_add(
            "/router/bgp/neighbor-group/route-reflector/client",
            super::neighbor_group::config_neighbor_group_route_reflector_client,
        );
        // RFC 9572 §6.1: mark a neighbor-group as a segmentation region.
        self.callback_add(
            "/router/bgp/neighbor-group/region-id",
            super::neighbor_group::config_neighbor_group_region_id,
        );
        self.callback_add(
            "/router/bgp/neighbor-group/update-source",
            super::neighbor_group::config_neighbor_group_update_source,
        );
        self.callback_add(
            "/router/bgp/neighbor-group/tcp-mss",
            super::neighbor_group::config_neighbor_group_tcp_mss,
        );
        self.callback_add(
            "/router/bgp/neighbor-group/password",
            super::neighbor_group::config_neighbor_group_password,
        );
        self.callback_add(
            "/router/bgp/neighbor-group/tcp-ao/key-chain",
            super::neighbor_group::config_neighbor_group_tcp_ao_key_chain,
        );
        self.callback_add(
            "/router/bgp/neighbor-group/tcp-ao/include-tcp-options",
            super::neighbor_group::config_neighbor_group_tcp_ao_include_tcp_options,
        );
        self.callback_add(
            "/router/bgp/neighbor-group/policy/in",
            super::neighbor_group::config_neighbor_group_policy_in,
        );
        self.callback_add(
            "/router/bgp/neighbor-group/policy/out",
            super::neighbor_group::config_neighbor_group_policy_out,
        );
        self.callback_add(
            "/router/bgp/neighbor-group/prefix-set/in",
            super::neighbor_group::config_neighbor_group_prefix_set_in,
        );
        self.callback_add(
            "/router/bgp/neighbor-group/prefix-set/out",
            super::neighbor_group::config_neighbor_group_prefix_set_out,
        );
        // `set router bgp dynamic-neighbors …`.
        self.callback_add(
            "/router/bgp/dynamic-neighbors/listen-limit",
            super::dynamic_neighbors::config_listen_limit,
        );
        self.callback_add(
            "/router/bgp/dynamic-neighbors/listen-range",
            super::dynamic_neighbors::config_listen_range,
        );
        self.callback_add(
            "/router/bgp/dynamic-neighbors/listen-range/neighbor-group",
            super::dynamic_neighbors::config_listen_range_neighbor_group,
        );
        // `set router bgp color-policy color <N> [flex-algorithm <M>]`
        // (zebra-bgp-color-policy.yang). Storage-only on landing —
        // the consumer is the color-aware nexthop resolver that lands
        // in a follow-up PR.
        self.callback_add(
            "/router/bgp/color-policy/color",
            super::color_policy::config_color,
        );
        self.callback_add(
            "/router/bgp/color-policy/color/flex-algorithm",
            super::color_policy::config_color_flex_algorithm,
        );
        // `set router bgp sr-policy policy <NAME> [...]`
        // (zebra-bgp-sr-policy.yang). Locally-originated SR Policies,
        // advertised as SAFI 73; callbacks stage onto
        // `Bgp::local_rib.sr_policy_local` and re-advertise.
        // Headend steering mode (consumer-side): whole SID list vs BSID.
        self.callback_add(
            "/router/bgp/sr-policy/steering-mode",
            super::sr_policy::config_srp_steering_mode,
        );
        self.callback_add(
            "/router/bgp/sr-policy/policy",
            super::sr_policy::config_srp_policy,
        );
        self.callback_add(
            "/router/bgp/sr-policy/policy/color",
            super::sr_policy::config_srp_color,
        );
        self.callback_add(
            "/router/bgp/sr-policy/policy/endpoint",
            super::sr_policy::config_srp_endpoint,
        );
        self.callback_add(
            "/router/bgp/sr-policy/policy/preference",
            super::sr_policy::config_srp_preference,
        );
        self.callback_add(
            "/router/bgp/sr-policy/policy/binding-sid-label",
            super::sr_policy::config_srp_binding_sid_label,
        );
        self.callback_add(
            "/router/bgp/sr-policy/policy/binding-sid-sid",
            super::sr_policy::config_srp_binding_sid_sid,
        );
        self.callback_add(
            "/router/bgp/sr-policy/policy/route-target",
            super::sr_policy::config_srp_route_target,
        );
        self.callback_add(
            "/router/bgp/sr-policy/policy/segment",
            super::sr_policy::config_srp_segment,
        );
        self.callback_add(
            "/router/bgp/sr-policy/policy/segment/mpls-label",
            super::sr_policy::config_srp_segment_mpls_label,
        );
        self.callback_add(
            "/router/bgp/sr-policy/policy/segment/srv6-sid",
            super::sr_policy::config_srp_segment_srv6_sid,
        );
        // `set router bgp vrf <name> [...]` (zebra-bgp-vrf.yang).
        // The callbacks populate `Bgp::vrfs`; the CommitEnd hook in
        // `process_cm_msg` emits a debug log per VRF entry and
        // drives per-VRF task spawn / peer materialization.
        self.callback_add("/router/bgp/vrf", super::vrf_config::config_vrf);
        self.callback_add("/router/bgp/vrf/rd", super::vrf_config::config_vrf_rd);
        self.callback_add(
            "/router/bgp/vrf/router-id",
            super::vrf_config::config_vrf_router_id,
        );
        self.callback_add(
            "/router/bgp/vrf/label-mode",
            super::vrf_config::config_vrf_label_mode,
        );
        self.callback_add(
            "/router/bgp/vrf/encapsulation",
            super::vrf_config::config_vrf_encapsulation,
        );
        self.callback_add(
            "/router/bgp/vrf/segment-routing/srv6/function",
            super::vrf_config::config_vrf_srv6_function,
        );
        self.callback_add(
            "/router/bgp/vrf/inter-as-hybrid",
            super::vrf_config::config_vrf_inter_as_hybrid,
        );
        self.callback_add(
            "/router/bgp/vrf/gateway-pe",
            super::vrf_config::config_vrf_gateway_pe,
        );
        self.callback_add(
            "/router/bgp/vrf/bmp/target",
            super::vrf_config::config_vrf_bmp_target,
        );
        self.callback_add(
            "/router/bgp/vrf/neighbor",
            super::vrf_config::config_vrf_neighbor,
        );
        self.callback_add(
            "/router/bgp/vrf/neighbor/remote-as",
            super::vrf_config::config_vrf_neighbor_remote_as,
        );
        self.callback_add(
            "/router/bgp/vrf/neighbor/neighbor-group",
            super::vrf_config::config_vrf_neighbor_neighbor_group,
        );
        self.callback_add(
            "/router/bgp/vrf/neighbor/transport/passive-mode",
            super::vrf_config::config_vrf_neighbor_passive,
        );
        self.callback_add(
            "/router/bgp/vrf/neighbor/update-source",
            super::vrf_config::config_vrf_neighbor_update_source,
        );
        self.callback_add(
            "/router/bgp/vrf/neighbor/ebgp-multihop",
            super::vrf_config::config_vrf_neighbor_ebgp_multihop,
        );
        self.callback_add(
            "/router/bgp/vrf/neighbor/ttl-security",
            super::vrf_config::config_vrf_neighbor_ttl_security,
        );
        self.callback_add(
            "/router/bgp/vrf/neighbor/port",
            super::vrf_config::config_vrf_neighbor_port,
        );
        self.callback_add(
            "/router/bgp/vrf/neighbor/ip-transparent",
            super::vrf_config::config_vrf_neighbor_ip_transparent,
        );
        self.callback_add(
            "/router/bgp/vrf/neighbor/disable-connected-check",
            super::vrf_config::config_vrf_neighbor_disable_connected_check,
        );
        self.callback_add(
            "/router/bgp/vrf/neighbor/password",
            super::vrf_config::config_vrf_neighbor_password,
        );
        self.callback_add(
            "/router/bgp/vrf/neighbor/tcp-ao/key-chain",
            super::vrf_config::config_vrf_neighbor_tcp_ao_key_chain,
        );
        self.callback_add(
            "/router/bgp/vrf/neighbor/tcp-ao/include-tcp-options",
            super::vrf_config::config_vrf_neighbor_tcp_ao_include_tcp_options,
        );
        self.callback_add(
            "/router/bgp/vrf/neighbor/as-override",
            super::vrf_config::config_vrf_neighbor_as_override,
        );
        self.callback_add(
            "/router/bgp/vrf/neighbor/enforce-first-as",
            super::vrf_config::config_vrf_neighbor_enforce_first_as,
        );
        self.callback_add(
            "/router/bgp/vrf/neighbor/route-server-client",
            super::vrf_config::config_vrf_neighbor_route_server_client,
        );
        self.callback_add(
            "/router/bgp/vrf/neighbor/otc-local-role",
            super::vrf_config::config_vrf_neighbor_otc_local_role,
        );
        self.callback_add(
            "/router/bgp/vrf/neighbor/rpki/accept-state-community",
            super::vrf_config::config_vrf_neighbor_rpki_accept_state_community,
        );
        self.callback_add(
            "/router/bgp/vrf/neighbor/rpki/send-state-community",
            super::vrf_config::config_vrf_neighbor_rpki_send_state_community,
        );
        self.callback_add(
            "/router/bgp/vrf/neighbor/otc-local-role/strict",
            super::vrf_config::config_vrf_neighbor_otc_local_role_strict,
        );
        self.callback_add(
            "/router/bgp/vrf/neighbor/route-reflector/client",
            super::vrf_config::config_vrf_neighbor_route_reflector_client,
        );
        self.callback_add(
            "/router/bgp/vrf/neighbor/allowas-in",
            super::vrf_config::config_vrf_neighbor_allowas_in,
        );
        self.callback_add(
            "/router/bgp/vrf/neighbor/allowas-in/count",
            super::vrf_config::config_vrf_neighbor_allowas_in_count,
        );
        self.callback_add(
            "/router/bgp/vrf/neighbor/allowas-in/origin",
            super::vrf_config::config_vrf_neighbor_allowas_in_origin,
        );
        self.callback_add(
            "/router/bgp/vrf/neighbor/remove-private-as",
            super::vrf_config::config_vrf_neighbor_remove_private_as,
        );
        self.callback_add(
            "/router/bgp/vrf/neighbor/remove-private-as/all",
            super::vrf_config::config_vrf_neighbor_remove_private_as_all,
        );
        self.callback_add(
            "/router/bgp/vrf/neighbor/remove-private-as/replace-as",
            super::vrf_config::config_vrf_neighbor_remove_private_as_replace_as,
        );
        self.callback_add(
            "/router/bgp/vrf/neighbor/bfd/enabled",
            super::vrf_config::config_vrf_neighbor_bfd_enabled,
        );
        self.callback_add(
            "/router/bgp/vrf/neighbor/bfd/echo-mode",
            super::vrf_config::config_vrf_neighbor_bfd_echo_mode,
        );
        self.callback_add(
            "/router/bgp/vrf/neighbor/bfd/echo-transmit-interval",
            super::vrf_config::config_vrf_neighbor_bfd_echo_tx,
        );
        self.callback_add(
            "/router/bgp/vrf/neighbor/bfd/echo-receive-interval",
            super::vrf_config::config_vrf_neighbor_bfd_echo_rx,
        );
        self.callback_add(
            "/router/bgp/vrf/neighbor/bfd/detect-offload",
            super::vrf_config::config_vrf_neighbor_bfd_detect_offload,
        );
        self.callback_add(
            "/router/bgp/vrf/neighbor/description",
            super::vrf_config::config_vrf_neighbor_description,
        );
        self.callback_add(
            "/router/bgp/vrf/neighbor/timers/connect-retry-time",
            super::vrf_config::config_vrf_neighbor_connect_retry_time,
        );
        self.callback_add(
            "/router/bgp/vrf/neighbor/timers/hold-time",
            super::vrf_config::config_vrf_neighbor_hold_time,
        );
        self.callback_add(
            "/router/bgp/vrf/neighbor/timers/idle-hold-time",
            super::vrf_config::config_vrf_neighbor_idle_hold_time,
        );
        self.callback_add(
            "/router/bgp/vrf/neighbor/timers/advertisement-interval",
            super::vrf_config::config_vrf_neighbor_advertisement_interval,
        );
        self.callback_add(
            "/router/bgp/vrf/neighbor/afi-safi/enabled",
            super::vrf_config::config_vrf_neighbor_afi_safi_enabled,
        );
        // Per-AFI knobs imported from the global neighbor. Each shares
        // its setter with the `/router/bgp/neighbor/afi-safi/…`
        // registration above; `vrf_afi_knob_parity` pins the set.
        self.callback_add(
            "/router/bgp/vrf/neighbor/afi-safi/add-path",
            super::vrf_config::config_vrf_neighbor_afi_safi_add_path,
        );
        self.callback_add(
            "/router/bgp/vrf/neighbor/afi-safi/graceful-restart/enabled",
            super::vrf_config::config_vrf_neighbor_afi_safi_graceful_restart,
        );
        self.callback_add(
            "/router/bgp/vrf/neighbor/afi-safi/long-lived-graceful-restart/enabled",
            super::vrf_config::config_vrf_neighbor_afi_safi_llgr,
        );
        self.callback_add(
            "/router/bgp/vrf/neighbor/afi-safi/long-lived-graceful-restart/restart-time",
            super::vrf_config::config_vrf_neighbor_afi_safi_llgr_restart_time,
        );
        self.callback_add(
            "/router/bgp/vrf/neighbor/afi-safi/next-hop-unchanged",
            super::vrf_config::config_vrf_neighbor_afi_safi_next_hop_unchanged,
        );
        self.callback_add(
            "/router/bgp/vrf/neighbor/afi-safi/encapsulation-type",
            super::vrf_config::config_vrf_neighbor_afi_safi_encapsulation_type,
        );
        self.callback_add(
            "/router/bgp/vrf/neighbor/afi-safi/next-hop-self",
            super::vrf_config::config_vrf_neighbor_afi_safi_next_hop_self,
        );
        self.callback_add(
            "/router/bgp/vrf/neighbor/afi-safi/policy/in",
            super::vrf_config::config_vrf_neighbor_afi_safi_policy_in,
        );
        self.callback_add(
            "/router/bgp/vrf/neighbor/afi-safi/policy/out",
            super::vrf_config::config_vrf_neighbor_afi_safi_policy_out,
        );
        self.callback_add(
            "/router/bgp/vrf/neighbor/afi-safi/prefix-set/in",
            super::vrf_config::config_vrf_neighbor_afi_safi_prefix_set_in,
        );
        self.callback_add(
            "/router/bgp/vrf/neighbor/afi-safi/prefix-set/out",
            super::vrf_config::config_vrf_neighbor_afi_safi_prefix_set_out,
        );
        self.callback_add(
            "/router/bgp/vrf/afi-safi/ipv4",
            super::vrf_config::config_vrf_afi_ipv4,
        );
        self.callback_add(
            "/router/bgp/vrf/afi-safi/ipv4/network",
            super::vrf_config::config_vrf_afi_ipv4_network,
        );
        self.callback_add(
            "/router/bgp/vrf/afi-safi/ipv4/redistribute",
            super::vrf_config::config_vrf_afi_ipv4_redistribute,
        );
        self.callback_add(
            "/router/bgp/vrf/afi-safi/ipv4/redistribute/kernel",
            super::vrf_config::config_vrf_afi_ipv4_redistribute_kernel,
        );
        self.callback_add(
            "/router/bgp/vrf/afi-safi/ipv4/redistribute/dhcp",
            super::vrf_config::config_vrf_afi_ipv4_redistribute_dhcp,
        );
        self.callback_add(
            "/router/bgp/vrf/afi-safi/ipv4/redistribute/connected",
            super::vrf_config::config_vrf_afi_ipv4_redistribute_connected,
        );
        self.callback_add(
            "/router/bgp/vrf/afi-safi/ipv4/redistribute/static",
            super::vrf_config::config_vrf_afi_ipv4_redistribute_static,
        );
        self.callback_add(
            "/router/bgp/vrf/afi-safi/ipv4/redistribute/ospf",
            super::vrf_config::config_vrf_afi_ipv4_redistribute_ospf,
        );
        self.callback_add(
            "/router/bgp/vrf/afi-safi/ipv4/redistribute/isis",
            super::vrf_config::config_vrf_afi_ipv4_redistribute_isis,
        );
        self.callback_add(
            "/router/bgp/vrf/afi-safi/ipv6",
            super::vrf_config::config_vrf_afi_ipv6,
        );
        self.callback_add(
            "/router/bgp/vrf/afi-safi/ipv6/network",
            super::vrf_config::config_vrf_afi_ipv6_network,
        );
        self.callback_add(
            "/router/bgp/vrf/afi-safi/ipv6/redistribute",
            super::vrf_config::config_vrf_afi_ipv6_redistribute,
        );
        self.callback_add(
            "/router/bgp/vrf/afi-safi/ipv6/redistribute/kernel",
            super::vrf_config::config_vrf_afi_ipv6_redistribute_kernel,
        );
        self.callback_add(
            "/router/bgp/vrf/afi-safi/ipv6/redistribute/dhcp",
            super::vrf_config::config_vrf_afi_ipv6_redistribute_dhcp,
        );
        self.callback_add(
            "/router/bgp/vrf/afi-safi/ipv6/redistribute/connected",
            super::vrf_config::config_vrf_afi_ipv6_redistribute_connected,
        );
        self.callback_add(
            "/router/bgp/vrf/afi-safi/ipv6/redistribute/static",
            super::vrf_config::config_vrf_afi_ipv6_redistribute_static,
        );
        self.callback_add(
            "/router/bgp/vrf/afi-safi/ipv6/redistribute/ospf",
            super::vrf_config::config_vrf_afi_ipv6_redistribute_ospf,
        );
        self.callback_add(
            "/router/bgp/vrf/afi-safi/ipv6/redistribute/isis",
            super::vrf_config::config_vrf_afi_ipv6_redistribute_isis,
        );
        self.callback_add(
            "/router/bgp/vrf/afi-safi/ipv4/policy/import",
            super::vrf_config::config_vrf_ipv4_policy_import,
        );
        self.callback_add(
            "/router/bgp/vrf/afi-safi/ipv4/policy/export",
            super::vrf_config::config_vrf_ipv4_policy_export,
        );
        self.callback_add(
            "/router/bgp/vrf/afi-safi/ipv6/policy/import",
            super::vrf_config::config_vrf_ipv6_policy_import,
        );
        self.callback_add(
            "/router/bgp/vrf/afi-safi/ipv6/policy/export",
            super::vrf_config::config_vrf_ipv6_policy_export,
        );
        self.callback_add(
            "/router/bgp/vrf/afi-safi/evpn/policy/import",
            super::vrf_config::config_vrf_evpn_policy_import,
        );
        self.callback_add(
            "/router/bgp/vrf/afi-safi/evpn/policy/export",
            super::vrf_config::config_vrf_evpn_policy_export,
        );
        self.callback_add(
            "/router/bgp/vrf/afi-safi/evpn/advertise-ipv4",
            super::vrf_config::config_vrf_evpn_advertise_ipv4,
        );
        self.callback_add(
            "/router/bgp/vrf/afi-safi/evpn/advertise-ipv6",
            super::vrf_config::config_vrf_evpn_advertise_ipv6,
        );
        self.callback_add(
            "/router/bgp/vrf/afi-safi/evpn/l3vni",
            super::vrf_config::config_vrf_evpn_l3vni,
        );
        self.callback_add(
            "/router/bgp/vrf/afi-safi/evpn/router-mac",
            super::vrf_config::config_vrf_evpn_router_mac,
        );
        self.callback_add(
            "/router/bgp/vrf/afi-safi/mup/dataplane",
            super::vrf_config::config_vrf_mup_dataplane,
        );
        self.callback_add(
            "/router/bgp/vrf/afi-safi/mup/segment",
            super::vrf_config::config_vrf_mup_segment,
        );
        self.callback_add(
            "/router/bgp/vrf/afi-safi/mup/segment/mup-ext-comm",
            super::vrf_config::config_vrf_mup_ext_comm,
        );
        self.callback_add(
            "/router/bgp/vrf/afi-safi/mup/segment/prefix",
            super::vrf_config::config_vrf_mup_segment_prefix,
        );
        self.callback_add(
            "/router/bgp/vrf/afi-safi/mup/segment/lookup-network-instance",
            super::vrf_config::config_vrf_mup_segment_lookup_ni,
        );
        self.callback_add(
            "/router/bgp/vrf/afi-safi/mup/route",
            super::vrf_config::config_vrf_mup_route,
        );
        self.callback_add(
            "/router/bgp/vrf/afi-safi/mup/route/network-instance",
            super::vrf_config::config_vrf_mup_route_network_instance,
        );
        self.callback_add(
            "/router/bgp/vrf/afi-safi/mup/route/mup-ext-comm",
            super::vrf_config::config_vrf_mup_route_mup_ext_comm,
        );

        // `set router bgp interface-neighbor <name> [...]`.
        self.callback_add(
            "/router/bgp/interface-neighbor",
            super::interface_neighbor::config_interface_neighbor,
        );
        self.callback_add(
            "/router/bgp/interface-neighbor/neighbor-group",
            super::interface_neighbor::config_interface_neighbor_neighbor_group,
        );
        self.callback_add(
            "/router/bgp/interface-neighbor/remote-as",
            super::interface_neighbor::config_interface_neighbor_remote_as,
        );
        // Session timers for an interface-keyed peer. The addressed
        // `/router/bgp/neighbor/timers/...` callbacks cannot serve one:
        // they resolve the peer with `PeerMap::get_mut(&IpAddr)`, which
        // only looks under `PeerKey::Addr`.
        self.callback_add(
            "/router/bgp/interface-neighbor/timers/hold-time",
            super::interface_neighbor::config_interface_neighbor_hold_time,
        );
        self.callback_add(
            "/router/bgp/interface-neighbor/timers/idle-hold-time",
            super::interface_neighbor::config_interface_neighbor_idle_hold_time,
        );
        self.callback_add(
            "/router/bgp/interface-neighbor/timers/connect-retry-time",
            super::interface_neighbor::config_interface_neighbor_connect_retry_time,
        );
        self.callback_add(
            "/router/bgp/interface-neighbor/timers/advertisement-interval",
            super::interface_neighbor::config_interface_neighbor_advertisement_interval,
        );
        self.callback_peer("/local-identifier", config_local_identifier);
        self.callback_peer("/transport/passive-mode", config_transport_passive);
        self.callback_peer("/transport/local-address", config_transport_local_address);
        // FRR-style flat alias from zebra-bgp-transport.yang. Same
        // backing field (`peer.config.transport.update_source`) and
        // same `peer_connect` bind site as the IETF `local-address`
        // path above; either CLI form is accepted, both lower onto
        // the same runtime state.
        self.callback_peer("/update-source", config_transport_local_address);
        // FRR-style `neighbor X ttl-security` (GTSM, RFC 5082) from
        // zebra-bgp-transport.yang. Presence-container flag — directly
        // connected only, TTL pinned to 255. Lowered onto the session
        // socket in `fsm_connected`.
        self.callback_peer("/ttl-security", config_ttl_security);
        // FRR-style `neighbor X ebgp-multihop <1-255>` from
        // zebra-bgp-transport.yang. Raises the eBGP egress TTL; resolved
        // by Peer::session_ttl and applied at connect / fsm_connected.
        self.callback_peer("/ebgp-multihop", config_ebgp_multihop);
        self.callback_peer("/tcp-mss", config_tcp_mss);
        // FRR-style `neighbor X port <1-65535>` from
        // zebra-bgp-transport.yang: TCP destination port used when
        // dialing this neighbor (default 179).
        self.callback_peer("/port", config_peer_port);
        // FRR-style `neighbor X disable-connected-check` from
        // zebra-bgp-transport.yang. Exempts a single-hop eBGP neighbor from
        // the directly-connected-network check (Peer::connected_check_ok).
        self.callback_peer("/disable-connected-check", config_disable_connected_check);
        // FRR 10.4 `neighbor X ip-transparent` from
        // zebra-bgp-transport.yang: IP_TRANSPARENT on the session socket
        // so a non-local `update-source` can be used.
        self.callback_peer("/ip-transparent", config_ip_transparent);
        self.callback_peer("/tcp-md5/password", config_peer_tcp_md5_password);
        self.callback_peer("/tcp-md5/encoding", config_peer_tcp_md5_encoding);
        // FRR / IOS-XR flat alias from zebra-bgp-password.yang. Same
        // backing field (`peer.config.transport.md5_password`) and
        // same `setsockopt(TCP_MD5SIG)` site as the structured
        // `/tcp-md5/password` path above; either CLI form is accepted,
        // both lower onto the same runtime state.
        self.callback_peer("/password", config_peer_tcp_md5_password);
        // FRR-style per-neighbor BFD attachment from
        // zebra-bgp-bfd.yang. Stores the leaves on
        // `peer.config.bfd` and wires the runtime subscribe /
        // unsubscribe path to the BFD client API.
        self.callback_peer("/bfd/enabled", config_peer_bfd_enable);
        self.callback_peer("/bfd/multihop", config_peer_bfd_multihop);
        self.callback_peer("/bfd/minimum-ttl", config_peer_bfd_min_ttl);
        self.callback_peer("/bfd/echo-mode", config_peer_bfd_echo_mode);
        self.callback_peer("/bfd/echo-transmit-interval", config_peer_bfd_echo_tx);
        self.callback_peer("/bfd/echo-receive-interval", config_peer_bfd_echo_rx);
        self.callback_peer("/bfd/detect-offload", config_peer_bfd_detect_offload);
        // Instance-level `router bgp { bfd { ... } }` defaults.
        self.callback_add("/router/bgp/bfd/enabled", config_bgp_bfd_enable);
        self.callback_add("/router/bgp/bfd/echo-mode", config_bgp_bfd_echo_mode);
        self.callback_add(
            "/router/bgp/bfd/echo-transmit-interval",
            config_bgp_bfd_echo_tx,
        );
        self.callback_add(
            "/router/bgp/bfd/echo-receive-interval",
            config_bgp_bfd_echo_rx,
        );
        self.callback_add(
            "/router/bgp/bfd/detect-offload",
            config_bgp_bfd_detect_offload,
        );
        self.callback_peer("/tcp-ao/key-chain", config_peer_tcp_ao_key_chain);
        self.callback_peer(
            "/tcp-ao/include-tcp-options",
            config_peer_tcp_ao_include_tcp_options,
        );

        self.callback_peer("/afi-safi/enabled", config_afi_safi);
        self.callback_peer("/afi-safi/add-path", config_add_path);
        self.callback_peer(
            "/afi-safi/maximum-prefix/limit",
            config_maximum_prefix_limit,
        );
        self.callback_peer(
            "/afi-safi/maximum-prefix/warning-threshold",
            config_maximum_prefix_warning_threshold,
        );
        self.callback_peer(
            "/afi-safi/maximum-prefix/warning-only",
            config_maximum_prefix_warning_only,
        );
        self.callback_peer(
            "/afi-safi/maximum-prefix/restart",
            config_maximum_prefix_restart,
        );
        self.callback_peer(
            "/afi-safi/maximum-prefix/force",
            config_maximum_prefix_force,
        );
        self.callback_peer("/afi-safi/encapsulation-type", config_encapsulation_type);
        self.callback_peer(
            "/afi-safi/default-encapsulation",
            config_default_encapsulation,
        );
        self.callback_peer("/afi-safi/next-hop-self", config_next_hop_self);
        self.callback_peer("/afi-safi/next-hop-unchanged", config_next_hop_unchanged);
        self.callback_peer("/afi-safi/graceful-restart/enabled", config_restart);
        self.callback_peer("/afi-safi/long-lived-graceful-restart/enabled", config_llgr);
        self.callback_peer(
            "/afi-safi/long-lived-graceful-restart/restart-time",
            config_llgr_restart_time,
        );

        // Timer configuration.
        self.timer("/hold-time", timer::config::hold_time);
        self.timer("/idle-hold-time", timer::config::idle_hold_time);
        self.timer("/connect-retry-time", timer::config::connect_retry_time);
        self.timer("/delay-open-time", timer::config::delay_open_time);
        self.timer("/advertisement-interval", timer::config::adv_interval);
        self.timer("/originate-interval", timer::config::orig_interval);

        // Global BGP timer configuration (zebra-bgp-timer.yang).
        // `router bgp timer adv-interval { ibgp; ebgp; }` overrides
        // the MRAI cadence used by the IPv4 / VPNv4 / EVPN adv-debounce
        // timers; defaults are 5s (iBGP) and 30s (eBGP) per RFC 4271
        // §10. The callbacks write to `Bgp::adv_interval` and re-snapshot
        // every existing peer and update-group.
        self.callback_add(
            "/router/bgp/timer/adv-interval/ibgp",
            timer::config::adv_interval_ibgp,
        );
        self.callback_add(
            "/router/bgp/timer/adv-interval/ebgp",
            timer::config::adv_interval_ebgp,
        );

        self.pcallback_add("/community-list", config_com_list);
        self.pcallback_add("/community-list/seq", config_com_list_seq);
        self.pcallback_add("/community-list/seq/action", config_com_list_action);

        // Network configuration
        self.callback_add("/router/bgp/afi-safi/network", config_network);

        // EVPN: FRR-style `advertise-all-vni` under
        // `router bgp afi-safi evpn`. Augmented in by
        // zebra-bgp-evpn.yang. Schema-only consumer for now —
        // origination from Rib::neighbors lands in a follow-up.
        self.callback_add(
            "/router/bgp/afi-safi/advertise-all-vni",
            config_advertise_all_vni,
        );

        self.callback_add(
            "/router/bgp/afi-safi/kernel-route-exchange",
            config_kernel_route_exchange,
        );

        // RFC 7432 §15.1 duplicate address detection under `router bgp
        // afi-safi evpn dup-addr-detection` (zebra-bgp-evpn.yang).
        self.callback_add(
            "/router/bgp/afi-safi/dup-addr-detection/enabled",
            config_evpn_dad_enabled,
        );
        self.callback_add(
            "/router/bgp/afi-safi/dup-addr-detection/max-moves",
            config_evpn_dad_max_moves,
        );
        self.callback_add(
            "/router/bgp/afi-safi/dup-addr-detection/time",
            config_evpn_dad_time,
        );
        self.callback_add(
            "/router/bgp/afi-safi/dup-addr-detection/freeze",
            config_evpn_dad_freeze,
        );

        // EVPN overlay encapsulation (RFC 9252) under
        // `router bgp afi-safi evpn encapsulation {vxlan|srv6}`. With
        // srv6, Type-2/Type-3 routes carry End.DT2U/End.DT2M SIDs.
        self.callback_add(
            "/router/bgp/afi-safi/encapsulation",
            config_evpn_encapsulation,
        );

        // The VTEP advertised as the EVPN next hop when no VXLAN device
        // supplies one (`router bgp afi-safi evpn vtep-source`).
        self.callback_add("/router/bgp/afi-safi/vtep-source", config_evpn_vtep_source);

        // EVPN IGMP/MLD proxy capability (RFC 9251 §6) under
        // `router bgp afi-safi evpn igmp-mld-proxy`. When set, the
        // Multicast Flags EC rides the originated Type-3 IMET route.
        self.callback_add("/router/bgp/afi-safi/igmp-mld-proxy", config_igmp_mld_proxy);

        // EVPN BUM tunnel-segmentation support (RFC 9572 §8) under
        // `router bgp afi-safi evpn segmentation`. When set, the Multicast
        // Flags EC's segmentation bit rides the originated Type-3 IMET route.
        self.callback_add("/router/bgp/afi-safi/segmentation", config_segmentation);

        // EVPN Ethernet Segment (RFC 7432), under
        // `router bgp afi-safi evpn ethernet-segment <name> …`. Augmented in
        // by zebra-bgp-evpn.yang. Config + state only in this phase.
        self.callback_add(
            "/router/bgp/afi-safi/ethernet-segment",
            config_ethernet_segment,
        );
        self.callback_add(
            "/router/bgp/afi-safi/ethernet-segment/esi",
            config_ethernet_segment_esi,
        );
        self.callback_add(
            "/router/bgp/afi-safi/ethernet-segment/redundancy-mode",
            config_ethernet_segment_redundancy_mode,
        );
        self.callback_add(
            "/router/bgp/afi-safi/ethernet-segment/interface",
            config_ethernet_segment_interface,
        );
        // EVPN E-Tree (RFC 8317) leaf ACs, under `router bgp afi-safi evpn
        // etree leaf-interface <name>` (zebra-bgp-evpn.yang).
        self.callback_add(
            "/router/bgp/afi-safi/etree/leaf-interface",
            config_etree_leaf_interface,
        );
        self.callback_add(
            "/router/bgp/afi-safi/ethernet-segment/role-signaling",
            config_es_role_signaling,
        );
        self.callback_add(
            "/router/bgp/afi-safi/ethernet-segment/df-election/algorithm",
            config_es_df_algorithm,
        );
        self.callback_add(
            "/router/bgp/afi-safi/ethernet-segment/df-election/preference",
            config_es_df_preference,
        );
        self.callback_add(
            "/router/bgp/afi-safi/ethernet-segment/df-election/startup-delay",
            config_es_startup_delay,
        );
        self.callback_add(
            "/router/bgp/afi-safi/ethernet-segment/df-election/ac-df",
            config_es_ac_df,
        );
        self.callback_add(
            "/router/bgp/afi-safi/ethernet-segment/df-election/dont-preempt",
            config_es_dont_preempt,
        );
        self.callback_add(
            "/router/bgp/afi-safi/ethernet-segment/df-election/fast-recovery",
            config_es_fast_recovery,
        );
        self.callback_add(
            "/router/bgp/afi-safi/ethernet-segment/df-election/fast-recovery/peering-time",
            config_es_peering_time,
        );
        self.callback_add(
            "/router/bgp/afi-safi/ethernet-segment/df-election/fast-recovery/skew",
            config_es_skew,
        );

        // EVPN VPWS E-Line services (RFC 8214), under
        // `router bgp afi-safi evpn vpws <name> …`. Augmented in by
        // zebra-bgp-evpn.yang.
        self.callback_add("/router/bgp/afi-safi/evi", config_evi);
        self.callback_add("/router/bgp/afi-safi/evi/bridge", config_evi_bridge);
        self.callback_add("/router/bgp/afi-safi/vpws", config_vpws);
        self.callback_add("/router/bgp/afi-safi/vpws/evi", config_vpws_evi);
        self.callback_add(
            "/router/bgp/afi-safi/vpws/local-service-id",
            config_vpws_local_service_id,
        );
        self.callback_add(
            "/router/bgp/afi-safi/vpws/remote-service-id",
            config_vpws_remote_service_id,
        );
        self.callback_add("/router/bgp/afi-safi/vpws/interface", config_vpws_interface);
        self.callback_add("/router/bgp/afi-safi/vpws/mtu", config_vpws_mtu);
        self.callback_add("/router/bgp/afi-safi/vpws/vlan", config_vpws_vlan);
        self.callback_add("/router/bgp/afi-safi/vpws/vni", config_vpws_vni);
        self.callback_add(
            "/router/bgp/afi-safi/vpws/ethernet-segment",
            config_vpws_ethernet_segment,
        );

        // MUP controller (`router bgp mup-c …`, draft-ietf-bess-mup-safi).
        // Augmented in by zebra-bgp-mup-controller.yang; the controller
        // task is spawned/torn down at CommitEnd by `apply_mup_c_commit_diff`.
        self.callback_add("/router/bgp/mup-c/enabled", config_mup_c_enable);
        self.callback_add(
            "/router/bgp/mup-c/controller-address",
            config_mup_c_controller_address,
        );
        self.callback_add("/router/bgp/mup-c/upf-address", config_mup_c_upf_address);
        self.callback_add("/router/bgp/mup-c/upf-teid", config_mup_c_upf_teid);
        self.callback_add("/router/bgp/mup-c/pfcp/node-id", config_mup_c_pfcp_node_id);
        self.callback_add(
            "/router/bgp/mup-c/pfcp/listen-address",
            config_mup_c_pfcp_listen_address,
        );
        self.callback_add("/router/bgp/mup-c/pfcp/port", config_mup_c_pfcp_port);
        self.callback_add("/router/bgp/mup-c/srv6/locator", config_mup_c_srv6_locator);
        self.callback_add("/router/bgp/mup-c/architecture", config_mup_c_architecture);

        // BGP Monitoring Protocol targets, under `router bgp bmp`.
        // Augmented in by zebra-bgp-bmp.yang.
        self.bmp_callback_build();
        self.snmp_callback_build();

        // EVPN Assisted Replication role + AR-IP (RFC 9574), under
        // `router bgp afi-safi evpn assisted-replication`. Augmented in by
        // zebra-bgp-evpn.yang.
        self.callback_add(
            "/router/bgp/afi-safi/assisted-replication/role",
            config_assisted_replication_role,
        );
        self.callback_add(
            "/router/bgp/afi-safi/assisted-replication/replicator-ip",
            config_assisted_replication_ip,
        );
        self.callback_add(
            "/router/bgp/afi-safi/assisted-replication/selective",
            config_assisted_replication_selective,
        );
        // EVPN Pruned-Flood-List (RFC 9574), under `router bgp afi-safi evpn
        // pruned-flood-list`. Augmented in by zebra-bgp-evpn.yang.
        self.callback_add(
            "/router/bgp/afi-safi/pruned-flood-list/broadcast-multicast",
            config_pruned_flood_bm,
        );
        self.callback_add(
            "/router/bgp/afi-safi/pruned-flood-list/unknown-unicast",
            config_pruned_flood_unknown,
        );
        // EVPN inclusive BUM P-tunnel selection (RFC 9524 SR P2MP trees vs.
        // ingress replication), under `router bgp afi-safi evpn
        // bum-tunnel-type`. Augmented in by zebra-bgp-evpn.yang.
        self.callback_add(
            "/router/bgp/afi-safi/bum-tunnel-type",
            config_evpn_bum_tunnel_type,
        );

        // Per-AFI redistribution (zebra-bgp-redistribute.yang).
        // One presence-container callback per source plus one per
        // modifier leaf, dispatched through `bgp_redist_set_presence`
        // / `bgp_redist_with`. Storage-only today.
        self.callback_add(
            "/router/bgp/afi-safi/redistribute/kernel",
            config_redistribute_kernel,
        );
        self.callback_add(
            "/router/bgp/afi-safi/redistribute/kernel/policy",
            config_redistribute_kernel_policy,
        );
        self.callback_add(
            "/router/bgp/afi-safi/redistribute/kernel/metric",
            config_redistribute_kernel_metric,
        );
        self.callback_add(
            "/router/bgp/afi-safi/redistribute/dhcp",
            config_redistribute_dhcp,
        );
        self.callback_add(
            "/router/bgp/afi-safi/redistribute/dhcp/policy",
            config_redistribute_dhcp_policy,
        );
        self.callback_add(
            "/router/bgp/afi-safi/redistribute/dhcp/metric",
            config_redistribute_dhcp_metric,
        );
        self.callback_add(
            "/router/bgp/afi-safi/redistribute/connected",
            config_redistribute_connected,
        );
        self.callback_add(
            "/router/bgp/afi-safi/redistribute/connected/policy",
            config_redistribute_connected_policy,
        );
        self.callback_add(
            "/router/bgp/afi-safi/redistribute/connected/metric",
            config_redistribute_connected_metric,
        );
        self.callback_add(
            "/router/bgp/afi-safi/redistribute/static",
            config_redistribute_static,
        );
        self.callback_add(
            "/router/bgp/afi-safi/redistribute/static/policy",
            config_redistribute_static_policy,
        );
        self.callback_add(
            "/router/bgp/afi-safi/redistribute/static/metric",
            config_redistribute_static_metric,
        );
        self.callback_add(
            "/router/bgp/afi-safi/redistribute/isis",
            config_redistribute_isis,
        );
        self.callback_add(
            "/router/bgp/afi-safi/redistribute/isis/policy",
            config_redistribute_isis_policy,
        );
        self.callback_add(
            "/router/bgp/afi-safi/redistribute/isis/metric",
            config_redistribute_isis_metric,
        );
        self.callback_add(
            "/router/bgp/afi-safi/redistribute/isis/level",
            config_redistribute_isis_level,
        );
        self.callback_add(
            "/router/bgp/afi-safi/redistribute/ospf",
            config_redistribute_ospf,
        );
        self.callback_add(
            "/router/bgp/afi-safi/redistribute/ospf/policy",
            config_redistribute_ospf_policy,
        );
        self.callback_add(
            "/router/bgp/afi-safi/redistribute/ospf/metric",
            config_redistribute_ospf_metric,
        );
        self.callback_add(
            "/router/bgp/afi-safi/redistribute/ospf/match/type",
            config_redistribute_ospf_match_type,
        );

        // Per-AFI table-map (zebra-bgp-table-map.yang): policy gate /
        // rewrite at BGP-to-RIB install time.
        self.callback_add("/router/bgp/afi-safi/table-map", config_table_map);

        // Per-AFI multipath (zebra-bgp-multipath.yang): how many
        // equal-cost paths to install, and how strictly "equal-cost" is
        // judged.
        // `suppress-fib-pending` (zebra-bgp-suppress-fib-pending.yang).
        self.callback_add(
            "/router/bgp/suppress-fib-pending",
            config_suppress_fib_pending,
        );

        // Instance-level best-path MED knobs (zebra-bgp-bestpath.yang).
        self.callback_add(
            "/router/bgp/bestpath/always-compare-med",
            config_bestpath_always_compare_med,
        );
        self.callback_add(
            "/router/bgp/bestpath/med/missing-as-worst",
            config_bestpath_med_missing_as_worst,
        );

        // Instance-level graceful restart (zebra-bgp-graceful-restart.yang).
        self.callback_add("/router/bgp/graceful-restart/enabled", config_gr_enabled);
        self.callback_add(
            "/router/bgp/graceful-restart/restart-time",
            config_gr_restart_time,
        );
        self.callback_add(
            "/router/bgp/graceful-restart/preserve-fw-state",
            config_gr_preserve_fw_state,
        );
        self.callback_add("/router/bgp/graceful-restart/disable", config_gr_disable);
        self.callback_add(
            "/router/bgp/long-lived-graceful-restart/stale-time",
            config_gr_llgr_stale_time,
        );

        self.callback_add("/router/bgp/afi-safi/maximum-paths", config_maximum_paths);
        self.callback_add(
            "/router/bgp/afi-safi/maximum-paths-ibgp",
            config_maximum_paths_ibgp,
        );
        self.callback_add(
            "/router/bgp/afi-safi/bestpath/as-path/multipath-relax",
            config_multipath_relax,
        );

        // Applying policy. Per-AFI policy / prefix-set is the only
        // per-neighbor binding location; the peer-wide `neighbor X
        // policy {in,out}` and `prefix-set {in,out}` nodes were retired.
        // A neighbor-group can still inherit a peer-wide route-policy /
        // prefix-set into the per-family fallback slots.
        self.callback_peer("/afi-safi/policy/in", config_afi_safi_policy_in);
        self.callback_peer("/afi-safi/policy/out", config_afi_safi_policy_out);
        self.callback_peer("/afi-safi/prefix-set/in", config_afi_safi_prefix_in);
        self.callback_peer("/afi-safi/prefix-set/out", config_afi_safi_prefix_out);

        // Route Reflector.
        self.callback_peer("/route-reflector/client", config_route_reflector);

        // Soft-reconfiguration inbound (zebra-bgp-soft-reconfiguration.yang).
        // Stored-mode soft-in: retain pre-policy Adj-RIB-In so `clear soft in`
        // can replay locally without sending a Route Refresh.
        self.callback_peer("/soft-reconfiguration/inbound", config_soft_reconfig_in);

        // Per-neighbor Flowspec validation toggle (zebra-bgp-flowspec.yang).
        self.callback_peer("/flowspec/validation", config_flowspec_validation);

        // Per-neighbor allowas-in (zebra-bgp-allowas-in.yang). The
        // presence container relaxes the inbound AS_PATH loop check;
        // `count` caps occurrences (default 3) and `origin` accepts the
        // local AS only at the origin. `count`/`origin` are mutually
        // exclusive via the YANG `choice`.
        self.callback_peer("/allowas-in", config_allowas_in);
        self.callback_peer("/allowas-in/count", config_allowas_in_count);
        self.callback_peer("/allowas-in/origin", config_allowas_in_origin);

        // Per-neighbor as-override (zebra-bgp-as-override.yang). On the
        // egress path toward this neighbor, replace its own AS with the
        // local AS in the AS_PATH so its RFC 4271 loop check accepts
        // routes that transited its AS (eBGP only).
        self.callback_peer("/as-override", config_as_override);

        // Per-neighbor remove-private-as (zebra-bgp-remove-private-as.yang).
        // Strip (or, with `replace-as`, rewrite to the local AS) private
        // ASNs from the egress AS_PATH toward this neighbor; the `all`
        // modifier widens it from all-private-only to any path (eBGP only).
        self.callback_peer("/remove-private-as", config_remove_private_as);
        self.callback_peer("/remove-private-as/all", config_remove_private_as_all);
        self.callback_peer(
            "/remove-private-as/replace-as",
            config_remove_private_as_replace_as,
        );

        // Per-neighbor enforce-first-as (zebra-bgp-enforce-first-as.yang).
        // The presence container drops an inbound eBGP UPDATE unless the
        // left-most AS_PATH segment begins with the neighbor's own AS
        // (eBGP only).
        self.callback_peer("/enforce-first-as", config_enforce_first_as);

        // RFC 9234 BGP Role (zebra-bgp-otc.yang, IOS XR syntax):
        // `otc-local-role <role> [strict]`. Advertised in the OPEN on
        // eBGP; a change bounces the session.
        // RFC 7947 route-server behaviour toward this neighbor
        // (zebra-bgp-route-server.yang): transparent AS_PATH + next-hop.
        self.callback_peer("/route-server-client", config_route_server_client);
        self.callback_peer("/otc-local-role", config_otc_local_role);
        self.callback_peer(
            "/rpki/accept-state-community",
            config_rpki_accept_state_community,
        );
        self.callback_peer(
            "/rpki/send-state-community",
            config_rpki_send_state_community,
        );
        self.callback_peer("/otc-local-role/strict", config_otc_local_role_strict);
        self.callback_peer("/pic-retention", config_pic_retention);

        // Per-neighbor capability advertisement (zebra-bgp-capability.yang):
        // `capability four-octet false` withholds the RFC 6793 4-octet AS
        // capability from the OPEN, presenting an OLD (2-octet) speaker.
        self.callback_peer("/capability/four-octet", config_capability_four_octet);

        // Debug/test knob (zebra-bgp-unknown-attr.yang): attach a synthetic
        // unrecognized path attribute to routes advertised to this
        // neighbor — exercises RFC 4271 §9 receiver handling end to end.
        self.callback_peer("/attach-unknown-attribute", config_attach_unknown_attribute);

        // Per-neighbor local-as (zebra-bgp-local-as.yang): a
        // single-entry list keyed by the substitute AS number, with
        // three independent boolean modifier leaves.
        self.callback_peer("/local-as", config_local_as);
        self.callback_peer("/local-as/no-prepend", config_local_as_no_prepend);
        self.callback_peer("/local-as/replace-as", config_local_as_replace_as);
        self.callback_peer("/local-as/dual-as", config_local_as_dual_as);
    }
}

#[cfg(test)]
mod table_map_ident_tests {
    use super::*;

    /// The watch `ident` must survive the round trip for every family
    /// the codec covers — a drift here silently misroutes `PolicyRx`
    /// pushes and the table-map never refreshes.
    #[test]
    fn ident_roundtrip() {
        for afi_safi in [
            AfiSafi::new(Afi::Ip, Safi::Unicast),
            AfiSafi::new(Afi::Ip6, Safi::Unicast),
        ] {
            let ident = table_map_ident(&afi_safi).expect("codec covers the family");
            assert_eq!(table_map_ident_decode(ident), Some(afi_safi));
        }
        assert_eq!(
            table_map_ident(&AfiSafi::new(Afi::Ip, Safi::MplsVpn)),
            None,
            "uncovered families must not register a watch"
        );
        assert_eq!(table_map_ident_decode(999), None);
    }

    /// v4 + v6 unicast are the families the callback accepts; the
    /// YANG augment attaches the leaf to every afi-safi entry, so the
    /// gate is what rejects the rest at commit time.
    #[test]
    fn afi_gate_is_unicast_only() {
        assert!(table_map_afi_valid(&AfiSafi::new(Afi::Ip, Safi::Unicast)));
        assert!(table_map_afi_valid(&AfiSafi::new(Afi::Ip6, Safi::Unicast)));
        assert!(!table_map_afi_valid(&AfiSafi::new(Afi::Ip, Safi::MplsVpn)));
        assert!(!table_map_afi_valid(&AfiSafi::new(
            Afi::Ip,
            Safi::MplsLabel
        )));
    }
}

#[cfg(test)]
mod bfd_wiring_tests {
    use std::collections::VecDeque;

    use tokio::sync::mpsc;

    use super::*;

    fn arg_words(parts: &[&str]) -> Args {
        Args(
            parts
                .iter()
                .map(|s| (*s).to_string())
                .collect::<VecDeque<_>>(),
        )
    }

    /// Build a parked `ProtoContext` plus its `rib_rx` half for
    /// tests. The inbound channel and the rx half are dropped after
    /// the test completes; nothing here asserts what BGP would have
    /// sent to RIB.
    fn test_ctx() -> (
        crate::context::ProtoContext,
        mpsc::UnboundedReceiver<crate::rib::api::RibRx>,
    ) {
        let (inbound_tx, _inbound_rx) = mpsc::unbounded_channel();
        let (_rib_rx_tx, rib_rx) = mpsc::unbounded_channel();
        let client = crate::rib::client::RibClient::new(
            inbound_tx,
            crate::rib::client::ProtoId::from_raw(0),
        );
        // Leak the inbound rx so it isn't dropped — sends through the
        // client otherwise return SendError and trip BGP's unwraps.
        // Tests don't observe messages on it, but the channel must
        // stay open for the duration of the test.
        Box::leak(Box::new(_inbound_rx));
        let ctx = crate::context::ProtoContext::default_table(client);
        (ctx, rib_rx)
    }

    /// Build a minimal `RibSubscriber` for tests. Mints into a
    /// leaked rib channel — the spawn site for per-VRF subscriptions
    /// is exercised in integration / BDD tests; the BGP-config
    /// callbacks tested here never call into the subscriber.
    fn test_rib_subscriber() -> crate::config::RibSubscriber {
        let (rib_tx, _rib_rx) = mpsc::unbounded_channel();
        let (rib_inbound_tx, _inbound_rx) = mpsc::unbounded_channel();
        Box::leak(Box::new(_rib_rx));
        Box::leak(Box::new(_inbound_rx));
        // ProtoId allocator starts from 1 to avoid colliding with
        // the `ProtoId::from_raw(0)` baked into `test_ctx`.
        let next_proto_id = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(1));
        crate::config::RibSubscriber::for_test(rib_tx, rib_inbound_tx, next_proto_id)
    }

    /// Construct a Bgp with mock channels and an optional BFD
    /// client_tx. Returned alongside the BFD ClientReq receiver so
    /// the caller can assert what was sent.
    fn fresh_bgp_with_bfd() -> (Bgp, mpsc::UnboundedReceiver<ClientReq>) {
        let (ctx, rib_rx) = test_ctx();
        let (policy_tx, _policy_rx) = mpsc::unbounded_channel();
        let (bfd_client_tx, bfd_client_rx) = mpsc::unbounded_channel();
        let bgp = Bgp::new(
            ctx,
            rib_rx,
            test_rib_subscriber(),
            policy_tx,
            Some(bfd_client_tx),
            None,
            tokio::sync::mpsc::channel(1).0,
        );
        (bgp, bfd_client_rx)
    }

    /// `bfd enabled true` on a known iBGP neighbor (the default peer
    /// type) auto-infers multihop and subscribes on the 4784 port.
    #[tokio::test]
    async fn enable_sends_subscribe() {
        let (mut bgp, mut bfd_rx) = fresh_bgp_with_bfd();
        // Add the peer first (the callback only fires for known peers).
        config_peer(&mut bgp, arg_words(&["10.0.0.2"]), ConfigOp::Set).unwrap();
        // Now flip BFD on.
        config_peer_bfd_enable(&mut bgp, arg_words(&["10.0.0.2", "true"]), ConfigOp::Set).unwrap();

        let req = bfd_rx.try_recv().expect("BGP must send a ClientReq");
        match req {
            ClientReq::Subscribe {
                client,
                key,
                params,
                ..
            } => {
                assert_eq!(client, "bgp");
                assert_eq!(
                    key.remote,
                    IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                    "remote address mirrors the configured neighbor",
                );
                assert!(key.multihop, "iBGP default infers multihop (FRR-style)");
                assert_eq!(params.dst_port, BFD_MULTI_HOP_PORT);
                assert_eq!(params.min_ttl, BFD_MULTIHOP_DEFAULT_MIN_TTL);
                assert_eq!(key.ifindex, 0);
            }
            other => panic!("expected Subscribe, got {other:?}"),
        }
    }

    /// An eBGP neighbor with no override defaults to single-hop
    /// (port 3784, GTSM TTL floor of 255).
    #[tokio::test]
    async fn enable_ebgp_is_single_hop() {
        let (mut bgp, mut bfd_rx) = fresh_bgp_with_bfd();
        config_peer(&mut bgp, arg_words(&["10.0.0.5"]), ConfigOp::Set).unwrap();
        let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
        bgp.peers.get_mut(&addr).unwrap().peer_type = PeerType::EBGP;

        config_peer_bfd_enable(&mut bgp, arg_words(&["10.0.0.5", "true"]), ConfigOp::Set).unwrap();
        match bfd_rx.try_recv().expect("subscribe") {
            ClientReq::Subscribe { key, params, .. } => {
                assert!(!key.multihop, "eBGP without override is single-hop");
                assert_eq!(params.dst_port, BFD_SINGLE_HOP_PORT);
                assert_eq!(params.min_ttl, 255);
            }
            other => panic!("expected Subscribe, got {other:?}"),
        }
    }

    /// The `bfd` leaves are applied before `remote-as` in a commit, so they
    /// subscribe while a new peer is still iBGP by default. The
    /// remote-as that makes it eBGP re-keys the session to single-hop.
    #[tokio::test]
    async fn remote_as_after_bfd_enable_rekeys_the_hop_mode() {
        let (mut bgp, mut bfd_rx) = fresh_bgp_with_bfd();
        bgp.asn = 65001;
        config_peer(&mut bgp, arg_words(&["10.0.0.5"]), ConfigOp::Set).unwrap();
        config_peer_bfd_enable(&mut bgp, arg_words(&["10.0.0.5", "true"]), ConfigOp::Set).unwrap();
        let multihop = match bfd_rx.try_recv().expect("subscribe") {
            ClientReq::Subscribe { key, .. } => key,
            other => panic!("expected Subscribe, got {other:?}"),
        };
        assert!(multihop.multihop, "iBGP until remote-as lands");

        config_remote_as(&mut bgp, arg_words(&["10.0.0.5", "65002"]), ConfigOp::Set).unwrap();
        match bfd_rx.try_recv().expect("the re-key") {
            ClientReq::Rekey {
                old, new, params, ..
            } => {
                assert_eq!(old, multihop);
                assert!(!new.multihop, "eBGP is single-hop");
                assert_eq!(params.dst_port, BFD_SINGLE_HOP_PORT);
                assert_eq!(params.min_ttl, 255);
            }
            other => panic!("expected Rekey, got {other:?}"),
        }

        config_remote_as(&mut bgp, arg_words(&["10.0.0.5", "65002"]), ConfigOp::Set).unwrap();
        assert!(bfd_rx.try_recv().is_err(), "same type, no churn");
    }

    /// A single-hop session is keyed by the connected interface once the
    /// covering address is known, and `detect-offload` rides the params —
    /// both feed the XDP data plane. An address learned AFTER
    /// `bfd enable` re-keys the session (unsubscribe + resubscribe).
    #[tokio::test]
    async fn single_hop_key_carries_connected_ifindex_and_detect_offload() {
        let (mut bgp, mut bfd_rx) = fresh_bgp_with_bfd();
        config_peer(&mut bgp, arg_words(&["10.0.0.5"]), ConfigOp::Set).unwrap();
        let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
        bgp.peers.get_mut(&addr).unwrap().peer_type = PeerType::EBGP;

        // Enable before any address knowledge → ifindex 0, helper-less.
        config_peer_bfd_detect_offload(&mut bgp, arg_words(&["10.0.0.5", "true"]), ConfigOp::Set);
        config_peer_bfd_enable(&mut bgp, arg_words(&["10.0.0.5", "true"]), ConfigOp::Set).unwrap();
        match bfd_rx.try_recv().expect("initial subscribe") {
            ClientReq::Subscribe { key, params, .. } => {
                assert_eq!(key.ifindex, 0, "no connected info yet");
                assert!(params.detect_offload, "knob rides the params");
            }
            other => panic!("expected Subscribe, got {other:?}"),
        }

        // The covering interface address arrives → re-keyed onto ifindex 3.
        let net: ipnet::Ipv4Net = "10.0.0.1/24".parse().unwrap();
        bgp.connected_subnets.record(&crate::rib::link::LinkAddr {
            addr: ipnet::IpNet::V4(net),
            ifindex: 3,
            secondary: false,
            config: false,
            fib: true,
            ..Default::default()
        });
        bfd_reconcile_all(&mut bgp);

        match bfd_rx.try_recv().expect("the re-key") {
            ClientReq::Rekey {
                old, new, params, ..
            } => {
                assert_eq!(old.ifindex, 0, "from the stale key");
                assert_eq!(new.ifindex, 3, "keyed by the connected interface");
                assert!(params.detect_offload);
            }
            other => panic!("expected Rekey, got {other:?}"),
        }
    }

    /// `detect-offload` is single-hop only: a multihop session keeps
    /// `detect_offload: false` in its params (and ifindex 0) even when the
    /// leaf is set — mirroring the Echo gate.
    #[tokio::test]
    async fn detect_offload_inert_on_multihop() {
        let (mut bgp, mut bfd_rx) = fresh_bgp_with_bfd();
        config_peer(&mut bgp, arg_words(&["10.0.0.6"]), ConfigOp::Set).unwrap();
        // Default peer type is iBGP ⇒ inferred multihop.
        config_peer_bfd_detect_offload(&mut bgp, arg_words(&["10.0.0.6", "true"]), ConfigOp::Set);
        config_peer_bfd_enable(&mut bgp, arg_words(&["10.0.0.6", "true"]), ConfigOp::Set).unwrap();
        match bfd_rx.try_recv().expect("subscribe") {
            ClientReq::Subscribe { key, params, .. } => {
                assert!(key.multihop);
                assert_eq!(key.ifindex, 0, "multihop has no single egress");
                assert!(!params.detect_offload, "inert on multihop");
            }
            other => panic!("expected Subscribe, got {other:?}"),
        }
    }

    /// IOS-XR semantics: an async BFD session inherits the neighbor's
    /// `update-source` as its local address — order-independently, so
    /// setting update-source AFTER `bfd enable` rebuilds the session
    /// with the new local instead of leaving it stale at the wildcard.
    /// Regression: the update-source callback now re-runs `bfd_apply`.
    #[tokio::test]
    async fn bfd_inherits_update_source_after_enable() {
        let (mut bgp, mut bfd_rx) = fresh_bgp_with_bfd();
        config_peer(&mut bgp, arg_words(&["10.0.0.5"]), ConfigOp::Set).unwrap();

        // Enable BFD first → subscribe with the wildcard local.
        config_peer_bfd_enable(&mut bgp, arg_words(&["10.0.0.5", "true"]), ConfigOp::Set).unwrap();
        let first_key = match bfd_rx.try_recv().expect("initial subscribe") {
            ClientReq::Subscribe { key, .. } => {
                assert_eq!(
                    key.local,
                    IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    "no update-source ⇒ wildcard local",
                );
                key
            }
            other => panic!("expected Subscribe, got {other:?}"),
        };

        // Set update-source AFTER bfd is already enabled.
        config_transport_local_address(
            &mut bgp,
            arg_words(&["10.0.0.5", "10.0.0.100"]),
            ConfigOp::Set,
        )
        .unwrap();

        // The session is re-keyed from the stale wildcard local to the
        // update-source. Another local address is another session: BFD
        // ends the old one and starts a new one.
        match bfd_rx.try_recv().expect("re-key to the update-source") {
            ClientReq::Rekey { old, new: key, .. } => {
                assert_eq!(old, first_key, "from the wildcard-local session");
                assert!(!old.differs_only_by_interface(&key));
                assert_eq!(
                    key.local,
                    IpAddr::V4(Ipv4Addr::new(10, 0, 0, 100)),
                    "BFD local inherits update-source",
                );
                assert_eq!(key.remote, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)));
            }
            other => panic!("expected Subscribe, got {other:?}"),
        }
    }

    /// Clearing update-source on a BFD-enabled peer reverts the local
    /// address to the wildcard (the kernel then picks the source).
    #[tokio::test]
    async fn bfd_update_source_cleared_reverts_to_wildcard() {
        let (mut bgp, mut bfd_rx) = fresh_bgp_with_bfd();
        config_peer(&mut bgp, arg_words(&["10.0.0.5"]), ConfigOp::Set).unwrap();
        config_peer_bfd_enable(&mut bgp, arg_words(&["10.0.0.5", "true"]), ConfigOp::Set).unwrap();
        let _ = bfd_rx.try_recv().expect("initial wildcard subscribe");

        config_transport_local_address(
            &mut bgp,
            arg_words(&["10.0.0.5", "10.0.0.100"]),
            ConfigOp::Set,
        )
        .unwrap();
        let _ = bfd_rx.try_recv().expect("re-key to 10.0.0.100");

        // Delete update-source → session rebuilt with the wildcard local.
        config_transport_local_address(
            &mut bgp,
            arg_words(&["10.0.0.5", "10.0.0.100"]),
            ConfigOp::Delete,
        )
        .unwrap();
        match bfd_rx.try_recv().expect("re-key to the wildcard") {
            ClientReq::Rekey { old, new, .. } => {
                assert_eq!(old.local, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 100)));
                assert_eq!(
                    new.local,
                    IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    "cleared update-source ⇒ wildcard local again",
                );
            }
            other => panic!("expected Rekey, got {other:?}"),
        }
    }

    /// `bfd multihop true` forces multihop even on an eBGP neighbor,
    /// regardless of the order the leaves arrive within the commit
    /// (enable lands first, then the override) — the stale single-hop
    /// session is unsubscribed and replaced.
    #[tokio::test]
    async fn multihop_override_replaces_single_hop() {
        let (mut bgp, mut bfd_rx) = fresh_bgp_with_bfd();
        config_peer(&mut bgp, arg_words(&["10.0.0.6"]), ConfigOp::Set).unwrap();
        let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 6));
        bgp.peers.get_mut(&addr).unwrap().peer_type = PeerType::EBGP;

        // enable first → transient single-hop subscribe.
        config_peer_bfd_enable(&mut bgp, arg_words(&["10.0.0.6", "true"]), ConfigOp::Set).unwrap();
        match bfd_rx.try_recv().expect("initial subscribe") {
            ClientReq::Subscribe { key, .. } => assert!(!key.multihop),
            other => panic!("expected Subscribe, got {other:?}"),
        }

        // override arrives → re-key from single-hop to multihop.
        config_peer_bfd_multihop(&mut bgp, arg_words(&["10.0.0.6", "true"]), ConfigOp::Set)
            .unwrap();
        match bfd_rx.try_recv().expect("the re-key") {
            ClientReq::Rekey {
                old, new, params, ..
            } => {
                assert!(!old.multihop);
                assert!(new.multihop);
                assert_eq!(params.dst_port, BFD_MULTI_HOP_PORT);
            }
            other => panic!("expected Rekey, got {other:?}"),
        }
    }

    /// Flipping `bfd enable` back to false (or deleting it) sends an
    /// `Unsubscribe` for the same key.
    #[tokio::test]
    async fn disable_sends_unsubscribe() {
        let (mut bgp, mut bfd_rx) = fresh_bgp_with_bfd();
        config_peer(&mut bgp, arg_words(&["10.0.0.3"]), ConfigOp::Set).unwrap();
        config_peer_bfd_enable(&mut bgp, arg_words(&["10.0.0.3", "true"]), ConfigOp::Set).unwrap();
        let _ = bfd_rx.try_recv().expect("subscribe arrived first");

        config_peer_bfd_enable(&mut bgp, arg_words(&["10.0.0.3", "true"]), ConfigOp::Delete)
            .unwrap();
        let req = bfd_rx.try_recv().expect("unsubscribe must follow");
        match req {
            ClientReq::Unsubscribe { client, key } => {
                assert_eq!(client, "bgp");
                assert_eq!(key.remote, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)));
            }
            other => panic!("expected Unsubscribe, got {other:?}"),
        }
    }

    /// Deleting a neighbor whose session comes from the instance-wide
    /// `bfd enabled` sends an `Unsubscribe`: no per-neighbor leaf delete
    /// fires, and the reconcile only visits peers still present.
    #[tokio::test]
    async fn neighbor_delete_sends_unsubscribe() {
        let (mut bgp, mut bfd_rx) = fresh_bgp_with_bfd();
        config_peer(&mut bgp, arg_words(&["10.0.0.3"]), ConfigOp::Set).unwrap();
        config_bgp_bfd_enable(&mut bgp, arg_words(&["true"]), ConfigOp::Set).unwrap();
        let _ = bfd_rx.try_recv().expect("subscribe arrived first");

        config_peer(&mut bgp, arg_words(&["10.0.0.3"]), ConfigOp::Delete).unwrap();
        match bfd_rx.try_recv().expect("unsubscribe must follow") {
            ClientReq::Unsubscribe { client, key } => {
                assert_eq!(client, "bgp");
                assert_eq!(key.remote, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)));
            }
            other => panic!("expected Unsubscribe, got {other:?}"),
        }
    }

    /// If `bfd_client_tx` is None (BFD not spawned at BGP start time)
    /// the callback is a no-op — peer config still flips, but no
    /// ClientReq goes out.
    #[tokio::test]
    async fn enable_without_bfd_handle_is_noop() {
        let (ctx, rib_rx) = test_ctx();
        let (policy_tx, _policy_rx) = mpsc::unbounded_channel();
        let mut bgp = Bgp::new(
            ctx,
            rib_rx,
            test_rib_subscriber(),
            policy_tx,
            None,
            None,
            tokio::sync::mpsc::channel(1).0,
        );
        config_peer(&mut bgp, arg_words(&["10.0.0.4"]), ConfigOp::Set).unwrap();
        // No bfd handle to assert against; the call must not panic.
        config_peer_bfd_enable(&mut bgp, arg_words(&["10.0.0.4", "true"]), ConfigOp::Set).unwrap();

        let peer = bgp
            .peers
            .get(&IpAddr::V4(Ipv4Addr::new(10, 0, 0, 4)))
            .unwrap();
        assert_eq!(peer.config.bfd.enable, Some(true), "config bit still flips");
    }

    // -----------------------------------------------------------------
    // process_bfd_event teardown behaviour
    // -----------------------------------------------------------------

    use crate::bfd::inst::BfdEvent;
    use crate::bfd::session::StateChange;
    use crate::bgp::inst::Message;
    use crate::bgp::peer::Event as PeerEvent;
    use bfd_packet::{Diag, State};

    fn make_state_change(from: State, to: State) -> StateChange {
        StateChange {
            from,
            to,
            diag: Diag::None,
        }
    }

    fn make_event(remote: Ipv4Addr, from: State, to: State) -> BfdEvent {
        BfdEvent::StateChange {
            key: SessionKey {
                local: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                remote: IpAddr::V4(remote),
                ifindex: 0,
                multihop: false,
            },
            change: make_state_change(from, to),
        }
    }

    /// BFD going Up → Down for a known peer sends `Event::Stop` to
    /// the matching peer FSM (RFC 5882 §5 path-failure response).
    #[tokio::test]
    async fn bfd_down_triggers_event_stop() {
        let (mut bgp, _bfd_rx) = fresh_bgp_with_bfd();
        let addr = Ipv4Addr::new(10, 0, 0, 5);
        config_peer(&mut bgp, arg_words(&["10.0.0.5"]), ConfigOp::Set).unwrap();
        let peer_idx = bgp.peers.get(&IpAddr::V4(addr)).unwrap().ident;

        bgp.process_bfd_event(make_event(addr, State::Up, State::Down));

        let msg = bgp.rx.try_recv().expect("Event::Stop must be queued");
        match msg {
            Message::Event(idx, ev) => {
                assert_eq!(idx, peer_idx);
                assert!(matches!(ev, PeerEvent::Stop));
            }
            other => panic!("expected Message::Event(_, Stop), got {other:?}"),
        }
    }

    /// Synthetic Down→Down events emitted by `Bfd::subscribe` (so a
    /// new subscriber can act on the current state immediately) must
    /// NOT trigger teardown — there's no transition to react to.
    #[tokio::test]
    async fn synthetic_down_to_down_is_ignored() {
        let (mut bgp, _bfd_rx) = fresh_bgp_with_bfd();
        let addr = Ipv4Addr::new(10, 0, 0, 6);
        config_peer(&mut bgp, arg_words(&["10.0.0.6"]), ConfigOp::Set).unwrap();

        bgp.process_bfd_event(make_event(addr, State::Down, State::Down));
        assert!(
            bgp.rx.try_recv().is_err(),
            "synthetic Down→Down must not enqueue any message",
        );
    }

    /// BFD coming Up is informational — BGP doesn't need to do
    /// anything in particular (its own FSM is already running).
    #[tokio::test]
    async fn bfd_up_does_not_tear_down() {
        let (mut bgp, _bfd_rx) = fresh_bgp_with_bfd();
        let addr = Ipv4Addr::new(10, 0, 0, 7);
        config_peer(&mut bgp, arg_words(&["10.0.0.7"]), ConfigOp::Set).unwrap();

        bgp.process_bfd_event(make_event(addr, State::Init, State::Up));
        assert!(
            bgp.rx.try_recv().is_err(),
            "BFD Up must not enqueue any message",
        );
    }

    /// A Down event for a peer that no longer exists (raced against
    /// neighbor deletion) is logged but otherwise ignored — no
    /// panic, no spurious Event::Stop.
    #[tokio::test]
    async fn bfd_down_for_unknown_peer_is_noop() {
        let (mut bgp, _bfd_rx) = fresh_bgp_with_bfd();
        bgp.process_bfd_event(make_event(
            Ipv4Addr::new(10, 99, 99, 99),
            State::Up,
            State::Down,
        ));
        assert!(bgp.rx.try_recv().is_err());
    }

    fn peer_allowas_in(bgp: &Bgp, addr: &str) -> Option<AllowAsIn> {
        bgp.peers
            .get(&addr.parse().unwrap())
            .unwrap()
            .config
            .allowas_in
    }

    /// Bare `allowas-in` (presence container, no child) enables the
    /// relaxation with the default occurrence budget of 3.
    #[tokio::test]
    async fn allowas_in_bare_defaults_to_three() {
        let (mut bgp, _rx) = fresh_bgp_with_bfd();
        config_peer(&mut bgp, arg_words(&["10.0.0.2"]), ConfigOp::Set).unwrap();
        config_allowas_in(&mut bgp, arg_words(&["10.0.0.2"]), ConfigOp::Set).unwrap();
        assert_eq!(peer_allowas_in(&bgp, "10.0.0.2"), Some(AllowAsIn::Count(3)));
    }

    /// `allowas-in count <n>` overrides the budget; `delete` reverts to
    /// the default while the container stays enabled.
    #[tokio::test]
    async fn allowas_in_count_sets_and_reverts() {
        let (mut bgp, _rx) = fresh_bgp_with_bfd();
        config_peer(&mut bgp, arg_words(&["10.0.0.2"]), ConfigOp::Set).unwrap();
        config_allowas_in_count(&mut bgp, arg_words(&["10.0.0.2", "5"]), ConfigOp::Set).unwrap();
        assert_eq!(peer_allowas_in(&bgp, "10.0.0.2"), Some(AllowAsIn::Count(5)));
        config_allowas_in_count(&mut bgp, arg_words(&["10.0.0.2", "5"]), ConfigOp::Delete).unwrap();
        assert_eq!(peer_allowas_in(&bgp, "10.0.0.2"), Some(AllowAsIn::Count(3)));
    }

    /// `allowas-in origin` selects origin-only mode.
    #[tokio::test]
    async fn allowas_in_origin_mode() {
        let (mut bgp, _rx) = fresh_bgp_with_bfd();
        config_peer(&mut bgp, arg_words(&["10.0.0.2"]), ConfigOp::Set).unwrap();
        config_allowas_in_origin(&mut bgp, arg_words(&["10.0.0.2"]), ConfigOp::Set).unwrap();
        assert_eq!(peer_allowas_in(&bgp, "10.0.0.2"), Some(AllowAsIn::Origin));
    }

    /// Deleting the presence container disables allowas-in entirely.
    #[tokio::test]
    async fn allowas_in_delete_disables() {
        let (mut bgp, _rx) = fresh_bgp_with_bfd();
        config_peer(&mut bgp, arg_words(&["10.0.0.2"]), ConfigOp::Set).unwrap();
        config_allowas_in(&mut bgp, arg_words(&["10.0.0.2"]), ConfigOp::Set).unwrap();
        config_allowas_in(&mut bgp, arg_words(&["10.0.0.2"]), ConfigOp::Delete).unwrap();
        assert_eq!(peer_allowas_in(&bgp, "10.0.0.2"), None);
    }

    /// The presence callback must not clobber a `count`/`origin` that
    /// landed first in the same commit (callbacks are order-independent).
    #[tokio::test]
    async fn allowas_in_presence_does_not_clobber_count() {
        let (mut bgp, _rx) = fresh_bgp_with_bfd();
        config_peer(&mut bgp, arg_words(&["10.0.0.2"]), ConfigOp::Set).unwrap();
        // Child leaf fires before the presence container.
        config_allowas_in_count(&mut bgp, arg_words(&["10.0.0.2", "7"]), ConfigOp::Set).unwrap();
        config_allowas_in(&mut bgp, arg_words(&["10.0.0.2"]), ConfigOp::Set).unwrap();
        assert_eq!(peer_allowas_in(&bgp, "10.0.0.2"), Some(AllowAsIn::Count(7)));
    }

    fn peer_as_override(bgp: &Bgp, addr: &str) -> bool {
        bgp.peers
            .get(&addr.parse().unwrap())
            .unwrap()
            .config
            .as_override
    }

    /// `as-override` defaults off and the presence container turns it on.
    #[tokio::test]
    async fn as_override_set_enables() {
        let (mut bgp, _rx) = fresh_bgp_with_bfd();
        config_peer(&mut bgp, arg_words(&["10.0.0.2"]), ConfigOp::Set).unwrap();
        assert!(!peer_as_override(&bgp, "10.0.0.2"));
        config_as_override(&mut bgp, arg_words(&["10.0.0.2"]), ConfigOp::Set).unwrap();
        assert!(peer_as_override(&bgp, "10.0.0.2"));
    }

    /// Deleting the presence container turns `as-override` back off.
    #[tokio::test]
    async fn as_override_delete_disables() {
        let (mut bgp, _rx) = fresh_bgp_with_bfd();
        config_peer(&mut bgp, arg_words(&["10.0.0.2"]), ConfigOp::Set).unwrap();
        config_as_override(&mut bgp, arg_words(&["10.0.0.2"]), ConfigOp::Set).unwrap();
        config_as_override(&mut bgp, arg_words(&["10.0.0.2"]), ConfigOp::Delete).unwrap();
        assert!(!peer_as_override(&bgp, "10.0.0.2"));
    }

    fn peer_remove_private_as(bgp: &Bgp, addr: &str) -> Option<RemovePrivateAs> {
        bgp.peers
            .get(&addr.parse().unwrap())
            .unwrap()
            .config
            .remove_private_as
    }

    /// The bare presence container enables the feature with both
    /// modifiers off (FRR's plain `remove-private-AS`).
    #[tokio::test]
    async fn remove_private_as_set_enables_bare() {
        let (mut bgp, _rx) = fresh_bgp_with_bfd();
        config_peer(&mut bgp, arg_words(&["10.0.0.2"]), ConfigOp::Set).unwrap();
        assert_eq!(peer_remove_private_as(&bgp, "10.0.0.2"), None);
        config_remove_private_as(&mut bgp, arg_words(&["10.0.0.2"]), ConfigOp::Set).unwrap();
        assert_eq!(
            peer_remove_private_as(&bgp, "10.0.0.2"),
            Some(RemovePrivateAs {
                all: false,
                replace_as: false
            })
        );
    }

    /// `all` and `replace-as` arriving in either order both land, and
    /// neither child clobbers the other or the container. Mirrors the
    /// order-independence the BGP commit pipeline relies on.
    #[tokio::test]
    async fn remove_private_as_modifiers_compose_order_independent() {
        let (mut bgp, _rx) = fresh_bgp_with_bfd();
        config_peer(&mut bgp, arg_words(&["10.0.0.2"]), ConfigOp::Set).unwrap();
        // Child callbacks arrive before the container set — `get_or_insert`
        // must seed it rather than no-op.
        config_remove_private_as_replace_as(&mut bgp, arg_words(&["10.0.0.2"]), ConfigOp::Set)
            .unwrap();
        config_remove_private_as_all(&mut bgp, arg_words(&["10.0.0.2"]), ConfigOp::Set).unwrap();
        config_remove_private_as(&mut bgp, arg_words(&["10.0.0.2"]), ConfigOp::Set).unwrap();
        assert_eq!(
            peer_remove_private_as(&bgp, "10.0.0.2"),
            Some(RemovePrivateAs {
                all: true,
                replace_as: true
            })
        );
    }

    /// Deleting a single modifier reverts just that modifier; deleting
    /// the container disables the whole feature.
    #[tokio::test]
    async fn remove_private_as_partial_then_full_delete() {
        let (mut bgp, _rx) = fresh_bgp_with_bfd();
        config_peer(&mut bgp, arg_words(&["10.0.0.2"]), ConfigOp::Set).unwrap();
        config_remove_private_as(&mut bgp, arg_words(&["10.0.0.2"]), ConfigOp::Set).unwrap();
        config_remove_private_as_all(&mut bgp, arg_words(&["10.0.0.2"]), ConfigOp::Set).unwrap();
        config_remove_private_as_replace_as(&mut bgp, arg_words(&["10.0.0.2"]), ConfigOp::Set)
            .unwrap();

        // Drop just `all`; the container and `replace-as` stay.
        config_remove_private_as_all(&mut bgp, arg_words(&["10.0.0.2"]), ConfigOp::Delete).unwrap();
        assert_eq!(
            peer_remove_private_as(&bgp, "10.0.0.2"),
            Some(RemovePrivateAs {
                all: false,
                replace_as: true
            })
        );

        // Drop the whole container.
        config_remove_private_as(&mut bgp, arg_words(&["10.0.0.2"]), ConfigOp::Delete).unwrap();
        assert_eq!(peer_remove_private_as(&bgp, "10.0.0.2"), None);
    }

    fn peer_enforce_first_as(bgp: &Bgp, addr: &str) -> bool {
        bgp.peers
            .get(&addr.parse().unwrap())
            .unwrap()
            .config
            .enforce_first_as
    }

    /// `enforce-first-as` defaults off and the presence container turns
    /// it on.
    #[tokio::test]
    async fn enforce_first_as_set_enables() {
        let (mut bgp, _rx) = fresh_bgp_with_bfd();
        config_peer(&mut bgp, arg_words(&["10.0.0.2"]), ConfigOp::Set).unwrap();
        assert!(!peer_enforce_first_as(&bgp, "10.0.0.2"));
        config_enforce_first_as(&mut bgp, arg_words(&["10.0.0.2"]), ConfigOp::Set).unwrap();
        assert!(peer_enforce_first_as(&bgp, "10.0.0.2"));
    }

    /// Deleting the presence container turns `enforce-first-as` back off.
    #[tokio::test]
    async fn enforce_first_as_delete_disables() {
        let (mut bgp, _rx) = fresh_bgp_with_bfd();
        config_peer(&mut bgp, arg_words(&["10.0.0.2"]), ConfigOp::Set).unwrap();
        config_enforce_first_as(&mut bgp, arg_words(&["10.0.0.2"]), ConfigOp::Set).unwrap();
        config_enforce_first_as(&mut bgp, arg_words(&["10.0.0.2"]), ConfigOp::Delete).unwrap();
        assert!(!peer_enforce_first_as(&bgp, "10.0.0.2"));
    }

    fn peer_rs_client(bgp: &Bgp, addr: &str) -> bool {
        bgp.peers
            .get(&addr.parse().unwrap())
            .unwrap()
            .config
            .route_server_client
    }

    /// `route-server-client` defaults off; the presence container turns
    /// it on and its delete turns it back off.
    #[tokio::test]
    async fn route_server_client_set_and_delete() {
        let (mut bgp, _rx) = fresh_bgp_with_bfd();
        config_peer(&mut bgp, arg_words(&["10.0.0.2"]), ConfigOp::Set).unwrap();
        assert!(!peer_rs_client(&bgp, "10.0.0.2"));
        config_route_server_client(&mut bgp, arg_words(&["10.0.0.2"]), ConfigOp::Set).unwrap();
        assert!(peer_rs_client(&bgp, "10.0.0.2"));
        config_route_server_client(&mut bgp, arg_words(&["10.0.0.2"]), ConfigOp::Delete).unwrap();
        assert!(!peer_rs_client(&bgp, "10.0.0.2"));
    }

    fn peer_otc(bgp: &Bgp, addr: &str) -> Option<OtcLocalRole> {
        bgp.peers
            .get(&addr.parse().unwrap())
            .unwrap()
            .config
            .otc_local_role
    }

    /// `otc-local-role <role>` seeds a loose entry, `strict` toggles the
    /// mode, a second role is refused, and deletes are keyed.
    #[tokio::test]
    async fn otc_local_role_set_strict_refuse_and_delete() {
        use bgp_packet::BgpRole;
        let (mut bgp, _rx) = fresh_bgp_with_bfd();
        config_peer(&mut bgp, arg_words(&["10.0.0.2"]), ConfigOp::Set).unwrap();
        assert_eq!(peer_otc(&bgp, "10.0.0.2"), None);

        config_otc_local_role(
            &mut bgp,
            arg_words(&["10.0.0.2", "customer"]),
            ConfigOp::Set,
        )
        .unwrap();
        assert_eq!(
            peer_otc(&bgp, "10.0.0.2"),
            Some(OtcLocalRole {
                role: BgpRole::Customer,
                strict: false
            })
        );

        config_otc_local_role_strict(
            &mut bgp,
            arg_words(&["10.0.0.2", "customer"]),
            ConfigOp::Set,
        )
        .unwrap();
        assert_eq!(peer_otc(&bgp, "10.0.0.2").map(|r| r.strict), Some(true));

        // Single-instance: a different role is refused, the first stays.
        assert!(
            config_otc_local_role(
                &mut bgp,
                arg_words(&["10.0.0.2", "provider"]),
                ConfigOp::Set
            )
            .is_none()
        );
        assert_eq!(
            peer_otc(&bgp, "10.0.0.2").map(|r| r.role),
            Some(BgpRole::Customer)
        );

        // Strict off again.
        config_otc_local_role_strict(
            &mut bgp,
            arg_words(&["10.0.0.2", "customer"]),
            ConfigOp::Delete,
        )
        .unwrap();
        assert_eq!(peer_otc(&bgp, "10.0.0.2").map(|r| r.strict), Some(false));

        // A keyed delete naming another role is a no-op; the matching
        // (or unkeyed) delete clears the entry.
        config_otc_local_role(
            &mut bgp,
            arg_words(&["10.0.0.2", "provider"]),
            ConfigOp::Delete,
        )
        .unwrap();
        assert!(peer_otc(&bgp, "10.0.0.2").is_some());
        config_otc_local_role(&mut bgp, arg_words(&["10.0.0.2"]), ConfigOp::Delete).unwrap();
        assert_eq!(peer_otc(&bgp, "10.0.0.2"), None);
    }

    /// The `strict` leaf landing before the list node within a commit
    /// seeds the entry; a strict delete on an absent entry seeds nothing.
    #[tokio::test]
    async fn otc_local_role_strict_leaf_seeds_but_never_resurrects() {
        use bgp_packet::BgpRole;
        let (mut bgp, _rx) = fresh_bgp_with_bfd();
        config_peer(&mut bgp, arg_words(&["10.0.0.2"]), ConfigOp::Set).unwrap();
        config_otc_local_role_strict(
            &mut bgp,
            arg_words(&["10.0.0.2", "provider"]),
            ConfigOp::Set,
        )
        .unwrap();
        assert_eq!(
            peer_otc(&bgp, "10.0.0.2"),
            Some(OtcLocalRole {
                role: BgpRole::Provider,
                strict: true
            })
        );
        config_otc_local_role(
            &mut bgp,
            arg_words(&["10.0.0.2", "provider"]),
            ConfigOp::Delete,
        )
        .unwrap();
        config_otc_local_role_strict(
            &mut bgp,
            arg_words(&["10.0.0.2", "provider"]),
            ConfigOp::Delete,
        )
        .unwrap();
        assert_eq!(peer_otc(&bgp, "10.0.0.2"), None);
    }

    fn peer_attach_unknown(bgp: &Bgp, addr: &str) -> Option<UnknownAttr> {
        bgp.peers
            .get(&addr.parse().unwrap())
            .unwrap()
            .config
            .attach_unknown_attr
            .clone()
    }

    /// The `attach-unknown-attribute` debug knob parses the compact
    /// `<type>:<flags>:<value-hex>` spec onto the peer; delete clears it.
    #[tokio::test]
    async fn attach_unknown_attr_set_and_delete() {
        let (mut bgp, _rx) = fresh_bgp_with_bfd();
        config_peer(&mut bgp, arg_words(&["10.0.0.2"]), ConfigOp::Set).unwrap();
        assert!(peer_attach_unknown(&bgp, "10.0.0.2").is_none());

        config_attach_unknown_attribute(
            &mut bgp,
            arg_words(&["10.0.0.2", "250:192:deadbeef"]),
            ConfigOp::Set,
        )
        .unwrap();
        let u = peer_attach_unknown(&bgp, "10.0.0.2").expect("attr set");
        assert_eq!(u.type_code, 250);
        assert_eq!(u.flags, 192);
        assert!(u.is_optional() && u.is_transitive());
        assert_eq!(u.value, vec![0xde, 0xad, 0xbe, 0xef]);

        config_attach_unknown_attribute(&mut bgp, arg_words(&["10.0.0.2"]), ConfigOp::Delete)
            .unwrap();
        assert!(peer_attach_unknown(&bgp, "10.0.0.2").is_none());
    }

    /// Spec parsing: empty value is a zero-length attribute; odd-length
    /// hex and non-numeric fields are rejected.
    #[test]
    fn attach_unknown_attr_spec_parsing() {
        let z = parse_attach_unknown_attr("251:128:").expect("empty value ok");
        assert_eq!(z.type_code, 251);
        assert_eq!(z.flags, 128);
        assert!(z.value.is_empty());

        assert!(
            parse_attach_unknown_attr("250:192:dea").is_none(),
            "odd hex"
        );
        assert!(
            parse_attach_unknown_attr("999:0:00").is_none(),
            "type > 255"
        );
        assert!(
            parse_attach_unknown_attr("250:xx:00").is_none(),
            "bad flags"
        );
        assert!(
            parse_attach_unknown_attr("250:192").is_none(),
            "missing value"
        );
    }
}

#[cfg(test)]
mod neighbor_group_wiring_tests {
    //! End-to-end exercise of the neighbor-group inheritance callback
    //! paths for the static-peer resolver, the reactive sweep on group
    //! remote-as Set/Delete, and the group-level delete cascade. Asserts
    //! the user-observable
    //! state after each callback rather than the internal sweep
    //! decision — the decision matrix itself is unit-tested in
    //! `neighbor_group::tests`.

    use std::collections::VecDeque;
    use std::net::{IpAddr, Ipv4Addr};

    use tokio::sync::mpsc;

    use super::super::neighbor_group::{config_neighbor_group, config_neighbor_group_remote_as};
    use super::*;

    pub(super) fn arg_words(parts: &[&str]) -> Args {
        Args(
            parts
                .iter()
                .map(|s| (*s).to_string())
                .collect::<VecDeque<_>>(),
        )
    }

    /// Parked `ProtoContext` plus its `rib_rx` half. Mirror of the
    /// helper in `bfd_wiring_tests` — duplicated here so the two
    /// test modules stay independent.
    fn test_ctx() -> (
        crate::context::ProtoContext,
        mpsc::UnboundedReceiver<crate::rib::api::RibRx>,
    ) {
        let (inbound_tx, _inbound_rx) = mpsc::unbounded_channel();
        let (_rib_rx_tx, rib_rx) = mpsc::unbounded_channel();
        let client = crate::rib::client::RibClient::new(
            inbound_tx,
            crate::rib::client::ProtoId::from_raw(0),
        );
        Box::leak(Box::new(_inbound_rx));
        let ctx = crate::context::ProtoContext::default_table(client);
        (ctx, rib_rx)
    }

    fn test_rib_subscriber() -> crate::config::RibSubscriber {
        let (rib_tx, _rib_rx) = mpsc::unbounded_channel();
        let (rib_inbound_tx, _inbound_rx) = mpsc::unbounded_channel();
        Box::leak(Box::new(_rib_rx));
        Box::leak(Box::new(_inbound_rx));
        let next_proto_id = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(1));
        crate::config::RibSubscriber::for_test(rib_tx, rib_inbound_tx, next_proto_id)
    }

    pub(super) fn fresh_bgp() -> Bgp {
        let (ctx, rib_rx) = test_ctx();
        let (policy_tx, _policy_rx) = mpsc::unbounded_channel();
        Box::leak(Box::new(_policy_rx));
        Bgp::new(
            ctx,
            rib_rx,
            test_rib_subscriber(),
            policy_tx,
            None,
            None,
            tokio::sync::mpsc::channel(1).0,
        )
    }

    /// Like [`fresh_bgp`], but wires a real BFD `client_tx` and returns
    /// its receiver so a test can assert what BGP subscribed to BFD.
    fn fresh_bgp_with_bfd() -> (Bgp, mpsc::UnboundedReceiver<ClientReq>) {
        let (ctx, rib_rx) = test_ctx();
        let (policy_tx, _policy_rx) = mpsc::unbounded_channel();
        Box::leak(Box::new(_policy_rx));
        let (bfd_client_tx, bfd_client_rx) = mpsc::unbounded_channel();
        let bgp = Bgp::new(
            ctx,
            rib_rx,
            test_rib_subscriber(),
            policy_tx,
            Some(bfd_client_tx),
            None,
            tokio::sync::mpsc::channel(1).0,
        );
        (bgp, bfd_client_rx)
    }

    fn peer_addr() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))
    }

    /// Drain `bgp.rx`, returning the peer-ident of every queued
    /// `Event::Stop`. Other event variants are ignored.
    pub(super) fn drain_stop_events(bgp: &mut Bgp) -> Vec<usize> {
        use crate::bgp::inst::Message;
        use crate::bgp::peer::Event;
        let mut out = Vec::new();
        while let Ok(msg) = bgp.rx.try_recv() {
            if let Message::Event(ident, Event::Stop) = msg {
                out.push(ident);
            }
        }
        out
    }

    /// Group defined first, then peer attaches to it: the resolver
    /// pulls the asn off the group, marks inheritance, and starts
    /// the peer.
    #[tokio::test]
    async fn group_first_then_peer_resolves_and_starts() {
        let mut bgp = fresh_bgp();
        config_neighbor_group(&mut bgp, arg_words(&["RR"]), ConfigOp::Set).unwrap();
        config_neighbor_group_remote_as(&mut bgp, arg_words(&["RR", "65000"]), ConfigOp::Set)
            .unwrap();
        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        config_peer_neighbor_group(&mut bgp, arg_words(&["10.0.0.1", "RR"]), ConfigOp::Set)
            .unwrap();

        let peer = bgp.peers.get(&peer_addr()).expect("peer exists");
        assert_eq!(peer.remote_as, 65000);
        assert!(peer.config.remote_as_inherited);
        assert!(peer.active, "peer.start() must have fired");
    }

    /// `ttl-security` is a presence flag: Set turns it on, Delete
    /// turns it off, and a change to an already-established session is
    /// bounced (`Event::Stop`) so the new TTL policy applies on the
    /// reconnect. A no-op Set must not bounce.
    #[tokio::test]
    async fn ttl_security_toggles_field_and_bounces_live_session() {
        use crate::bgp::peer::State;
        let mut bgp = fresh_bgp();
        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        config_remote_as(&mut bgp, arg_words(&["10.0.0.1", "65001"]), ConfigOp::Set).unwrap();
        let _ = drain_stop_events(&mut bgp);

        // Pretend the session is established so a toggle must bounce.
        bgp.peers.get_mut(&peer_addr()).unwrap().state = State::Established;

        // Enable: field set + one Event::Stop queued.
        config_ttl_security(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        assert!(
            bgp.peers
                .get(&peer_addr())
                .unwrap()
                .config
                .transport
                .ttl_security,
            "set must enable the flag",
        );
        assert_eq!(
            drain_stop_events(&mut bgp).len(),
            1,
            "enabling on a live session must bounce it",
        );

        // The bounce is modeled only as a queued event in the unit
        // harness, so the state is still Established. Idempotent set:
        // no change, no bounce.
        config_ttl_security(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        assert!(
            drain_stop_events(&mut bgp).is_empty(),
            "a no-op set must not bounce the session",
        );

        // Disable: field cleared + one Event::Stop queued.
        config_ttl_security(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Delete).unwrap();
        assert!(
            !bgp.peers
                .get(&peer_addr())
                .unwrap()
                .config
                .transport
                .ttl_security,
            "delete must clear the flag",
        );
        assert_eq!(
            drain_stop_events(&mut bgp).len(),
            1,
            "disabling on a live session must bounce it",
        );
    }

    /// A peer still Idle (never connected) must not be bounced when
    /// ttl-security is set during initial config — the flag is stored
    /// and the first connect picks it up.
    #[tokio::test]
    async fn ttl_security_on_idle_peer_does_not_bounce() {
        let mut bgp = fresh_bgp();
        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        config_remote_as(&mut bgp, arg_words(&["10.0.0.1", "65001"]), ConfigOp::Set).unwrap();
        let _ = drain_stop_events(&mut bgp);

        config_ttl_security(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        assert!(
            bgp.peers
                .get(&peer_addr())
                .unwrap()
                .config
                .transport
                .ttl_security,
            "flag must still be stored on an Idle peer",
        );
        assert!(
            drain_stop_events(&mut bgp).is_empty(),
            "an Idle peer must not be bounced",
        );
    }

    /// Build a `LinkAddr` for an interface prefix (e.g. `"10.0.0.1/24"`).
    fn link_addr(cidr: &str) -> crate::rib::link::LinkAddr {
        crate::rib::link::LinkAddr {
            addr: cidr.parse().unwrap(),
            ifindex: 2,
            secondary: false,
            config: false,
            fib: true,
            ..Default::default()
        }
    }

    /// Like [`link_addr`] but on a caller-chosen interface.
    fn link_addr_on(cidr: &str, ifindex: u32) -> crate::rib::link::LinkAddr {
        crate::rib::link::LinkAddr {
            ifindex,
            ..link_addr(cidr)
        }
    }

    /// Drain `bgp.rx`, returning the peer-ident of every queued
    /// `Event::Start`. Other event variants are ignored.
    fn drain_start_events(bgp: &mut Bgp) -> Vec<usize> {
        use crate::bgp::inst::Message;
        use crate::bgp::peer::Event;
        let mut out = Vec::new();
        while let Ok(msg) = bgp.rx.try_recv() {
            if let Message::Event(ident, Event::Start) = msg {
                out.push(ident);
            }
        }
        out
    }

    /// `as-sets-withdraw` is a default-ON global boolean (RFC 9774):
    /// Set false opts out, Set true re-enables, and Delete restores the
    /// default (true).
    #[tokio::test]
    async fn as_sets_withdraw_knob_transitions() {
        let mut bgp = fresh_bgp();
        assert!(bgp.as_sets_withdraw, "must default to enabled");

        config_as_sets_withdraw(&mut bgp, arg_words(&["false"]), ConfigOp::Set).unwrap();
        assert!(!bgp.as_sets_withdraw, "set false must opt out");

        config_as_sets_withdraw(&mut bgp, arg_words(&["true"]), ConfigOp::Set).unwrap();
        assert!(bgp.as_sets_withdraw, "set true must re-enable");

        config_as_sets_withdraw(&mut bgp, arg_words(&["false"]), ConfigOp::Set).unwrap();
        config_as_sets_withdraw(&mut bgp, arg_words(&["false"]), ConfigOp::Delete).unwrap();
        assert!(
            bgp.as_sets_withdraw,
            "delete must restore the default (true)",
        );
    }

    /// `fast-external-failover` is a default-ON global boolean (IOS-XR
    /// `bgp fast-external-fallover` parity): Set false disables, Set
    /// true re-enables, and Delete restores the default (true) rather
    /// than clearing to false. Flipping the knob never bounces
    /// sessions — it only changes how a future link-down is handled.
    #[tokio::test]
    async fn fast_external_failover_knob_transitions() {
        use crate::bgp::peer::State;
        let mut bgp = fresh_bgp();
        assert!(bgp.fast_external_failover, "must default to enabled");

        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        config_remote_as(&mut bgp, arg_words(&["10.0.0.1", "65001"]), ConfigOp::Set).unwrap();
        let _ = drain_stop_events(&mut bgp);
        bgp.peers.get_mut(&peer_addr()).unwrap().state = State::Established;

        config_global_fast_external_failover(&mut bgp, arg_words(&["false"]), ConfigOp::Set)
            .unwrap();
        assert!(!bgp.fast_external_failover, "set false must disable");

        config_global_fast_external_failover(&mut bgp, arg_words(&["true"]), ConfigOp::Set)
            .unwrap();
        assert!(bgp.fast_external_failover, "set true must re-enable");

        config_global_fast_external_failover(&mut bgp, arg_words(&["false"]), ConfigOp::Set)
            .unwrap();
        config_global_fast_external_failover(&mut bgp, arg_words(&["false"]), ConfigOp::Delete)
            .unwrap();
        assert!(
            bgp.fast_external_failover,
            "delete must restore the default (true)",
        );

        assert!(
            drain_stop_events(&mut bgp).is_empty(),
            "knob flips must not bounce sessions",
        );
    }

    /// Park a configured peer in a chosen FSM state, returning its ident.
    fn park_peer(bgp: &mut Bgp, addr: &str, state: crate::bgp::peer::State) -> usize {
        let ip: IpAddr = addr.parse().unwrap();
        let peer = bgp.peers.get_mut(&ip).unwrap();
        peer.state = state;
        peer.ident
    }

    /// `RibRx::LinkDown` resets exactly the non-Idle single-hop eBGP
    /// peers whose session rides the downed interface: `ebgp-multihop`,
    /// iBGP and other-interface peers survive; with the knob off nobody
    /// is reset. `RibRx::LinkUp` re-kicks parked (Idle/Active) peers on
    /// that interface with `Event::Start`.
    #[tokio::test]
    async fn fast_external_failover_sweep_selection() {
        use crate::bgp::peer::State;
        use crate::rib::api::RibRx;
        let mut bgp = fresh_bgp();
        config_global_asn(&mut bgp, arg_words(&["65000"]), ConfigOp::Set).unwrap();

        // Two connected subnets: 10.0.3.0/24 on ifindex 3, 10.0.4.0/24 on 4.
        bgp.connected_subnets
            .record(&link_addr_on("10.0.3.1/24", 3));
        bgp.connected_subnets
            .record(&link_addr_on("10.0.4.1/24", 4));

        for (addr, remote_as) in [
            ("10.0.3.2", "65001"), // single-hop eBGP on ifindex 3 — the victim
            ("10.0.3.3", "65001"), // eBGP but multihop — survives
            ("10.0.3.4", "65000"), // iBGP on ifindex 3 — survives
            ("10.0.4.2", "65001"), // single-hop eBGP on ifindex 4 — survives
        ] {
            config_peer(&mut bgp, arg_words(&[addr]), ConfigOp::Set).unwrap();
            config_remote_as(&mut bgp, arg_words(&[addr, remote_as]), ConfigOp::Set).unwrap();
        }
        config_ebgp_multihop(&mut bgp, arg_words(&["10.0.3.3", "2"]), ConfigOp::Set).unwrap();
        let _ = drain_stop_events(&mut bgp);
        let _ = drain_start_events(&mut bgp);

        let victim = park_peer(&mut bgp, "10.0.3.2", State::Established);
        park_peer(&mut bgp, "10.0.3.3", State::Established);
        park_peer(&mut bgp, "10.0.3.4", State::Established);
        park_peer(&mut bgp, "10.0.4.2", State::Established);

        bgp.process_rib_msg(RibRx::LinkDown(3));
        assert_eq!(
            drain_stop_events(&mut bgp),
            vec![victim],
            "exactly the single-hop eBGP peer on the downed interface must be reset",
        );

        // LinkUp re-kicks a parked peer on that interface; Established
        // peers are left alone.
        park_peer(&mut bgp, "10.0.3.2", State::Active);
        bgp.process_rib_msg(RibRx::LinkUp(3));
        assert_eq!(
            drain_start_events(&mut bgp),
            vec![victim],
            "LinkUp must re-kick the parked peer (and only it)",
        );

        // Knob off: even an eligible peer survives its interface going down.
        config_global_fast_external_failover(&mut bgp, arg_words(&["false"]), ConfigOp::Set)
            .unwrap();
        bgp.process_rib_msg(RibRx::LinkDown(4));
        assert!(
            drain_stop_events(&mut bgp).is_empty(),
            "knob off must disable the failover sweep",
        );
    }

    /// The link-down sweep prefers the ifindex pinned at session
    /// establish over live subnet resolution, so a session whose
    /// connected address was already deleted (AddrDel raced ahead of
    /// LinkDown) is still reset — and only by the pinned interface.
    #[tokio::test]
    async fn fast_external_failover_uses_pinned_session_ifindex() {
        use crate::bgp::peer::State;
        use crate::rib::api::RibRx;
        let mut bgp = fresh_bgp();
        config_global_asn(&mut bgp, arg_words(&["65000"]), ConfigOp::Set).unwrap();
        config_peer(&mut bgp, arg_words(&["10.0.3.2"]), ConfigOp::Set).unwrap();
        config_remote_as(&mut bgp, arg_words(&["10.0.3.2", "65001"]), ConfigOp::Set).unwrap();
        let _ = drain_stop_events(&mut bgp);

        // No connected-subnet knowledge at all — live resolution has
        // nothing to offer; only the pinned mapping can match.
        let victim = park_peer(&mut bgp, "10.0.3.2", State::Established);
        let ip: IpAddr = "10.0.3.2".parse().unwrap();
        bgp.peers.get_mut(&ip).unwrap().session_ifindex = Some(3);

        bgp.process_rib_msg(RibRx::LinkDown(4));
        assert!(
            drain_stop_events(&mut bgp).is_empty(),
            "a different interface going down must not reset the peer",
        );
        bgp.process_rib_msg(RibRx::LinkDown(3));
        assert_eq!(
            drain_stop_events(&mut bgp),
            vec![victim],
            "the pinned ifindex must drive the reset",
        );
    }

    /// Reset initiators park the session-down cause on the peer just
    /// before sending `Event::Stop`: the fast-external-failover sweep
    /// parks `InterfaceDown`, `clear … hard` parks `AdminReset`. (The
    /// FSM consumes the parked cause into `last_reset` when the
    /// session actually leaves Established.)
    #[tokio::test]
    async fn reset_initiators_park_down_reason() {
        use crate::bgp::peer::{BgpClearOp, PeerDownReason, State, clear_bgp_action};
        use crate::rib::api::RibRx;
        let mut bgp = fresh_bgp();
        config_global_asn(&mut bgp, arg_words(&["65000"]), ConfigOp::Set).unwrap();
        config_peer(&mut bgp, arg_words(&["10.0.3.2"]), ConfigOp::Set).unwrap();
        config_remote_as(&mut bgp, arg_words(&["10.0.3.2", "65001"]), ConfigOp::Set).unwrap();
        bgp.connected_subnets
            .record(&link_addr_on("10.0.3.1/24", 3));
        let _ = drain_stop_events(&mut bgp);
        park_peer(&mut bgp, "10.0.3.2", State::Established);
        let ip: IpAddr = "10.0.3.2".parse().unwrap();

        bgp.process_rib_msg(RibRx::LinkDown(3));
        assert_eq!(
            bgp.peers.get(&ip).unwrap().down_reason,
            Some(PeerDownReason::InterfaceDown),
            "failover sweep must park InterfaceDown",
        );
        assert_eq!(drain_stop_events(&mut bgp).len(), 1);

        bgp.peers.get_mut(&ip).unwrap().down_reason = None;
        let msg = clear_bgp_action(
            &mut bgp,
            &mut arg_words(&["10.0.3.2"]),
            None,
            BgpClearOp::Hard,
        )
        .unwrap();
        assert!(
            msg.contains("cleared 1 peer"),
            "unexpected clear reply: {msg}"
        );
        assert_eq!(
            bgp.peers.get(&ip).unwrap().down_reason,
            Some(PeerDownReason::AdminReset),
            "hard clear must park AdminReset",
        );
        assert_eq!(drain_stop_events(&mut bgp).len(), 1);
    }

    /// `resolve_session_ifindex` precedence: the *local* socket address
    /// of the last established connection beats the peer-address subnet
    /// (it stays unambiguous across parallel links) when the kernel
    /// chose it, and a link-local v6 local address resolves by its
    /// scope-id outright. A local address an operator chose is on the
    /// interface it was configured on, not on the one the session
    /// leaves by: it names the link only for a neighbor on no connected
    /// network.
    #[tokio::test]
    async fn resolve_session_ifindex_prefers_local_address() {
        use std::net::{SocketAddr, SocketAddrV6};
        let mut bgp = fresh_bgp();
        config_peer(&mut bgp, arg_words(&["10.0.3.2"]), ConfigOp::Set).unwrap();
        bgp.connected_subnets
            .record(&link_addr_on("10.0.3.1/24", 8));
        bgp.connected_subnets
            .record(&link_addr_on("10.0.99.1/24", 7));
        let ip: IpAddr = "10.0.3.2".parse().unwrap();
        let subnets = &bgp.connected_subnets;
        let peer = bgp.peers.get_mut(&ip).unwrap();

        assert_eq!(
            peer.resolve_session_ifindex(subnets),
            Some(8),
            "without a local address, the peer-address subnet decides",
        );

        peer.session_local_addr = Some("10.0.99.1:34567".parse().unwrap());
        peer.session_local_routed = true;
        assert_eq!(
            peer.resolve_session_ifindex(subnets),
            Some(7),
            "the local socket address must win over the peer-address subnet",
        );

        peer.session_local_routed = false;
        assert_eq!(
            peer.resolve_session_ifindex(subnets),
            Some(8),
            "an address an operator chose must not: the neighbor is on its own link",
        );
        let off_subnet: IpAddr = "192.0.2.1".parse().unwrap();
        let on_link = std::mem::replace(&mut peer.address, off_subnet);
        assert_eq!(
            peer.resolve_session_ifindex(subnets),
            Some(7),
            "on no connected network, the local address is all there is",
        );
        peer.address = on_link;

        for routed in [true, false] {
            peer.session_local_routed = routed;
            peer.session_local_addr = Some(SocketAddr::V6(SocketAddrV6::new(
                "fe80::1".parse().unwrap(),
                179,
                0,
                9,
            )));
            assert_eq!(
                peer.resolve_session_ifindex(subnets),
                Some(9),
                "a link-local local address must resolve by its scope-id",
            );
        }
    }

    /// Only a connection that reached Established counts: one that
    /// never got there (e.g. a dial made while the link was down,
    /// sourced from the management interface and completed over an
    /// asymmetric path once the link returned) leaves its address in
    /// `param.local_addr` and nowhere else. What an established
    /// connection left is read in every state, so the answer does not
    /// change when the session ends.
    #[tokio::test]
    async fn resolve_session_ifindex_reads_only_an_established_connection() {
        use crate::bgp::peer::State;
        const STATES: [State; 6] = [
            State::Idle,
            State::Connect,
            State::Active,
            State::OpenSent,
            State::OpenConfirm,
            State::Established,
        ];
        let mut bgp = fresh_bgp();
        config_peer(&mut bgp, arg_words(&["10.1.1.1"]), ConfigOp::Set).unwrap();
        bgp.connected_subnets
            .record(&link_addr_on("10.1.1.2/30", 1024));
        bgp.connected_subnets
            .record(&link_addr_on("172.20.20.11/24", 2));
        let ip: IpAddr = "10.1.1.1".parse().unwrap();
        let subnets = &bgp.connected_subnets;
        let peer = bgp.peers.get_mut(&ip).unwrap();

        peer.param.local_addr = Some("172.20.20.11:40000".parse().unwrap());
        for state in STATES {
            peer.state = state;
            assert_eq!(
                peer.resolve_session_ifindex(subnets),
                Some(1024),
                "{state:?}: the address of a connection is not the session's",
            );
        }

        peer.primary_role = Some(crate::bgp::peer::Role::Active);
        peer.keep_session_local_addr();
        for state in STATES {
            peer.state = state;
            assert_eq!(
                peer.resolve_session_ifindex(subnets),
                Some(2),
                "{state:?}: the last established session's local address decides",
            );
        }
    }

    /// Through `bfd_reconcile_all` (what an address event runs): a
    /// connection that died before Established must not move the
    /// single-hop BFD session off the link.
    #[tokio::test]
    async fn bfd_key_ignores_local_address_of_failed_connection() {
        use crate::bgp::peer::State;
        let (mut bgp, mut bfd_rx) = fresh_bgp_with_bfd();
        config_bgp_bfd_enable(&mut bgp, arg_words(&["true"]), ConfigOp::Set).unwrap();
        bgp.connected_subnets
            .record(&link_addr_on("10.1.1.2/30", 1024));
        bgp.connected_subnets
            .record(&link_addr_on("172.20.20.11/24", 2));
        config_peer(&mut bgp, arg_words(&["10.1.1.1"]), ConfigOp::Set).unwrap();
        config_remote_as(&mut bgp, arg_words(&["10.1.1.1", "65001"]), ConfigOp::Set).unwrap();
        let ip: IpAddr = "10.1.1.1".parse().unwrap();
        let key_ifindex = |bgp: &Bgp| {
            bgp.peers
                .get(&ip)
                .and_then(|p| p.bfd_session_key)
                .map(|k| k.ifindex)
        };
        assert_eq!(key_ifindex(&bgp), Some(1024), "subscribed on the link");
        while bfd_rx.try_recv().is_ok() {}

        {
            let peer = bgp.peers.get_mut(&ip).unwrap();
            peer.state = State::Active;
            peer.param.local_addr = Some("172.20.20.11:40000".parse().unwrap());
        }
        bfd_reconcile_all(&mut bgp);
        assert_eq!(
            key_ifindex(&bgp),
            Some(1024),
            "a failed connection's local address must not re-key the session",
        );
        assert!(
            bfd_rx.try_recv().is_err(),
            "no Unsubscribe/Subscribe: the Up session must be left alone",
        );
    }

    /// A TCP connection whose near end has the local address `local`, a
    /// loopback address that stands for an interface's. Returns the
    /// near end, and the far end for the caller to hold: dropped, it
    /// closes the connection.
    async fn connection_from(local: &str) -> (tokio::net::TcpStream, tokio::net::TcpStream) {
        let listener = tokio::net::TcpListener::bind((local, 0)).await.unwrap();
        let far = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (near, _) = listener.accept().await.unwrap();
        (near, far)
    }

    /// The neighbor's dial completes on a connection sourced from
    /// `local`, through the FSM as in a running daemon:
    /// `fsm_connected()` reads the local address off the socket and the
    /// peer is in OpenSent. Returns the far end to hold.
    async fn dial_completes(bgp: &mut Bgp, ip: IpAddr, local: &str) -> tokio::net::TcpStream {
        use crate::bgp::inst::Message;
        use crate::bgp::peer::{Event, State};
        let (near, far) = connection_from(local).await;
        let peer = bgp.peers.get_mut(&ip).unwrap();
        peer.state = State::Connect;
        let ident = peer.ident;
        bgp.process_msg(Message::Event(ident, Event::Connected(near)));
        let peer = bgp.peers.get(&ip).unwrap();
        assert_eq!(peer.state, State::OpenSent);
        assert_eq!(
            peer.param.local_addr.map(|a| a.ip()),
            Some(local.parse().unwrap()),
        );
        far
    }

    /// The neighbor's OPEN and KEEPALIVE arrive on the connection that
    /// is in OpenSent: the session establishes, through
    /// `Bgp::process_msg` as in a running daemon.
    fn session_establishes(bgp: &mut Bgp, ip: IpAddr, remote_as: u16) {
        use crate::bgp::inst::Message;
        use crate::bgp::peer::{Event, State};
        let peer = bgp.peers.get(&ip).unwrap();
        let (ident, conn) = (peer.ident, peer.primary_conn_id.unwrap());
        let header = BgpHeader::new(BgpType::Open, BGP_HEADER_LEN + 10);
        let open = OpenPacket::new(
            header,
            remote_as,
            180,
            &Ipv4Addr::new(2, 2, 2, 2),
            BgpCap::default(),
        );
        bgp.process_msg(Message::Event(ident, Event::BGPOpen(conn, open)));
        assert_eq!(bgp.peers.get(&ip).unwrap().state, State::OpenConfirm);
        bgp.process_msg(Message::Event(ident, Event::KeepAliveMsg(conn)));
        assert_eq!(bgp.peers.get(&ip).unwrap().state, State::Established);
    }

    /// The session ends (an `Event::Stop`, as fast-external-failover and
    /// BFD-down send), through `Bgp::process_msg`.
    fn session_ends(bgp: &mut Bgp, ip: IpAddr) {
        use crate::bgp::inst::Message;
        use crate::bgp::peer::Event;
        let ident = bgp.peers.get(&ip).unwrap().ident;
        bgp.process_msg(Message::Event(ident, Event::Stop));
        assert!(!bgp.peers.get(&ip).unwrap().state.is_established());
    }

    /// One BFD re-key that changes the interface alone, as the
    /// interfaces of the old and the new key; nothing else is queued.
    /// BFD moves such a session in place: it is not unsubscribed and
    /// subscribed again, which the neighbor would see as BFD going down.
    fn bfd_rekey(bfd_rx: &mut mpsc::UnboundedReceiver<ClientReq>) -> (u32, u32) {
        let (old, new) = match bfd_rx.try_recv().expect("the re-key") {
            ClientReq::Rekey { old, new, .. } => (old, new),
            other => panic!("expected Rekey, got {other:?}"),
        };
        assert!(
            old.differs_only_by_interface(&new),
            "the same session on another interface: {old:?} -> {new:?}",
        );
        assert!(bfd_rx.try_recv().is_err(), "one re-key, nothing more");
        (old.ifindex, new.ifindex)
    }

    /// The interface a neighbor's single-hop BFD session is keyed by.
    fn bfd_key_ifindex(bgp: &Bgp, ip: IpAddr) -> Option<u32> {
        bgp.peers
            .get(&ip)
            .and_then(|p| p.bfd_session_key)
            .map(|k| k.ifindex)
    }

    /// With the local and the peer address on different interfaces (an
    /// off-subnet neighbor under `disable-connected-check`, a neighbor
    /// configured by link-local address, parallel links), the BFD key
    /// follows the session that establishes and stays when the session
    /// ends. A key that went back to the peer-address subnet then, and
    /// forward again at the address event after the next Established,
    /// moved a BFD session that was Up once per outage, and the
    /// neighbor's BFD took each move for a failure.
    #[tokio::test]
    async fn bfd_key_follows_the_established_session_and_stays_after_it() {
        use crate::bgp::inst::Message;
        use crate::bgp::peer::Event;
        const SESSION: &str = "127.0.0.7"; // on ifindex 7
        const MANAGEMENT: &str = "127.0.0.2"; // on ifindex 2
        let (mut bgp, mut bfd_rx) = fresh_bgp_with_bfd();
        config_global_asn(&mut bgp, arg_words(&["65000"]), ConfigOp::Set).unwrap();
        config_bgp_bfd_enable(&mut bgp, arg_words(&["true"]), ConfigOp::Set).unwrap();
        bgp.connected_subnets
            .record(&link_addr_on("10.0.3.1/24", 8));
        bgp.connected_subnets
            .record(&link_addr_on("127.0.0.7/32", 7));
        bgp.connected_subnets
            .record(&link_addr_on("127.0.0.2/32", 2));
        config_peer(&mut bgp, arg_words(&["10.0.3.2"]), ConfigOp::Set).unwrap();
        config_remote_as(&mut bgp, arg_words(&["10.0.3.2", "65001"]), ConfigOp::Set).unwrap();
        let ip: IpAddr = "10.0.3.2".parse().unwrap();
        let session_ifindex = |bgp: &Bgp| bgp.peers.get(&ip).unwrap().session_ifindex;
        assert_eq!(
            bfd_key_ifindex(&bgp, ip),
            Some(8),
            "configured: the peer-address subnet",
        );
        while bfd_rx.try_recv().is_ok() {}

        // Connected, not established: the connection does not count yet.
        let _far = dial_completes(&mut bgp, ip, SESSION).await;
        bfd_reconcile_all(&mut bgp);
        assert!(
            bfd_rx.try_recv().is_err(),
            "a connection in OpenSent must not re-key the session",
        );

        // Established: the session's local address is the neighbor's
        // from here on, and BFD is keyed by it at once. No address
        // event is needed, and a later one finds nothing to do.
        session_establishes(&mut bgp, ip, 65001);
        assert_eq!(
            session_ifindex(&bgp),
            Some(7),
            "pinned from the session's local address, not the peer-address subnet",
        );
        assert_eq!(bfd_rekey(&mut bfd_rx), (8, 7));
        assert_eq!(bfd_key_ifindex(&bgp, ip), Some(7));
        bfd_reconcile_all(&mut bgp);
        assert!(bfd_rx.try_recv().is_err(), "the next one: nothing to do");

        // The session ends: the pin goes, the key stays.
        session_ends(&mut bgp, ip);
        assert_eq!(session_ifindex(&bgp), None);
        bfd_reconcile_all(&mut bgp);
        assert!(
            bfd_rx.try_recv().is_err(),
            "the key must not go back to the peer-address subnet",
        );
        assert_eq!(bfd_key_ifindex(&bgp, ip), Some(7));

        // A connection from another interface that dies before
        // Established changes nothing.
        let far = dial_completes(&mut bgp, ip, MANAGEMENT).await;
        bfd_reconcile_all(&mut bgp);
        let peer = bgp.peers.get(&ip).unwrap();
        let (ident, conn) = (peer.ident, peer.primary_conn_id.unwrap());
        bgp.process_msg(Message::Event(ident, Event::ConnFail(conn)));
        drop(far);
        assert!(!bgp.peers.get(&ip).unwrap().state.is_established());
        bfd_reconcile_all(&mut bgp);
        assert!(
            bfd_rx.try_recv().is_err(),
            "a failed connection must not re-key the session",
        );
        assert_eq!(bfd_key_ifindex(&bgp, ip), Some(7));

        // Established again where it ran before: nothing to do.
        let _far = dial_completes(&mut bgp, ip, SESSION).await;
        session_establishes(&mut bgp, ip, 65001);
        bfd_reconcile_all(&mut bgp);
        assert!(bfd_rx.try_recv().is_err(), "the same link: no re-key");
        assert_eq!(session_ifindex(&bgp), Some(7));
    }

    /// A neighbor on interface 8, by its address, and a BFD session for
    /// it: there from the start, as the subnet of its address says.
    /// `127.0.0.7` stands for an address of interface 7, another link.
    fn neighbor_on_8_with_bfd() -> (Bgp, mpsc::UnboundedReceiver<ClientReq>, IpAddr) {
        let (mut bgp, mut bfd_rx) = fresh_bgp_with_bfd();
        config_global_asn(&mut bgp, arg_words(&["65000"]), ConfigOp::Set).unwrap();
        config_bgp_bfd_enable(&mut bgp, arg_words(&["true"]), ConfigOp::Set).unwrap();
        bgp.connected_subnets
            .record(&link_addr_on("10.0.3.1/24", 8));
        bgp.connected_subnets
            .record(&link_addr_on("127.0.0.7/32", 7));
        config_peer(&mut bgp, arg_words(&["10.0.3.2"]), ConfigOp::Set).unwrap();
        config_remote_as(&mut bgp, arg_words(&["10.0.3.2", "65001"]), ConfigOp::Set).unwrap();
        let ip: IpAddr = "10.0.3.2".parse().unwrap();
        assert_eq!(bfd_key_ifindex(&bgp, ip), Some(8));
        while bfd_rx.try_recv().is_ok() {}
        (bgp, bfd_rx, ip)
    }

    /// The neighbor dials, and the connection arrives on `local`:
    /// through `Bgp::process_msg` as in a running daemon, the peer is in
    /// OpenSent on a connection it accepted. Returns the far end to
    /// hold.
    async fn accept_completes(bgp: &mut Bgp, ip: IpAddr, local: &str) -> tokio::net::TcpStream {
        use crate::bgp::inst::Message;
        use crate::bgp::peer::{Role, State};
        let (near, far) = connection_from(local).await;
        bgp.peers.get_mut(&ip).unwrap().state = State::Active;
        bgp.process_msg(Message::Accept(near, std::net::SocketAddr::new(ip, 40000)));
        let peer = bgp.peers.get(&ip).unwrap();
        assert_eq!(peer.state, State::OpenSent);
        assert_eq!(peer.primary_role, Some(Role::Passive));
        assert_eq!(
            peer.param.local_addr.map(|a| a.ip()),
            Some(local.parse().unwrap()),
        );
        far
    }

    /// An `update-source` on another interface than the neighbor's link
    /// does not take the neighbor there. The session is sourced from
    /// that address and still leaves by the link, where the neighbor
    /// is. Resolved by the local address, the BFD session was moved to
    /// the other interface when the session came up and never came up
    /// there, and the neighbor's BFD reset the BGP session each time
    /// it had.
    #[tokio::test]
    async fn update_source_on_another_link_leaves_the_neighbor_on_its_own() {
        use crate::rib::api::RibRx;
        const SOURCE: &str = "127.0.0.7"; // on ifindex 7
        let (mut bgp, mut bfd_rx, ip) = neighbor_on_8_with_bfd();
        config_transport_local_address(&mut bgp, arg_words(&["10.0.3.2", SOURCE]), ConfigOp::Set)
            .unwrap();
        assert_eq!(bfd_key_ifindex(&bgp, ip), Some(8));
        while bfd_rx.try_recv().is_ok() {}

        let _far = dial_completes(&mut bgp, ip, SOURCE).await;
        session_establishes(&mut bgp, ip, 65001);
        assert!(
            bfd_rx.try_recv().is_err(),
            "the BFD session must stay on the neighbor's link",
        );
        assert_eq!(bfd_key_ifindex(&bgp, ip), Some(8));
        let peer = bgp.peers.get(&ip).unwrap();
        assert_eq!(peer.session_ifindex, Some(8));
        let ident = peer.ident;

        // Fast-external-failover reads the same interface.
        let _ = drain_stop_events(&mut bgp);
        bgp.process_rib_msg(RibRx::LinkDown(7));
        assert!(
            drain_stop_events(&mut bgp).is_empty(),
            "the interface of the source going down must not reset the peer",
        );
        bgp.process_rib_msg(RibRx::LinkDown(8));
        assert_eq!(drain_stop_events(&mut bgp), vec![ident]);

        // The statement goes while the session it sourced is the last
        // one: the address that session left is still one an operator
        // chose, and the BFD session, which loses its source address,
        // must not take the interface of it now.
        config_transport_local_address(&mut bgp, arg_words(&["10.0.3.2"]), ConfigOp::Delete)
            .unwrap();
        assert_eq!(bfd_key_ifindex(&bgp, ip), Some(8));
    }

    /// Nor does a connection the neighbor dialed: it arrives on the
    /// address the neighbor was told to dial, which is on whatever
    /// interface our operator put it on.
    #[tokio::test]
    async fn accepted_connection_on_another_link_leaves_the_neighbor_on_its_own() {
        const DIALED: &str = "127.0.0.7"; // on ifindex 7
        let (mut bgp, mut bfd_rx, ip) = neighbor_on_8_with_bfd();

        let _far = accept_completes(&mut bgp, ip, DIALED).await;
        session_establishes(&mut bgp, ip, 65001);
        assert!(
            bfd_rx.try_recv().is_err(),
            "the BFD session must stay on the neighbor's link",
        );
        assert_eq!(bfd_key_ifindex(&bgp, ip), Some(8));
        assert_eq!(bgp.peers.get(&ip).unwrap().session_ifindex, Some(8));

        // The next session is one we dialed, and the kernel sourced it
        // from interface 7: the route to the neighbor leaves there.
        session_ends(&mut bgp, ip);
        let _far = dial_completes(&mut bgp, ip, DIALED).await;
        session_establishes(&mut bgp, ip, 65001);
        assert_eq!(bfd_rekey(&mut bfd_rx), (8, 7));
        assert_eq!(bgp.peers.get(&ip).unwrap().session_ifindex, Some(7));
    }

    /// A neighbor on no connected network has nothing but the local
    /// address of its session to name its link, whoever chose that
    /// address: an `update-source` that is the address of the link
    /// toward it, or the address the neighbor dialed.
    #[tokio::test]
    async fn off_subnet_neighbor_takes_the_link_of_an_address_an_operator_chose() {
        const LINK: &str = "127.0.0.7"; // on ifindex 7
        for accepted in [false, true] {
            let (mut bgp, mut bfd_rx) = fresh_bgp_with_bfd();
            config_global_asn(&mut bgp, arg_words(&["65000"]), ConfigOp::Set).unwrap();
            config_bgp_bfd_enable(&mut bgp, arg_words(&["true"]), ConfigOp::Set).unwrap();
            bgp.connected_subnets
                .record(&link_addr_on("10.0.3.1/24", 8));
            bgp.connected_subnets
                .record(&link_addr_on("127.0.0.7/32", 7));
            config_peer(&mut bgp, arg_words(&["192.0.2.1"]), ConfigOp::Set).unwrap();
            config_remote_as(&mut bgp, arg_words(&["192.0.2.1", "65001"]), ConfigOp::Set).unwrap();
            let ip: IpAddr = "192.0.2.1".parse().unwrap();
            if !accepted {
                config_transport_local_address(
                    &mut bgp,
                    arg_words(&["192.0.2.1", LINK]),
                    ConfigOp::Set,
                )
                .unwrap();
            }
            assert_eq!(bfd_key_ifindex(&bgp, ip), Some(0), "accepted: {accepted}");
            while bfd_rx.try_recv().is_ok() {}

            let _far = if accepted {
                accept_completes(&mut bgp, ip, LINK).await
            } else {
                dial_completes(&mut bgp, ip, LINK).await
            };
            session_establishes(&mut bgp, ip, 65001);
            assert_eq!(bfd_rekey(&mut bfd_rx), (0, 7), "accepted: {accepted}");
            assert_eq!(
                bgp.peers.get(&ip).unwrap().session_ifindex,
                Some(7),
                "accepted: {accepted}",
            );
        }
    }

    /// The reported sequence, through the FSM: a session on the link,
    /// the links go down, the dial made meanwhile is sourced from the
    /// management interface and completes over an asymmetric path when
    /// the links return. Neither that connection nor the address event
    /// that follows moves the BFD session off the link, and the
    /// link-down sweep and the link-up kick still take the link for the
    /// neighbor's, not the management interface.
    #[tokio::test]
    async fn dial_from_management_leaves_the_neighbor_on_its_link() {
        use crate::bgp::peer::State;
        use crate::rib::api::RibRx;
        const LINK: &str = "127.0.0.11"; // on ifindex 1024, with 10.1.1.2/30
        const MANAGEMENT: &str = "127.0.0.12"; // on ifindex 2
        let (mut bgp, mut bfd_rx) = fresh_bgp_with_bfd();
        config_global_asn(&mut bgp, arg_words(&["65000"]), ConfigOp::Set).unwrap();
        config_bgp_bfd_enable(&mut bgp, arg_words(&["true"]), ConfigOp::Set).unwrap();
        bgp.connected_subnets
            .record(&link_addr_on("10.1.1.2/30", 1024));
        bgp.connected_subnets
            .record(&link_addr_on("127.0.0.11/32", 1024));
        bgp.connected_subnets
            .record(&link_addr_on("127.0.0.12/32", 2));
        config_peer(&mut bgp, arg_words(&["10.1.1.1"]), ConfigOp::Set).unwrap();
        config_remote_as(&mut bgp, arg_words(&["10.1.1.1", "65001"]), ConfigOp::Set).unwrap();
        let ip: IpAddr = "10.1.1.1".parse().unwrap();
        let ident = bgp.peers.get(&ip).unwrap().ident;
        assert_eq!(bfd_key_ifindex(&bgp, ip), Some(1024));
        while bfd_rx.try_recv().is_ok() {}

        let _far = dial_completes(&mut bgp, ip, LINK).await;
        session_establishes(&mut bgp, ip, 65001);
        assert_eq!(bgp.peers.get(&ip).unwrap().session_ifindex, Some(1024));
        session_ends(&mut bgp, ip);

        let _far = dial_completes(&mut bgp, ip, MANAGEMENT).await;
        bfd_reconcile_all(&mut bgp);
        assert!(
            bfd_rx.try_recv().is_err(),
            "the BFD session must stay where it is, on the link",
        );
        assert_eq!(bfd_key_ifindex(&bgp, ip), Some(1024));

        let _ = drain_stop_events(&mut bgp);
        bgp.process_rib_msg(RibRx::LinkDown(2));
        assert!(
            drain_stop_events(&mut bgp).is_empty(),
            "the management interface going down must not reset the peer",
        );
        bgp.process_rib_msg(RibRx::LinkDown(1024));
        assert_eq!(
            drain_stop_events(&mut bgp),
            vec![ident],
            "the link going down must",
        );

        park_peer(&mut bgp, "10.1.1.1", State::Active);
        let _ = drain_start_events(&mut bgp);
        bgp.process_rib_msg(RibRx::LinkUp(2));
        assert!(
            drain_start_events(&mut bgp).is_empty(),
            "the management interface coming up must not kick the peer",
        );
        bgp.process_rib_msg(RibRx::LinkUp(1024));
        assert_eq!(
            drain_start_events(&mut bgp),
            vec![ident],
            "the link coming up must",
        );
    }

    /// A neighbor whose address is on no connected subnet
    /// (`disable-connected-check`) has nothing but its session to name
    /// its link. Once a session has run there, the link coming back
    /// kicks the parked neighbor, and the link going down resets one
    /// that is connecting; before, neither can.
    #[tokio::test]
    async fn off_subnet_neighbor_is_found_by_the_link_of_its_last_session() {
        use crate::bgp::peer::State;
        use crate::rib::api::RibRx;
        let mut bgp = fresh_bgp();
        config_global_asn(&mut bgp, arg_words(&["65000"]), ConfigOp::Set).unwrap();
        bgp.connected_subnets
            .record(&link_addr_on("10.0.0.1/24", 5));
        config_peer(&mut bgp, arg_words(&["192.0.2.1"]), ConfigOp::Set).unwrap();
        config_remote_as(&mut bgp, arg_words(&["192.0.2.1", "65001"]), ConfigOp::Set).unwrap();
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let _ = drain_stop_events(&mut bgp);
        let _ = drain_start_events(&mut bgp);

        // A connection that has not established names no link.
        let victim = park_peer(&mut bgp, "192.0.2.1", State::Connect);
        bgp.peers.get_mut(&ip).unwrap().param.local_addr = Some("10.0.0.1:40000".parse().unwrap());
        bgp.process_rib_msg(RibRx::LinkDown(5));
        assert!(drain_stop_events(&mut bgp).is_empty());

        // As the transition into Established leaves it, after the
        // session ended.
        bgp.peers.get_mut(&ip).unwrap().session_local_addr =
            Some("10.0.0.1:40000".parse().unwrap());

        park_peer(&mut bgp, "192.0.2.1", State::Active);
        bgp.process_rib_msg(RibRx::LinkUp(6));
        assert!(
            drain_start_events(&mut bgp).is_empty(),
            "another interface coming up must not kick the peer",
        );
        bgp.process_rib_msg(RibRx::LinkUp(5));
        assert_eq!(
            drain_start_events(&mut bgp),
            vec![victim],
            "the link of the last session coming up must",
        );

        park_peer(&mut bgp, "192.0.2.1", State::Connect);
        bgp.process_rib_msg(RibRx::LinkDown(6));
        assert!(drain_stop_events(&mut bgp).is_empty());
        bgp.process_rib_msg(RibRx::LinkDown(5));
        assert_eq!(
            drain_stop_events(&mut bgp),
            vec![victim],
            "the link of the last session going down resets a connecting peer",
        );
    }

    /// A dynamic neighbor's BFD session is keyed by the interface its
    /// connection arrived on from the accept, also when its source
    /// address is on no connected subnet, and reaching Established does
    /// not move it. Subscribed on ifindex 0 and moved once the session
    /// was Established, a BFD session that had come Up was taken from
    /// under the neighbor, whose BFD-down reset reaped the peer; the
    /// next accept began the same again.
    #[tokio::test]
    async fn dynamic_peer_bfd_key_is_the_arrival_interface() {
        use super::super::dynamic_neighbors::{
            config_listen_range, config_listen_range_neighbor_group,
        };
        use super::super::peer::try_dynamic_accept;

        let (mut bgp, mut bfd_rx) = fresh_bgp_with_bfd();
        bgp.asn = 65001;
        config_neighbor_group_remote_as(&mut bgp, arg_words(&["G", "65002"]), ConfigOp::Set)
            .unwrap();
        config_listen_range(&mut bgp, arg_words(&["192.0.2.0/24"]), ConfigOp::Set).unwrap();
        config_listen_range_neighbor_group(
            &mut bgp,
            arg_words(&["192.0.2.0/24", "G"]),
            ConfigOp::Set,
        )
        .unwrap();
        config_bgp_bfd_enable(&mut bgp, arg_words(&["true"]), ConfigOp::Set).unwrap();
        bgp.connected_subnets
            .record(&link_addr_on("127.0.0.9/32", 9));
        assert!(bfd_rx.try_recv().is_err(), "no peer yet");

        let (near, _far) = connection_from("127.0.0.9").await;
        let source: IpAddr = "192.0.2.7".parse().unwrap();
        assert!(try_dynamic_accept(&mut bgp, source, near).is_none());
        let key = match bfd_rx.try_recv().expect("the accept subscribed") {
            ClientReq::Subscribe { key, .. } => key,
            other => panic!("expected Subscribe, got {other:?}"),
        };
        assert_eq!(
            (key.remote, key.ifindex, key.multihop),
            (source, 9, false),
            "keyed by the interface the connection arrived on",
        );
        assert!(bfd_rx.try_recv().is_err(), "one Subscribe");

        session_establishes(&mut bgp, source, 65002);
        bfd_reconcile_all(&mut bgp);
        assert!(
            bfd_rx.try_recv().is_err(),
            "Established where the accept put it: no re-key",
        );
        let peer = bgp.peers.get(&source).unwrap();
        assert_eq!(peer.bfd_session_key, Some(key));
        assert_eq!(peer.session_ifindex, Some(9));
    }

    /// `lo`, or a dummy device: a link no neighbor can be on.
    fn loopback_link(index: u32, name: &str) -> crate::rib::Link {
        use netlink_packet_route::link::LinkFlags;
        crate::rib::Link {
            flags: LinkFlags::Up | LinkFlags::LowerUp | LinkFlags::Loopback,
            ..named_link(index, name)
        }
    }

    /// eBGP between loopbacks under `disable-connected-check`: the
    /// neighbor's address is on no connected subnet and the session is
    /// sourced from a loopback address. The session rides no single
    /// interface, and the loopback least of all: its single-hop BFD
    /// session stays un-keyed, sent and received wherever the route to
    /// the neighbor goes. Keyed by the loopback at the first address
    /// event after Established, BFD was pinned to an interface the
    /// neighbor is never heard on, and went down for good.
    #[tokio::test]
    async fn a_loopback_sourced_session_is_not_on_the_loopback() {
        use crate::rib::api::RibRx;
        const LOOPBACK: &str = "127.0.0.9"; // on ifindex 9
        let (mut bgp, mut bfd_rx) = fresh_bgp_with_bfd();
        config_global_asn(&mut bgp, arg_words(&["65000"]), ConfigOp::Set).unwrap();
        config_bgp_bfd_enable(&mut bgp, arg_words(&["true"]), ConfigOp::Set).unwrap();
        bgp.process_rib_msg(RibRx::LinkAdd(loopback_link(9, "lo9")));
        bgp.process_rib_msg(RibRx::AddrAdd(link_addr_on("127.0.0.9/32", 9)));
        bgp.process_rib_msg(RibRx::AddrAdd(link_addr_on("10.0.3.1/24", 8)));
        config_peer(&mut bgp, arg_words(&["10.255.0.2"]), ConfigOp::Set).unwrap();
        config_remote_as(&mut bgp, arg_words(&["10.255.0.2", "65001"]), ConfigOp::Set).unwrap();
        let ip: IpAddr = "10.255.0.2".parse().unwrap();
        assert_eq!(bfd_key_ifindex(&bgp, ip), Some(0), "on no connected subnet");
        while bfd_rx.try_recv().is_ok() {}

        let _far = dial_completes(&mut bgp, ip, LOOPBACK).await;
        session_establishes(&mut bgp, ip, 65001);
        assert_eq!(
            bgp.peers.get(&ip).unwrap().session_ifindex,
            None,
            "no link to fail over with",
        );
        assert!(bfd_rx.try_recv().is_err(), "Established re-keys nothing");

        // The next address event reconciles every BFD key.
        bgp.process_rib_msg(RibRx::AddrAdd(link_addr_on("192.0.2.1/24", 8)));
        assert!(
            bfd_rx.try_recv().is_err(),
            "the session must not be re-keyed"
        );
        assert_eq!(bfd_key_ifindex(&bgp, ip), Some(0));
    }

    /// A neighbor on a connected subnet whose session is sourced from a
    /// loopback address (`update-source`): the session rides the
    /// neighbor's link. The loopback names nothing, so the subnet of the
    /// neighbor's address decides, for the BFD key and for
    /// fast-external-failover alike.
    #[tokio::test]
    async fn a_loopback_sourced_session_to_a_connected_neighbor_is_on_its_link() {
        use crate::rib::api::RibRx;
        const LOOPBACK: &str = "127.0.0.9"; // on ifindex 9
        let (mut bgp, mut bfd_rx) = fresh_bgp_with_bfd();
        config_global_asn(&mut bgp, arg_words(&["65000"]), ConfigOp::Set).unwrap();
        config_bgp_bfd_enable(&mut bgp, arg_words(&["true"]), ConfigOp::Set).unwrap();
        bgp.process_rib_msg(RibRx::LinkAdd(loopback_link(9, "lo9")));
        bgp.process_rib_msg(RibRx::AddrAdd(link_addr_on("127.0.0.9/32", 9)));
        bgp.process_rib_msg(RibRx::AddrAdd(link_addr_on("10.0.3.1/24", 8)));
        config_peer(&mut bgp, arg_words(&["10.0.3.2"]), ConfigOp::Set).unwrap();
        config_remote_as(&mut bgp, arg_words(&["10.0.3.2", "65001"]), ConfigOp::Set).unwrap();
        let ip: IpAddr = "10.0.3.2".parse().unwrap();
        assert_eq!(bfd_key_ifindex(&bgp, ip), Some(8));
        while bfd_rx.try_recv().is_ok() {}

        let _far = dial_completes(&mut bgp, ip, LOOPBACK).await;
        session_establishes(&mut bgp, ip, 65001);
        assert_eq!(bgp.peers.get(&ip).unwrap().session_ifindex, Some(8));
        assert!(bfd_rx.try_recv().is_err(), "Established re-keys nothing");

        bgp.process_rib_msg(RibRx::AddrAdd(link_addr_on("192.0.2.1/24", 8)));
        assert!(
            bfd_rx.try_recv().is_err(),
            "the session must not be re-keyed"
        );
        assert_eq!(bfd_key_ifindex(&bgp, ip), Some(8));
    }

    /// The address of a loopback recorded before the loopback itself is
    /// taken for a link's. When the link arrives and says what it is, the
    /// BFD key that was computed from it is put right at once, not at
    /// the next address event.
    #[tokio::test]
    async fn a_link_found_to_be_a_loopback_gives_the_bfd_key_back() {
        use crate::rib::api::RibRx;
        const LOOPBACK: &str = "127.0.0.9"; // on ifindex 9
        let (mut bgp, mut bfd_rx) = fresh_bgp_with_bfd();
        config_global_asn(&mut bgp, arg_words(&["65000"]), ConfigOp::Set).unwrap();
        config_bgp_bfd_enable(&mut bgp, arg_words(&["true"]), ConfigOp::Set).unwrap();
        bgp.process_rib_msg(RibRx::AddrAdd(link_addr_on("127.0.0.9/32", 9)));
        config_peer(&mut bgp, arg_words(&["10.255.0.2"]), ConfigOp::Set).unwrap();
        config_remote_as(&mut bgp, arg_words(&["10.255.0.2", "65001"]), ConfigOp::Set).unwrap();
        let ip: IpAddr = "10.255.0.2".parse().unwrap();
        let _far = dial_completes(&mut bgp, ip, LOOPBACK).await;
        session_establishes(&mut bgp, ip, 65001);
        bfd_reconcile_all(&mut bgp);
        assert_eq!(bfd_key_ifindex(&bgp, ip), Some(9), "nothing says what 9 is");
        while bfd_rx.try_recv().is_ok() {}

        bgp.process_rib_msg(RibRx::LinkAdd(loopback_link(9, "lo9")));
        assert_eq!(bfd_rekey(&mut bfd_rx), (9, 0));

        // Told the same again, nothing moves.
        bgp.process_rib_msg(RibRx::LinkAdd(loopback_link(9, "lo9")));
        assert!(bfd_rx.try_recv().is_err());
    }

    /// A bridge, as the RIB announces one: the flags of an Ethernet
    /// link, and whether it has a port.
    fn bridge_link(index: u32, name: &str, has_port: bool) -> crate::rib::Link {
        use netlink_packet_route::link::LinkFlags;
        crate::rib::Link {
            flags: LinkFlags::Up | LinkFlags::LowerUp | LinkFlags::Broadcast,
            bridge: true,
            has_port,
            ..named_link(index, name)
        }
    }

    /// A bridge without a port holds a "loopback address" as a dummy
    /// device does, and nobody is on it either: a session between such
    /// addresses rides no single interface, and its single-hop BFD
    /// session stays un-keyed. Keyed by the bridge when the session
    /// established, BFD was sent to an interface with nothing behind
    /// it, went down, and took the BGP session with it.
    ///
    /// With its first port the bridge is a link, and the address on it
    /// names it as the address of any link does; without its last one
    /// it is nobody's again. The RIB says which, and the BFD session
    /// follows at once.
    #[tokio::test]
    async fn a_session_sourced_from_a_bridge_without_a_port_is_not_on_the_bridge() {
        use crate::rib::api::RibRx;
        const LOOPBACK: &str = "127.0.0.9"; // on ifindex 9
        let (mut bgp, mut bfd_rx) = fresh_bgp_with_bfd();
        config_global_asn(&mut bgp, arg_words(&["65000"]), ConfigOp::Set).unwrap();
        config_bgp_bfd_enable(&mut bgp, arg_words(&["true"]), ConfigOp::Set).unwrap();
        bgp.process_rib_msg(RibRx::LinkAdd(bridge_link(9, "br9", false)));
        bgp.process_rib_msg(RibRx::AddrAdd(link_addr_on("127.0.0.9/32", 9)));
        bgp.process_rib_msg(RibRx::AddrAdd(link_addr_on("10.0.3.1/24", 8)));
        config_peer(&mut bgp, arg_words(&["10.255.0.2"]), ConfigOp::Set).unwrap();
        config_remote_as(&mut bgp, arg_words(&["10.255.0.2", "65001"]), ConfigOp::Set).unwrap();
        let ip: IpAddr = "10.255.0.2".parse().unwrap();
        assert_eq!(bfd_key_ifindex(&bgp, ip), Some(0), "on no connected subnet");
        while bfd_rx.try_recv().is_ok() {}

        let _far = dial_completes(&mut bgp, ip, LOOPBACK).await;
        session_establishes(&mut bgp, ip, 65001);
        assert_eq!(
            bgp.peers.get(&ip).unwrap().session_ifindex,
            None,
            "no link to fail over with",
        );
        assert!(bfd_rx.try_recv().is_err(), "Established re-keys nothing");
        bgp.process_rib_msg(RibRx::AddrAdd(link_addr_on("192.0.2.1/24", 8)));
        assert!(bfd_rx.try_recv().is_err(), "nor does an address event");

        // The bridge gets a port, and loses it.
        bgp.process_rib_msg(RibRx::LinkAdd(bridge_link(9, "br9", true)));
        assert_eq!(bfd_rekey(&mut bfd_rx), (0, 9), "a link now");
        bgp.process_rib_msg(RibRx::LinkAdd(bridge_link(9, "br9", true)));
        assert!(bfd_rx.try_recv().is_err(), "told the same again");
        bgp.process_rib_msg(RibRx::LinkAdd(bridge_link(9, "br9", false)));
        assert_eq!(bfd_rekey(&mut bfd_rx), (9, 0), "nobody is on it again");
    }

    /// A neighbor on the subnet of a bridge with ports (an SVI) is on
    /// the bridge, as it is on any link.
    #[tokio::test]
    async fn a_neighbor_on_a_bridge_with_a_port_is_on_the_bridge() {
        use crate::rib::api::RibRx;
        let (mut bgp, mut bfd_rx) = fresh_bgp_with_bfd();
        config_global_asn(&mut bgp, arg_words(&["65000"]), ConfigOp::Set).unwrap();
        config_bgp_bfd_enable(&mut bgp, arg_words(&["true"]), ConfigOp::Set).unwrap();
        // Read before its port, as a bridge with a lower ifindex is.
        bgp.process_rib_msg(RibRx::LinkAdd(bridge_link(9, "br9", false)));
        bgp.process_rib_msg(RibRx::AddrAdd(link_addr_on("10.0.9.1/24", 9)));
        config_peer(&mut bgp, arg_words(&["10.0.9.2"]), ConfigOp::Set).unwrap();
        config_remote_as(&mut bgp, arg_words(&["10.0.9.2", "65001"]), ConfigOp::Set).unwrap();
        let ip: IpAddr = "10.0.9.2".parse().unwrap();
        assert_eq!(bfd_key_ifindex(&bgp, ip), Some(0), "nobody is on it yet");
        while bfd_rx.try_recv().is_ok() {}

        bgp.process_rib_msg(RibRx::LinkAdd(bridge_link(9, "br9", true)));
        assert_eq!(bfd_rekey(&mut bfd_rx), (0, 9));
        assert_eq!(bfd_key_ifindex(&bgp, ip), Some(9));
    }

    /// The fast-external-failover fallback for an unpinned peer must
    /// match the link, not the interface a failed connection was
    /// sourced from.
    #[tokio::test]
    async fn fast_external_failover_unpinned_peer_ignores_failed_connection() {
        use crate::bgp::peer::State;
        use crate::rib::api::RibRx;
        let mut bgp = fresh_bgp();
        config_global_asn(&mut bgp, arg_words(&["65000"]), ConfigOp::Set).unwrap();
        bgp.connected_subnets
            .record(&link_addr_on("10.1.1.2/30", 1024));
        bgp.connected_subnets
            .record(&link_addr_on("172.20.20.11/24", 2));
        config_peer(&mut bgp, arg_words(&["10.1.1.1"]), ConfigOp::Set).unwrap();
        config_remote_as(&mut bgp, arg_words(&["10.1.1.1", "65001"]), ConfigOp::Set).unwrap();
        let _ = drain_stop_events(&mut bgp);
        let _ = drain_start_events(&mut bgp);

        let victim = park_peer(&mut bgp, "10.1.1.1", State::Active);
        let ip: IpAddr = "10.1.1.1".parse().unwrap();
        bgp.peers.get_mut(&ip).unwrap().param.local_addr =
            Some("172.20.20.11:40000".parse().unwrap());
        assert_eq!(bgp.peers.get(&ip).unwrap().session_ifindex, None);

        bgp.process_rib_msg(RibRx::LinkDown(2));
        assert!(
            drain_stop_events(&mut bgp).is_empty(),
            "the management interface going down must not reset the peer",
        );
        bgp.process_rib_msg(RibRx::LinkDown(1024));
        assert_eq!(
            drain_stop_events(&mut bgp),
            vec![victim],
            "the link going down must"
        );
    }

    /// `link_up_kick` must re-kick a parked peer when its link returns,
    /// even if a failed connection was sourced from another interface.
    #[tokio::test]
    async fn link_up_kick_ignores_failed_connection() {
        use crate::bgp::peer::State;
        use crate::rib::api::RibRx;
        let mut bgp = fresh_bgp();
        config_global_asn(&mut bgp, arg_words(&["65000"]), ConfigOp::Set).unwrap();
        bgp.connected_subnets
            .record(&link_addr_on("10.1.1.2/30", 1024));
        bgp.connected_subnets
            .record(&link_addr_on("172.20.20.11/24", 2));
        config_peer(&mut bgp, arg_words(&["10.1.1.1"]), ConfigOp::Set).unwrap();
        config_remote_as(&mut bgp, arg_words(&["10.1.1.1", "65001"]), ConfigOp::Set).unwrap();
        let _ = drain_stop_events(&mut bgp);
        let _ = drain_start_events(&mut bgp);

        let victim = park_peer(&mut bgp, "10.1.1.1", State::Active);
        let ip: IpAddr = "10.1.1.1".parse().unwrap();
        bgp.peers.get_mut(&ip).unwrap().param.local_addr =
            Some("172.20.20.11:40000".parse().unwrap());

        bgp.process_rib_msg(RibRx::LinkUp(2));
        assert!(
            drain_start_events(&mut bgp).is_empty(),
            "the management interface coming up must not kick the peer",
        );
        bgp.process_rib_msg(RibRx::LinkUp(1024));
        assert_eq!(
            drain_start_events(&mut bgp),
            vec![victim],
            "the link coming up must"
        );
    }

    /// The kick reaches every parked peer on the link, a passive one
    /// too. A passive peer does not dial on it.
    #[tokio::test]
    async fn link_up_kick_does_not_make_a_passive_peer_dial() {
        use crate::bgp::inst::Message;
        use crate::bgp::peer::{Event, State};
        use crate::rib::api::RibRx;
        let mut bgp = fresh_bgp();
        config_global_asn(&mut bgp, arg_words(&["65000"]), ConfigOp::Set).unwrap();
        bgp.connected_subnets
            .record(&link_addr_on("10.1.1.2/30", 1024));
        config_peer(&mut bgp, arg_words(&["10.1.1.1"]), ConfigOp::Set).unwrap();
        config_remote_as(&mut bgp, arg_words(&["10.1.1.1", "65001"]), ConfigOp::Set).unwrap();
        let ip: IpAddr = "10.1.1.1".parse().unwrap();
        bgp.peers.get_mut(&ip).unwrap().config.transport.passive = true;
        let _ = drain_stop_events(&mut bgp);
        let _ = drain_start_events(&mut bgp);
        let ident = park_peer(&mut bgp, "10.1.1.1", State::Active);

        bgp.process_rib_msg(RibRx::LinkUp(1024));
        for ident in drain_start_events(&mut bgp) {
            bgp.process_msg(Message::Event(ident, Event::Start));
        }

        let peer = bgp.peers.get_by_idx(ident).unwrap();
        assert_eq!(peer.state, State::Active);
        assert!(peer.task.connect.is_none(), "a passive peer never dials");
    }

    /// `disable-connected-check` is a presence flag: Set/Delete toggle
    /// it and a change to a live session is bounced (FRR resets the peer
    /// on this flag); a no-op set does not bounce, an Idle peer is not
    /// bounced.
    #[tokio::test]
    async fn disable_connected_check_toggles_field_and_bounces_live_session() {
        use crate::bgp::peer::State;
        let mut bgp = fresh_bgp();
        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        config_remote_as(&mut bgp, arg_words(&["10.0.0.1", "65001"]), ConfigOp::Set).unwrap();
        let _ = drain_stop_events(&mut bgp);
        bgp.peers.get_mut(&peer_addr()).unwrap().state = State::Established;

        config_disable_connected_check(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        assert!(
            bgp.peers
                .get(&peer_addr())
                .unwrap()
                .config
                .transport
                .disable_connected_check,
            "set must enable the flag",
        );
        assert_eq!(
            drain_stop_events(&mut bgp).len(),
            1,
            "enabling on a live session must bounce it",
        );

        config_disable_connected_check(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        assert!(
            drain_stop_events(&mut bgp).is_empty(),
            "a no-op set must not bounce the session",
        );

        config_disable_connected_check(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Delete)
            .unwrap();
        assert!(
            !bgp.peers
                .get(&peer_addr())
                .unwrap()
                .config
                .transport
                .disable_connected_check,
            "delete must clear the flag",
        );
        assert_eq!(
            drain_stop_events(&mut bgp).len(),
            1,
            "disabling on a live session must bounce it",
        );
    }

    /// `ip-transparent` is a presence flag with FRR `peer_change_reset`
    /// semantics: Set/Delete toggle it, a change to a live session is
    /// bounced (the option must be on the socket before bind/connect),
    /// and a no-op set does not bounce.
    #[tokio::test]
    async fn ip_transparent_toggles_field_and_bounces_live_session() {
        use crate::bgp::peer::State;
        let mut bgp = fresh_bgp();
        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        config_remote_as(&mut bgp, arg_words(&["10.0.0.1", "65001"]), ConfigOp::Set).unwrap();
        let _ = drain_stop_events(&mut bgp);
        bgp.peers.get_mut(&peer_addr()).unwrap().state = State::Established;

        config_ip_transparent(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        assert!(
            bgp.peers
                .get(&peer_addr())
                .unwrap()
                .config
                .transport
                .ip_transparent,
            "set must enable the flag",
        );
        assert_eq!(
            drain_stop_events(&mut bgp).len(),
            1,
            "enabling on a live session must bounce it",
        );

        config_ip_transparent(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        assert!(
            drain_stop_events(&mut bgp).is_empty(),
            "a no-op set must not bounce the session",
        );

        config_ip_transparent(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Delete).unwrap();
        assert!(
            !bgp.peers
                .get(&peer_addr())
                .unwrap()
                .config
                .transport
                .ip_transparent,
            "delete must clear the flag",
        );
        assert_eq!(
            drain_stop_events(&mut bgp).len(),
            1,
            "disabling on a live session must bounce it",
        );
    }

    /// The group spelling of `ip-transparent` propagates to members
    /// through the explicit-wins resolution: a group Set flips a member
    /// without its own statement; the member's explicit statement keeps
    /// it on across a group Delete.
    #[tokio::test]
    async fn neighbor_group_ip_transparent_inherits_and_explicit_wins() {
        let mut bgp = fresh_bgp();
        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        config_remote_as(&mut bgp, arg_words(&["10.0.0.1", "65001"]), ConfigOp::Set).unwrap();
        config_peer_neighbor_group(&mut bgp, arg_words(&["10.0.0.1", "G"]), ConfigOp::Set).unwrap();
        let _ = drain_stop_events(&mut bgp);

        super::super::neighbor_group::config_neighbor_group_ip_transparent(
            &mut bgp,
            arg_words(&["G"]),
            ConfigOp::Set,
        )
        .unwrap();
        assert!(
            bgp.peers
                .get(&peer_addr())
                .unwrap()
                .config
                .transport
                .ip_transparent,
            "a member without its own statement must inherit the group's flag",
        );

        // An explicit per-neighbor statement survives the group losing
        // its opinion.
        config_ip_transparent(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        super::super::neighbor_group::config_neighbor_group_ip_transparent(
            &mut bgp,
            arg_words(&["G"]),
            ConfigOp::Delete,
        )
        .unwrap();
        assert!(
            bgp.peers
                .get(&peer_addr())
                .unwrap()
                .config
                .transport
                .ip_transparent,
            "the explicit per-neighbor flag must outlive the group opinion",
        );
    }

    /// `neighbor X port <1-65535>`: Set stores the destination port and
    /// bounces a live session (FRR `peer_change_reset`); a no-op Set
    /// does not bounce; Delete clears back to the default (179) and
    /// bounces again so the session redials on 179.
    #[tokio::test]
    async fn peer_port_set_and_delete_bounce_live_session() {
        use crate::bgp::peer::State;
        let mut bgp = fresh_bgp();
        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        config_remote_as(&mut bgp, arg_words(&["10.0.0.1", "65001"]), ConfigOp::Set).unwrap();
        let _ = drain_stop_events(&mut bgp);
        bgp.peers.get_mut(&peer_addr()).unwrap().state = State::Established;

        config_peer_port(&mut bgp, arg_words(&["10.0.0.1", "1790"]), ConfigOp::Set).unwrap();
        assert_eq!(
            bgp.peers.get(&peer_addr()).unwrap().config.transport.port,
            Some(1790),
            "set must store the configured destination port",
        );
        assert_eq!(
            drain_stop_events(&mut bgp).len(),
            1,
            "changing the port on a live session must bounce it",
        );

        config_peer_port(&mut bgp, arg_words(&["10.0.0.1", "1790"]), ConfigOp::Set).unwrap();
        assert!(
            drain_stop_events(&mut bgp).is_empty(),
            "a no-op set must not bounce the session",
        );

        config_peer_port(&mut bgp, arg_words(&["10.0.0.1", "1790"]), ConfigOp::Delete).unwrap();
        assert_eq!(
            bgp.peers.get(&peer_addr()).unwrap().config.transport.port,
            None,
            "delete must return to the default port (179)",
        );
        assert_eq!(
            drain_stop_events(&mut bgp).len(),
            1,
            "removing the port on a live session must bounce it",
        );
    }

    /// A port change on an Idle peer is stored but never bounced — the
    /// next connect picks it up (same policy as the TTL knobs).
    #[tokio::test]
    async fn peer_port_on_idle_peer_does_not_bounce() {
        let mut bgp = fresh_bgp();
        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        config_remote_as(&mut bgp, arg_words(&["10.0.0.1", "65001"]), ConfigOp::Set).unwrap();
        let _ = drain_stop_events(&mut bgp);

        config_peer_port(&mut bgp, arg_words(&["10.0.0.1", "1790"]), ConfigOp::Set).unwrap();
        assert_eq!(
            bgp.peers.get(&peer_addr()).unwrap().config.transport.port,
            Some(1790),
            "value must still be stored on an Idle peer",
        );
        assert!(
            drain_stop_events(&mut bgp).is_empty(),
            "an Idle peer must not be bounced",
        );
    }

    /// Setting `transport passive-mode true` on a started peer that is
    /// still parked in Idle must flip it to Active immediately —
    /// listening, never dialing. Idle refuses inbound connections, so
    /// leaving the peer there until the idle-hold tick would drop a
    /// remote's connect landing in that window (and park the remote on
    /// its 120s connect-retry timer).
    #[tokio::test]
    async fn passive_mode_on_idle_started_peer_goes_active_immediately() {
        use crate::bgp::peer::State;
        let mut bgp = fresh_bgp();
        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        config_remote_as(&mut bgp, arg_words(&["10.0.0.1", "65001"]), ConfigOp::Set).unwrap();
        let _ = drain_stop_events(&mut bgp);
        assert_eq!(
            bgp.peers.get(&peer_addr()).unwrap().state,
            State::Idle,
            "started peer waits out its idle-hold in Idle",
        );

        config_transport_passive(&mut bgp, arg_words(&["10.0.0.1", "true"]), ConfigOp::Set)
            .unwrap();
        let peer = bgp.peers.get(&peer_addr()).unwrap();
        assert!(peer.config.transport.passive);
        assert_eq!(
            peer.state,
            State::Active,
            "passive peer must accept inbound connections right away",
        );
        assert!(
            drain_stop_events(&mut bgp).is_empty(),
            "the flip must not bounce anything",
        );
    }

    /// Drain `bgp.rx`, counting queued `Message::Relisten`s.
    fn drain_relisten(bgp: &mut Bgp) -> usize {
        use crate::bgp::inst::Message;
        let mut count = 0;
        while let Ok(msg) = bgp.rx.try_recv() {
            if matches!(msg, Message::Relisten) {
                count += 1;
            }
        }
        count
    }

    /// `router bgp port <0-65535>`: Set records the listener port and
    /// queues a Relisten (the event loop does the async rebind); a
    /// no-op Set queues nothing; port 0 is accepted (listener
    /// disabled); Delete restores the default 179 and queues another
    /// Relisten.
    #[tokio::test]
    async fn global_port_records_value_and_queues_relisten() {
        let mut bgp = fresh_bgp();
        assert_eq!(bgp.port, BGP_PORT, "fresh instance defaults to 179");

        config_global_port(&mut bgp, arg_words(&["1790"]), ConfigOp::Set).unwrap();
        assert_eq!(bgp.port, 1790);
        assert_eq!(
            drain_relisten(&mut bgp),
            1,
            "a port change must queue exactly one Relisten",
        );

        config_global_port(&mut bgp, arg_words(&["1790"]), ConfigOp::Set).unwrap();
        assert_eq!(
            drain_relisten(&mut bgp),
            0,
            "a no-op set must not cycle a healthy listener",
        );

        config_global_port(&mut bgp, arg_words(&["0"]), ConfigOp::Set).unwrap();
        assert_eq!(bgp.port, 0, "port 0 (listener disabled) is accepted");
        assert_eq!(drain_relisten(&mut bgp), 1);

        config_global_port(&mut bgp, arg_words(&["0"]), ConfigOp::Delete).unwrap();
        assert_eq!(bgp.port, BGP_PORT, "delete must restore the default 179");
        assert_eq!(drain_relisten(&mut bgp), 1);
    }

    /// A single-hop eBGP peer whose address is not on a connected subnet
    /// is gated by the connected check; learning the link does not help
    /// (the peer's loopback is off-subnet) but `disable-connected-check`
    /// lifts the gate. With no interface knowledge the check fails open.
    #[tokio::test]
    async fn connected_check_gates_unconnected_single_hop_ebgp() {
        let mut bgp = fresh_bgp();
        bgp.asn = 65000;
        // eBGP peer reachable only via its loopback (10.255.0.2).
        let loop_peer = IpAddr::V4(Ipv4Addr::new(10, 255, 0, 2));
        config_peer(&mut bgp, arg_words(&["10.255.0.2"]), ConfigOp::Set).unwrap();
        config_remote_as(&mut bgp, arg_words(&["10.255.0.2", "65001"]), ConfigOp::Set).unwrap();

        // No interface knowledge yet → fail open.
        assert!(
            bgp.peers.get(&loop_peer).unwrap().connected_check_ok(),
            "with no connected-subnet knowledge the check fails open",
        );

        // Learn the directly-connected /24; the loopback peer is not in it.
        bgp.connected_subnets.record(&link_addr("10.0.0.1/24"));
        bgp.refresh_connected();
        let peer = bgp.peers.get(&loop_peer).unwrap();
        assert!(peer.is_ebgp());
        assert!(
            !peer.shared_network,
            "loopback peer is not on the connected /24"
        );
        assert!(
            !peer.connected_check_ok(),
            "a single-hop eBGP peer off every connected subnet must be gated",
        );

        // The override lifts the gate.
        config_disable_connected_check(&mut bgp, arg_words(&["10.255.0.2"]), ConfigOp::Set)
            .unwrap();
        assert!(
            bgp.peers.get(&loop_peer).unwrap().connected_check_ok(),
            "disable-connected-check exempts the peer",
        );

        // So does learning a subnet that actually covers the peer.
        config_disable_connected_check(&mut bgp, arg_words(&["10.255.0.2"]), ConfigOp::Delete)
            .unwrap();
        bgp.connected_subnets.record(&link_addr("10.255.0.1/24"));
        bgp.refresh_connected();
        assert!(
            bgp.peers.get(&loop_peer).unwrap().connected_check_ok(),
            "once the peer is on a connected subnet the check passes",
        );
    }

    /// The connected check never applies to iBGP, multihop or GTSM peers,
    /// even when they are off every connected subnet.
    #[tokio::test]
    async fn connected_check_never_gates_ibgp_or_multihop() {
        let mut bgp = fresh_bgp();
        bgp.asn = 65000;
        // Only a /24 link is connected; both peers below are off-subnet.
        bgp.connected_subnets.record(&link_addr("10.0.0.1/24"));

        // iBGP peer (remote-as == local) — never gated.
        let ibgp = IpAddr::V4(Ipv4Addr::new(10, 255, 0, 9));
        config_peer(&mut bgp, arg_words(&["10.255.0.9"]), ConfigOp::Set).unwrap();
        config_remote_as(&mut bgp, arg_words(&["10.255.0.9", "65000"]), ConfigOp::Set).unwrap();

        // eBGP peer with ebgp-multihop — never gated.
        let mh = IpAddr::V4(Ipv4Addr::new(10, 255, 0, 8));
        config_peer(&mut bgp, arg_words(&["10.255.0.8"]), ConfigOp::Set).unwrap();
        config_remote_as(&mut bgp, arg_words(&["10.255.0.8", "65001"]), ConfigOp::Set).unwrap();
        config_ebgp_multihop(&mut bgp, arg_words(&["10.255.0.8", "5"]), ConfigOp::Set).unwrap();

        bgp.refresh_connected();
        assert!(
            !bgp.peers.get(&ibgp).unwrap().shared_network,
            "iBGP peer is off-subnet",
        );
        assert!(
            bgp.peers.get(&ibgp).unwrap().connected_check_ok(),
            "iBGP is never subject to the connected check",
        );
        assert!(
            bgp.peers.get(&mh).unwrap().connected_check_ok(),
            "a multihop eBGP peer is never subject to the connected check",
        );
    }

    /// `Peer::session_ttl` resolution: a directly-connected eBGP peer
    /// defaults to TTL 1, `ebgp-multihop N` raises it to N, and
    /// `ttl-security` overrides both with 255.
    #[tokio::test]
    async fn session_ttl_ebgp_default_multihop_and_ttl_security() {
        let mut bgp = fresh_bgp(); // local asn 0
        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        // remote-as 65001 != local 0 ⇒ eBGP.
        config_remote_as(&mut bgp, arg_words(&["10.0.0.1", "65001"]), ConfigOp::Set).unwrap();
        assert_eq!(
            bgp.peers.get(&peer_addr()).unwrap().session_ttl(),
            1,
            "directly-connected eBGP must default to TTL 1",
        );

        // ebgp-multihop raises the egress TTL.
        config_ebgp_multihop(&mut bgp, arg_words(&["10.0.0.1", "10"]), ConfigOp::Set).unwrap();
        assert_eq!(
            bgp.peers.get(&peer_addr()).unwrap().session_ttl(),
            10,
            "ebgp-multihop N must set the egress TTL to N",
        );

        // Clearing ebgp-multihop returns to the eBGP default.
        config_ebgp_multihop(&mut bgp, arg_words(&["10.0.0.1", "10"]), ConfigOp::Delete).unwrap();
        assert_eq!(bgp.peers.get(&peer_addr()).unwrap().session_ttl(), 1);

        // ttl-security alone ⇒ 255 (the two options are mutually
        // exclusive at config time, so they are set separately here).
        config_ttl_security(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        assert_eq!(
            bgp.peers.get(&peer_addr()).unwrap().session_ttl(),
            255,
            "ttl-security ⇒ 255",
        );

        // Defensive precedence inside session_ttl: even if both fields
        // somehow coexisted (the callbacks reject this — see the
        // mutual-exclusion tests), ttl-security wins. Set the field
        // directly to exercise that fallback branch.
        bgp.peers
            .get_mut(&peer_addr())
            .unwrap()
            .config
            .transport
            .ebgp_multihop = Some(10);
        assert_eq!(
            bgp.peers.get(&peer_addr()).unwrap().session_ttl(),
            255,
            "ttl-security must win over a coexisting ebgp-multihop",
        );
    }

    /// An iBGP peer always uses TTL 255, and `ebgp-multihop` is ignored
    /// on it (mirroring FRR).
    #[tokio::test]
    async fn session_ttl_ibgp_is_255_and_ignores_multihop() {
        let mut bgp = fresh_bgp();
        bgp.asn = 65000;
        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        // remote-as == local asn ⇒ iBGP.
        config_remote_as(&mut bgp, arg_words(&["10.0.0.1", "65000"]), ConfigOp::Set).unwrap();
        assert_eq!(
            bgp.peers.get(&peer_addr()).unwrap().session_ttl(),
            255,
            "iBGP must use TTL 255",
        );

        config_ebgp_multihop(&mut bgp, arg_words(&["10.0.0.1", "5"]), ConfigOp::Set).unwrap();
        assert_eq!(
            bgp.peers.get(&peer_addr()).unwrap().session_ttl(),
            255,
            "ebgp-multihop must be ignored on an iBGP peer",
        );
    }

    /// `ebgp-multihop` stores the hop count, is idempotent on a no-op
    /// set, bounces an established session on change, and clears on
    /// delete.
    #[tokio::test]
    async fn ebgp_multihop_sets_value_and_bounces_live_session() {
        use crate::bgp::peer::State;
        let mut bgp = fresh_bgp();
        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        config_remote_as(&mut bgp, arg_words(&["10.0.0.1", "65001"]), ConfigOp::Set).unwrap();
        let _ = drain_stop_events(&mut bgp);
        bgp.peers.get_mut(&peer_addr()).unwrap().state = State::Established;

        // Set 5 → stored + one bounce.
        config_ebgp_multihop(&mut bgp, arg_words(&["10.0.0.1", "5"]), ConfigOp::Set).unwrap();
        assert_eq!(
            bgp.peers
                .get(&peer_addr())
                .unwrap()
                .config
                .transport
                .ebgp_multihop,
            Some(5),
        );
        assert_eq!(
            drain_stop_events(&mut bgp).len(),
            1,
            "changing ebgp-multihop on a live session must bounce it",
        );

        // Same value again → no-op, no bounce.
        bgp.peers.get_mut(&peer_addr()).unwrap().state = State::Established;
        config_ebgp_multihop(&mut bgp, arg_words(&["10.0.0.1", "5"]), ConfigOp::Set).unwrap();
        assert!(
            drain_stop_events(&mut bgp).is_empty(),
            "re-setting the same hop count must not bounce",
        );

        // Delete → cleared + bounce.
        config_ebgp_multihop(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Delete).unwrap();
        assert_eq!(
            bgp.peers
                .get(&peer_addr())
                .unwrap()
                .config
                .transport
                .ebgp_multihop,
            None,
        );
        assert_eq!(
            drain_stop_events(&mut bgp).len(),
            1,
            "deleting ebgp-multihop on a live session must bounce it",
        );
    }

    /// ttl-security and ebgp-multihop are mutually exclusive: with
    /// ebgp-multihop already set, a `set ... ttl-security` is refused
    /// (the existing setting wins) and does not bounce the session.
    #[tokio::test]
    async fn ttl_security_refused_when_ebgp_multihop_set() {
        let mut bgp = fresh_bgp();
        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        config_remote_as(&mut bgp, arg_words(&["10.0.0.1", "65001"]), ConfigOp::Set).unwrap();
        config_ebgp_multihop(&mut bgp, arg_words(&["10.0.0.1", "5"]), ConfigOp::Set).unwrap();
        bgp.peers.get_mut(&peer_addr()).unwrap().state = crate::bgp::peer::State::Established;
        let _ = drain_stop_events(&mut bgp);

        config_ttl_security(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();

        let p = bgp.peers.get(&peer_addr()).unwrap();
        assert!(
            !p.config.transport.ttl_security,
            "ttl-security must be refused while ebgp-multihop is set",
        );
        assert_eq!(
            p.config.transport.ebgp_multihop,
            Some(5),
            "the existing ebgp-multihop must be left untouched",
        );
        assert!(
            drain_stop_events(&mut bgp).is_empty(),
            "a refused config must not bounce the session",
        );
    }

    /// The symmetric direction: with ttl-security already set, a
    /// `set ... ebgp-multihop N` is refused.
    #[tokio::test]
    async fn ebgp_multihop_refused_when_ttl_security_set() {
        let mut bgp = fresh_bgp();
        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        config_remote_as(&mut bgp, arg_words(&["10.0.0.1", "65001"]), ConfigOp::Set).unwrap();
        config_ttl_security(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        bgp.peers.get_mut(&peer_addr()).unwrap().state = crate::bgp::peer::State::Established;
        let _ = drain_stop_events(&mut bgp);

        config_ebgp_multihop(&mut bgp, arg_words(&["10.0.0.1", "5"]), ConfigOp::Set).unwrap();

        let p = bgp.peers.get(&peer_addr()).unwrap();
        assert_eq!(
            p.config.transport.ebgp_multihop, None,
            "ebgp-multihop must be refused while ttl-security is set",
        );
        assert!(
            p.config.transport.ttl_security,
            "the existing ttl-security must be left untouched",
        );
        assert!(
            drain_stop_events(&mut bgp).is_empty(),
            "a refused config must not bounce the session",
        );
    }

    /// Peer references the group before any remote-as is configured
    /// on it: the peer stays dormant until the group gets its asn,
    /// at which point the reactive sweep adopts and starts.
    #[tokio::test]
    async fn peer_first_then_group_adopts_via_sweep() {
        let mut bgp = fresh_bgp();
        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        // Group doesn't exist yet — reference is recorded; peer dormant.
        config_peer_neighbor_group(&mut bgp, arg_words(&["10.0.0.1", "RR"]), ConfigOp::Set)
            .unwrap();
        {
            let peer = bgp.peers.get(&peer_addr()).unwrap();
            assert_eq!(peer.remote_as, 0);
            assert!(!peer.active);
        }
        // Group's remote-as lands — reactive sweep should adopt.
        config_neighbor_group_remote_as(&mut bgp, arg_words(&["RR", "65000"]), ConfigOp::Set)
            .unwrap();
        let peer = bgp.peers.get(&peer_addr()).unwrap();
        assert_eq!(peer.remote_as, 65000);
        assert!(peer.config.remote_as_inherited);
        assert!(peer.active);
    }

    /// Explicit per-peer remote-as always wins, even if the group
    /// reference is added afterwards.
    #[tokio::test]
    async fn explicit_remote_as_overrides_group() {
        let mut bgp = fresh_bgp();
        config_neighbor_group_remote_as(&mut bgp, arg_words(&["RR", "65000"]), ConfigOp::Set)
            .unwrap();
        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        // Explicit remote-as first.
        config_remote_as(&mut bgp, arg_words(&["10.0.0.1", "65001"]), ConfigOp::Set).unwrap();
        // Now attach the group — must NOT clobber the explicit value.
        config_peer_neighbor_group(&mut bgp, arg_words(&["10.0.0.1", "RR"]), ConfigOp::Set)
            .unwrap();
        let peer = bgp.peers.get(&peer_addr()).unwrap();
        assert_eq!(peer.remote_as, 65001, "explicit asn must win");
        assert!(!peer.config.remote_as_inherited);
    }

    /// Deleting the whole group cascades through `sweep_peers_for_group`
    /// and tears inherited peers down. Verified by asserting the
    /// peer's post-state and that `Event::Stop` was enqueued.
    #[tokio::test]
    async fn group_delete_cascades_to_inherited_peers() {
        let mut bgp = fresh_bgp();
        config_neighbor_group_remote_as(&mut bgp, arg_words(&["RR", "65000"]), ConfigOp::Set)
            .unwrap();
        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        config_peer_neighbor_group(&mut bgp, arg_words(&["10.0.0.1", "RR"]), ConfigOp::Set)
            .unwrap();
        let peer_ident = bgp.peers.get(&peer_addr()).unwrap().ident;
        // Drain the no-op channel state before the delete.
        let _ = drain_stop_events(&mut bgp);

        config_neighbor_group(&mut bgp, arg_words(&["RR"]), ConfigOp::Delete).unwrap();

        let peer = bgp.peers.get(&peer_addr()).unwrap();
        assert_eq!(peer.remote_as, 0);
        assert!(!peer.config.remote_as_inherited);
        assert!(!peer.active);
        assert!(
            drain_stop_events(&mut bgp).contains(&peer_ident),
            "Event::Stop must have been enqueued",
        );
        assert!(
            !bgp.neighbor_groups.contains_key("RR"),
            "group entry removed after cascade",
        );
    }

    /// Changing the group's remote-as while a peer is actively
    /// inheriting bounces the peer (resets `active`, enqueues
    /// `Event::Stop`) so the FSM renegotiates with the new asn.
    #[tokio::test]
    async fn group_remote_as_change_rebounces_active_peer() {
        let mut bgp = fresh_bgp();
        config_neighbor_group_remote_as(&mut bgp, arg_words(&["RR", "65000"]), ConfigOp::Set)
            .unwrap();
        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        config_peer_neighbor_group(&mut bgp, arg_words(&["10.0.0.1", "RR"]), ConfigOp::Set)
            .unwrap();
        let peer_ident = bgp.peers.get(&peer_addr()).unwrap().ident;
        assert!(bgp.peers.get(&peer_addr()).unwrap().active);
        let _ = drain_stop_events(&mut bgp);

        config_neighbor_group_remote_as(&mut bgp, arg_words(&["RR", "65001"]), ConfigOp::Set)
            .unwrap();

        let peer = bgp.peers.get(&peer_addr()).unwrap();
        assert_eq!(peer.remote_as, 65001, "new asn applied");
        assert!(peer.config.remote_as_inherited);
        assert!(!peer.active, "active cleared in preparation for FSM bounce");
        assert!(
            drain_stop_events(&mut bgp).contains(&peer_ident),
            "Event::Stop must have been enqueued",
        );
    }

    // ---- group afi-safi inheritance ------------------------------

    use super::super::neighbor_group::{
        config_neighbor_group_afi_safi, config_neighbor_group_afi_safi_enabled,
    };

    fn v4() -> AfiSafi {
        AfiSafi::new(Afi::Ip, Safi::Unicast)
    }

    fn v6() -> AfiSafi {
        AfiSafi::new(Afi::Ip6, Safi::Unicast)
    }

    fn peer_mp_families(bgp: &Bgp) -> Vec<AfiSafi> {
        bgp.peers
            .get(&peer_addr())
            .expect("peer exists")
            .config
            .mp
            .keys()
            .copied()
            .collect()
    }

    /// Group `afi-safi ipv6 enabled true` flows to a member peer's
    /// effective MP set, and `enabled false` on ipv4 overrides the built-in
    /// default. The member here is not Established, so it does not bounce —
    /// its first OPEN carries the change (the Established case bounces; see
    /// `group_afi_safi_change_bounces_established_member`).
    #[tokio::test]
    async fn group_afi_safi_propagates_to_member() {
        let mut bgp = fresh_bgp();
        config_neighbor_group_remote_as(&mut bgp, arg_words(&["G", "65000"]), ConfigOp::Set)
            .unwrap();
        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        config_peer_neighbor_group(&mut bgp, arg_words(&["10.0.0.1", "G"]), ConfigOp::Set).unwrap();
        let _ = drain_stop_events(&mut bgp);

        config_neighbor_group_afi_safi_enabled(
            &mut bgp,
            arg_words(&["G", "ipv6", "true"]),
            ConfigOp::Set,
        )
        .unwrap();
        assert_eq!(peer_mp_families(&bgp), vec![v4(), v6()]);

        config_neighbor_group_afi_safi_enabled(
            &mut bgp,
            arg_words(&["G", "ipv4", "false"]),
            ConfigOp::Set,
        )
        .unwrap();
        assert_eq!(peer_mp_families(&bgp), vec![v6()]);
        assert!(
            drain_stop_events(&mut bgp).is_empty(),
            "a not-yet-Established member must not bounce",
        );
    }

    /// Changing a group's afi-safi opinion is a capability change, so an
    /// Established member renegotiates: its MP set changes and it is sent
    /// `Event::Stop` (the `clear bgp ... hard` teardown). Mirrors the
    /// per-peer `config_afi_safi` bounce, on the group path.
    #[tokio::test]
    async fn group_afi_safi_change_bounces_established_member() {
        let mut bgp = fresh_bgp();
        config_neighbor_group_remote_as(&mut bgp, arg_words(&["G", "65000"]), ConfigOp::Set)
            .unwrap();
        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        config_peer_neighbor_group(&mut bgp, arg_words(&["10.0.0.1", "G"]), ConfigOp::Set).unwrap();
        let peer_ident = bgp.peers.get(&peer_addr()).unwrap().ident;
        // Bring the member up, then drain the setup events.
        bgp.peers.get_mut(&peer_addr()).unwrap().state = crate::bgp::peer::State::Established;
        let _ = drain_stop_events(&mut bgp);

        // Enabling a new family on the group bounces the Established member.
        config_neighbor_group_afi_safi_enabled(
            &mut bgp,
            arg_words(&["G", "mup", "true"]),
            ConfigOp::Set,
        )
        .unwrap();
        assert_eq!(peer_mp_families(&bgp).len(), 3, "v4 + IPv4/IPv6 MUP");
        assert!(
            drain_stop_events(&mut bgp).contains(&peer_ident),
            "enabling a group afi-safi must bounce an Established member",
        );

        // A redundant set (no family-set change) must not bounce.
        config_neighbor_group_afi_safi_enabled(
            &mut bgp,
            arg_words(&["G", "mup", "true"]),
            ConfigOp::Set,
        )
        .unwrap();
        assert!(
            drain_stop_events(&mut bgp).is_empty(),
            "a redundant group afi-safi set must not bounce",
        );

        // Disabling the family again also bounces (capability withdrawn).
        config_neighbor_group_afi_safi_enabled(
            &mut bgp,
            arg_words(&["G", "mup", "true"]),
            ConfigOp::Delete,
        )
        .unwrap();
        assert!(
            drain_stop_events(&mut bgp).contains(&peer_ident),
            "disabling a group afi-safi must bounce an Established member",
        );
    }

    /// Two Established peers with the same signature, attached the way
    /// the Established edge does it.
    fn two_attached_peers(bgp: &mut Bgp, addrs: [&str; 2], ebgp: bool) -> [usize; 2] {
        use bgp_packet::CapMultiProtocol;
        let mut idents = [0usize; 2];
        for (i, addr) in addrs.iter().enumerate() {
            config_peer(bgp, arg_words(&[addr]), ConfigOp::Set).unwrap();
            let peer = bgp.peers.get_mut(&addr.parse::<IpAddr>().unwrap()).unwrap();
            peer.state = super::super::peer::State::Established;
            if ebgp {
                peer.peer_type = super::super::peer::PeerType::EBGP;
                peer.remote_as = 65002;
            }
            let key = CapMultiProtocol::new(&Afi::Ip, &Safi::Unicast);
            let entry = peer.cap_map.entries.get_mut(&key).expect("pre-seeded");
            entry.send = true;
            entry.recv = true;
            idents[i] = peer.ident;
        }
        let router_id = bgp.router_id;
        for ident in idents {
            super::super::update_group::attach(
                &mut bgp.update_groups,
                &mut bgp.peers,
                ident,
                router_id,
                bgp.as_sets_withdraw,
            );
        }
        idents
    }

    fn v4_group_of(bgp: &Bgp, addr: &str) -> super::super::update_group::UpdateGroupId {
        bgp.peers
            .get(&addr.parse::<IpAddr>().unwrap())
            .unwrap()
            .update_group_id[&AfiSafi::new(Afi::Ip, Safi::Unicast)]
            .clone()
    }

    fn v4_sig_of(
        bgp: &Bgp,
        id: &super::super::update_group::UpdateGroupId,
    ) -> super::super::update_group::UpdateGroupSig {
        bgp.update_groups[&AfiSafi::new(Afi::Ip, Safi::Unicast)]
            .groups
            .values()
            .find(|g| g.id == *id)
            .map(|g| g.sig.clone())
            .expect("group exists")
    }

    /// Review finding #4: `afi-safi ipv4 policy out` / `prefix-set out`
    /// bound on an Established peer must move it out of the group it
    /// shares with a plain peer in the same handler call — before the
    /// policy actor answers — and unbinding must merge it back. The
    /// policy path leaves the commit-end re-sync queue alone: its own
    /// resolve path runs the soft-out.
    #[tokio::test]
    async fn binding_an_outbound_policy_on_an_established_peer_regroups_it_at_once() {
        let mut bgp = fresh_bgp();
        two_attached_peers(&mut bgp, ["10.0.0.4", "10.0.0.5"], false);
        assert_eq!(v4_group_of(&bgp, "10.0.0.4"), v4_group_of(&bgp, "10.0.0.5"));

        config_afi_safi_policy_out(
            &mut bgp,
            arg_words(&["10.0.0.4", "ipv4", "DENY"]),
            ConfigOp::Set,
        )
        .unwrap();
        assert_ne!(
            v4_group_of(&bgp, "10.0.0.4"),
            v4_group_of(&bgp, "10.0.0.5"),
            "the bound peer must leave the shared group in the handler"
        );
        assert_eq!(
            v4_sig_of(&bgp, &v4_group_of(&bgp, "10.0.0.4"))
                .policy_out_name
                .as_deref(),
            Some("DENY"),
            "and sit in the group of its new signature"
        );
        assert!(
            bgp.regroup_resync.is_empty(),
            "the policy path re-syncs through the policy reply, not the commit-end drain"
        );

        config_afi_safi_prefix_out(
            &mut bgp,
            arg_words(&["10.0.0.5", "ipv4", "PFX"]),
            ConfigOp::Set,
        )
        .unwrap();
        assert_eq!(
            v4_sig_of(&bgp, &v4_group_of(&bgp, "10.0.0.5"))
                .prefix_set_out_name
                .as_deref(),
            Some("PFX"),
            "prefix-set out is a signature field too"
        );

        config_afi_safi_policy_out(
            &mut bgp,
            arg_words(&["10.0.0.4", "ipv4", "DENY"]),
            ConfigOp::Delete,
        )
        .unwrap();
        config_afi_safi_prefix_out(
            &mut bgp,
            arg_words(&["10.0.0.5", "ipv4", "PFX"]),
            ConfigOp::Delete,
        )
        .unwrap();
        assert_eq!(
            v4_group_of(&bgp, "10.0.0.4"),
            v4_group_of(&bgp, "10.0.0.5"),
            "unbinding merges the peers back into one group"
        );
    }

    /// Review finding #21 via the same helper: a signature-bearing knob
    /// that changes on an Established peer with no handler-level regroup
    /// (here `as-override`) is picked up by the commit-end sweep, which
    /// moves exactly that peer and queues it for the outbound re-sync
    /// that `finish_commit_regroup` drains.
    #[tokio::test]
    async fn commit_end_sweep_regroups_and_resyncs_a_peer_whose_knob_changed() {
        let mut bgp = fresh_bgp();
        let [a, _b] = two_attached_peers(&mut bgp, ["10.0.0.4", "10.0.0.5"], true);
        assert_eq!(v4_group_of(&bgp, "10.0.0.4"), v4_group_of(&bgp, "10.0.0.5"));
        assert!(regroup_stale_peers(&mut bgp).is_empty(), "nothing changed");

        bgp.peers
            .get_mut(&"10.0.0.4".parse::<IpAddr>().unwrap())
            .unwrap()
            .config
            .as_override = true;
        assert_eq!(
            regroup_stale_peers(&mut bgp),
            vec![a],
            "only the changed peer moves"
        );
        assert_ne!(v4_group_of(&bgp, "10.0.0.4"), v4_group_of(&bgp, "10.0.0.5"));
        assert_eq!(
            v4_sig_of(&bgp, &v4_group_of(&bgp, "10.0.0.4")).as_override_target,
            Some(65002)
        );
        assert!(
            bgp.regroup_resync.contains(&a),
            "queued for the commit-end re-sync"
        );

        finish_commit_regroup(&mut bgp);
        assert!(bgp.regroup_resync.is_empty(), "drained");
        assert!(
            regroup_stale_peers(&mut bgp).is_empty(),
            "stable after the sweep"
        );
    }

    /// `rpki send-state-community` is a signature field of the IPv4 and
    /// IPv6 unicast groups only: set on an Established peer it moves that
    /// peer out of the group it shared at the commit-end sweep, which
    /// queues it for the outbound re-sync; deleted, the peers share one
    /// group again. It never splits another family's group.
    #[tokio::test]
    async fn send_state_community_regroups_a_live_peer_at_commit_end() {
        use super::super::update_group::signature_of;
        let mut bgp = fresh_bgp();
        let [a, _b] = two_attached_peers(&mut bgp, ["10.0.0.4", "10.0.0.5"], false);
        assert_eq!(v4_group_of(&bgp, "10.0.0.4"), v4_group_of(&bgp, "10.0.0.5"));

        config_rpki_send_state_community(&mut bgp, arg_words(&["10.0.0.4"]), ConfigOp::Set)
            .unwrap();
        assert_eq!(
            regroup_stale_peers(&mut bgp),
            vec![a],
            "only the sender moves"
        );
        assert_ne!(v4_group_of(&bgp, "10.0.0.4"), v4_group_of(&bgp, "10.0.0.5"));
        assert!(v4_sig_of(&bgp, &v4_group_of(&bgp, "10.0.0.4")).rpki_send_state_community);
        assert!(bgp.regroup_resync.contains(&a), "queued for the re-sync");
        finish_commit_regroup(&mut bgp);
        assert!(bgp.regroup_resync.is_empty(), "drained");

        let peer = bgp
            .peers
            .get_mut(&"10.0.0.4".parse::<IpAddr>().unwrap())
            .unwrap();
        for (afi, safi) in [
            (Afi::Ip6, Safi::Unicast),
            (Afi::Ip, Safi::MplsVpn),
            (Afi::L2vpn, Safi::Evpn),
        ] {
            let entry = peer
                .cap_map
                .entries
                .entry(bgp_packet::CapMultiProtocol::new(&afi, &safi))
                .or_default();
            entry.send = true;
            entry.recv = true;
        }
        let peer = &*peer;
        for (afi, safi, want) in [
            (Afi::Ip, Safi::Unicast, true),
            (Afi::Ip6, Safi::Unicast, true),
            (Afi::Ip, Safi::MplsVpn, false),
            (Afi::L2vpn, Safi::Evpn, false),
        ] {
            assert_eq!(
                signature_of(peer, afi, safi).map(|sig| sig.rpki_send_state_community),
                Some(want),
                "{afi:?} {safi:?}"
            );
        }

        config_rpki_send_state_community(&mut bgp, arg_words(&["10.0.0.4"]), ConfigOp::Delete)
            .unwrap();
        assert_eq!(regroup_stale_peers(&mut bgp), vec![a]);
        assert_eq!(v4_group_of(&bgp, "10.0.0.4"), v4_group_of(&bgp, "10.0.0.5"));
    }

    /// An explicit per-peer `afi-safi <name> enabled` statement wins
    /// over the group's opinion — in either order of arrival.
    #[tokio::test]
    async fn peer_explicit_afi_safi_wins_over_group() {
        let mut bgp = fresh_bgp();
        config_neighbor_group_remote_as(&mut bgp, arg_words(&["G", "65000"]), ConfigOp::Set)
            .unwrap();
        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        config_peer_neighbor_group(&mut bgp, arg_words(&["10.0.0.1", "G"]), ConfigOp::Set).unwrap();

        // Peer says ipv4 on; a later group opinion of ipv4 off must
        // not override it.
        config_afi_safi(
            &mut bgp,
            arg_words(&["10.0.0.1", "ipv4", "true"]),
            ConfigOp::Set,
        )
        .unwrap();
        config_neighbor_group_afi_safi_enabled(
            &mut bgp,
            arg_words(&["G", "ipv4", "false"]),
            ConfigOp::Set,
        )
        .unwrap();
        assert_eq!(peer_mp_families(&bgp), vec![v4()]);

        // Removing the explicit statement lets the group opinion
        // through.
        config_afi_safi(
            &mut bgp,
            arg_words(&["10.0.0.1", "ipv4", "true"]),
            ConfigOp::Delete,
        )
        .unwrap();
        assert_eq!(peer_mp_families(&bgp), Vec::<AfiSafi>::new());
    }

    /// An AFI/SAFI is a Multiprotocol *capability*: enabling or disabling
    /// one on an Established neighbor changes the negotiated set, which is
    /// fixed at OPEN time, so the session must bounce (`Event::Stop`, the
    /// `clear bgp ... hard` teardown) to renegotiate. This is NOT
    /// MUP-specific — pinned across IPv6 unicast, EVPN, VPNv4 and
    /// mup. A peer that has not Established yet carries the change
    /// in its first OPEN (no bounce); a redundant set leaves the family set
    /// unchanged (no bounce).
    #[tokio::test]
    async fn afi_safi_change_bounces_established_peer() {
        for fam in ["ipv6", "evpn", "vpnv4", "mup"] {
            let mut bgp = fresh_bgp();
            config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
            let peer_ident = bgp.peers.get(&peer_addr()).unwrap().ident;

            // Not Established yet → the upcoming OPEN carries it → no bounce.
            config_afi_safi(
                &mut bgp,
                arg_words(&["10.0.0.1", fam, "true"]),
                ConfigOp::Set,
            )
            .unwrap();
            assert!(
                drain_stop_events(&mut bgp).is_empty(),
                "{fam}: a not-yet-Established peer must not bounce",
            );

            // Bring the session up.
            bgp.peers.get_mut(&peer_addr()).unwrap().state = crate::bgp::peer::State::Established;
            let _ = drain_stop_events(&mut bgp);

            // Redundant set (already enabled) → family set unchanged → no bounce.
            config_afi_safi(
                &mut bgp,
                arg_words(&["10.0.0.1", fam, "true"]),
                ConfigOp::Set,
            )
            .unwrap();
            assert!(
                drain_stop_events(&mut bgp).is_empty(),
                "{fam}: a redundant set must not bounce",
            );

            // Disabling on the live session withdraws the capability → bounce.
            config_afi_safi(
                &mut bgp,
                arg_words(&["10.0.0.1", fam, "true"]),
                ConfigOp::Delete,
            )
            .unwrap();
            assert!(
                drain_stop_events(&mut bgp).contains(&peer_ident),
                "{fam}: disabling on an Established peer must bounce",
            );

            // Re-enabling changes the set back → bounce again.
            config_afi_safi(
                &mut bgp,
                arg_words(&["10.0.0.1", fam, "true"]),
                ConfigOp::Set,
            )
            .unwrap();
            assert!(
                drain_stop_events(&mut bgp).contains(&peer_ident),
                "{fam}: re-enabling on an Established peer must bounce",
            );
        }
    }

    /// The OPEN is what carries the family set, so the bounce follows the
    /// OPEN, not Established: a change made while our OPEN is out
    /// (OpenSent, OpenConfirm) restarts the attempt, which would otherwise
    /// come up on the families already sent. Before the OPEN is built
    /// (Idle, Connect, Active) nothing bounces.
    #[tokio::test]
    async fn afi_safi_change_bounces_a_peer_whose_open_is_out() {
        use crate::bgp::peer::State;
        for (state, bounces) in [
            (State::Idle, false),
            (State::Connect, false),
            (State::Active, false),
            (State::OpenSent, true),
            (State::OpenConfirm, true),
            (State::Established, true),
        ] {
            let mut bgp = fresh_bgp();
            config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
            let peer_ident = bgp.peers.get(&peer_addr()).unwrap().ident;
            bgp.peers.get_mut(&peer_addr()).unwrap().state = state;
            let _ = drain_stop_events(&mut bgp);

            config_afi_safi(
                &mut bgp,
                arg_words(&["10.0.0.1", "evpn", "true"]),
                ConfigOp::Set,
            )
            .unwrap();
            assert_eq!(
                drain_stop_events(&mut bgp).contains(&peer_ident),
                bounces,
                "{state:?}: enabling a family",
            );

            config_afi_safi(
                &mut bgp,
                arg_words(&["10.0.0.1", "ipv4", "false"]),
                ConfigOp::Set,
            )
            .unwrap();
            assert_eq!(
                drain_stop_events(&mut bgp).contains(&peer_ident),
                bounces,
                "{state:?}: disabling a family",
            );
        }
    }

    /// A neighbor's own `add-path` follows the same rule: the capability
    /// is in the OPEN, so a change of the effective mode bounces a session
    /// whose OPEN is out. It used not to bounce in any state, and the new
    /// mode waited for a `clear bgp`. A statement that leaves the mode as
    /// it was does not bounce.
    #[tokio::test]
    async fn add_path_change_bounces_a_peer_whose_open_is_out() {
        use crate::bgp::peer::State;
        for (state, bounces) in [
            (State::Idle, false),
            (State::Connect, false),
            (State::Active, false),
            (State::OpenSent, true),
            (State::OpenConfirm, true),
            (State::Established, true),
        ] {
            let mut bgp = fresh_bgp();
            config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
            let peer_ident = bgp.peers.get(&peer_addr()).unwrap().ident;
            bgp.peers.get_mut(&peer_addr()).unwrap().state = state;
            let _ = drain_stop_events(&mut bgp);

            let mut step = |mode: &str, op: ConfigOp| {
                config_add_path(&mut bgp, arg_words(&["10.0.0.1", "ipv4", mode]), op).unwrap();
                drain_stop_events(&mut bgp).contains(&peer_ident)
            };
            assert_eq!(
                step("send-receive", ConfigOp::Set),
                bounces,
                "{state:?}: set"
            );
            assert!(
                !step("send-receive", ConfigOp::Set),
                "{state:?}: the same mode again"
            );
            assert_eq!(
                step("receive", ConfigOp::Set),
                bounces,
                "{state:?}: another mode"
            );
            assert_eq!(
                step("receive", ConfigOp::Delete),
                bounces,
                "{state:?}: delete"
            );
        }
    }

    /// A neighbor's per-family graceful-restart statements follow the same
    /// rule: the Graceful Restart and Long-Lived Graceful Restart
    /// capabilities are in the OPEN, so a change bounces a session whose
    /// OPEN is out. They used not to bounce in any state. A statement that
    /// leaves the settings as they were does not bounce.
    #[tokio::test]
    async fn graceful_restart_change_bounces_a_peer_whose_open_is_out() {
        use crate::bgp::peer::State;
        for (state, bounces) in [
            (State::Idle, false),
            (State::Connect, false),
            (State::Active, false),
            (State::OpenSent, true),
            (State::OpenConfirm, true),
            (State::Established, true),
        ] {
            let mut bgp = fresh_bgp();
            config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
            let peer_ident = bgp.peers.get(&peer_addr()).unwrap().ident;
            bgp.peers.get_mut(&peer_addr()).unwrap().state = state;
            let _ = drain_stop_events(&mut bgp);
            let stopped = |bgp: &mut Bgp| drain_stop_events(bgp).contains(&peer_ident);

            // graceful-restart enabled
            let gr = |bgp: &mut Bgp, value: &str| {
                config_restart(bgp, arg_words(&["10.0.0.1", "ipv4", value]), ConfigOp::Set).unwrap()
            };
            gr(&mut bgp, "true");
            assert_eq!(stopped(&mut bgp), bounces, "{state:?}: enable");
            gr(&mut bgp, "true");
            assert!(!stopped(&mut bgp), "{state:?}: enabled again");
            gr(&mut bgp, "false");
            assert_eq!(stopped(&mut bgp), bounces, "{state:?}: disable");
            gr(&mut bgp, "false");
            assert!(!stopped(&mut bgp), "{state:?}: disabled again");

            // long-lived-graceful-restart enabled, then its restart-time
            config_llgr(
                &mut bgp,
                arg_words(&["10.0.0.1", "ipv4", "true"]),
                ConfigOp::Set,
            )
            .unwrap();
            assert_eq!(stopped(&mut bgp), bounces, "{state:?}: llgr enable");
            let llgr_time = |bgp: &mut Bgp, op: ConfigOp| {
                config_llgr_restart_time(bgp, arg_words(&["10.0.0.1", "ipv4", "300"]), op).unwrap()
            };
            llgr_time(&mut bgp, ConfigOp::Set);
            assert_eq!(stopped(&mut bgp), bounces, "{state:?}: llgr restart-time");
            llgr_time(&mut bgp, ConfigOp::Set);
            assert!(!stopped(&mut bgp), "{state:?}: the same restart-time");
            llgr_time(&mut bgp, ConfigOp::Delete);
            assert_eq!(
                stopped(&mut bgp),
                bounces,
                "{state:?}: llgr restart-time deleted"
            );
            config_llgr(
                &mut bgp,
                arg_words(&["10.0.0.1", "ipv4", "true"]),
                ConfigOp::Delete,
            )
            .unwrap();
            assert_eq!(stopped(&mut bgp), bounces, "{state:?}: llgr disable");
        }
    }

    /// `long-lived-graceful-restart enabled` is a boolean: `false` turns
    /// LLGR off, where the statement's mere presence used to turn it on.
    /// The two leaves resolve the same way in either order, so an
    /// `enabled false` is not undone by a `restart-time`.
    #[tokio::test]
    async fn llgr_enabled_false_does_not_enable() {
        let llgr = |bgp: &Bgp| {
            bgp.peers
                .get(&peer_addr())
                .unwrap()
                .config
                .sub
                .get(&v4())
                .and_then(|sub| sub.llgr)
        };
        let enabled = |bgp: &mut Bgp, value: &str, op: ConfigOp| {
            config_llgr(bgp, arg_words(&["10.0.0.1", "ipv4", value]), op).unwrap()
        };
        let time = |bgp: &mut Bgp, op: ConfigOp| {
            config_llgr_restart_time(bgp, arg_words(&["10.0.0.1", "ipv4", "300"]), op).unwrap()
        };
        let fresh = || {
            let mut bgp = fresh_bgp();
            config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
            bgp
        };

        // `enabled false`, alone and with a restart-time on either side.
        let mut bgp = fresh();
        enabled(&mut bgp, "false", ConfigOp::Set);
        assert_eq!(llgr(&bgp), None, "enabled false");
        time(&mut bgp, ConfigOp::Set);
        assert_eq!(llgr(&bgp), None, "enabled false, then a restart-time");
        let mut bgp = fresh();
        time(&mut bgp, ConfigOp::Set);
        enabled(&mut bgp, "false", ConfigOp::Set);
        assert_eq!(llgr(&bgp), None, "a restart-time, then enabled false");

        // `enabled true`: the bare marker, or the restart-time in either
        // order; deleting the restart-time leaves LLGR on.
        let mut bgp = fresh();
        enabled(&mut bgp, "true", ConfigOp::Set);
        assert_eq!(llgr(&bgp), Some(1), "enabled true");
        time(&mut bgp, ConfigOp::Set);
        assert_eq!(llgr(&bgp), Some(300));
        enabled(&mut bgp, "true", ConfigOp::Set);
        assert_eq!(llgr(&bgp), Some(300), "enabled again keeps the time");
        time(&mut bgp, ConfigOp::Delete);
        assert_eq!(llgr(&bgp), Some(1), "restart-time deleted: still on");
        enabled(&mut bgp, "true", ConfigOp::Delete);
        assert_eq!(llgr(&bgp), None, "both leaves gone");

        // Turning it off and on again keeps the configured time.
        let mut bgp = fresh();
        enabled(&mut bgp, "true", ConfigOp::Set);
        time(&mut bgp, ConfigOp::Set);
        enabled(&mut bgp, "false", ConfigOp::Set);
        assert_eq!(llgr(&bgp), None);
        enabled(&mut bgp, "true", ConfigOp::Set);
        assert_eq!(llgr(&bgp), Some(300));

        // With no `enabled` leaf a restart-time alone does not turn it
        // on: it only says how long. `enabled true` then picks the time
        // up, and removing `enabled` turns LLGR off again with the time
        // still configured.
        let mut bgp = fresh();
        time(&mut bgp, ConfigOp::Set);
        assert_eq!(llgr(&bgp), None, "restart-time alone");
        enabled(&mut bgp, "true", ConfigOp::Set);
        assert_eq!(llgr(&bgp), Some(300), "enabled true picks the time up");
        enabled(&mut bgp, "true", ConfigOp::Delete);
        assert_eq!(llgr(&bgp), None, "enabled removed, time still set");
        time(&mut bgp, ConfigOp::Delete);
        assert_eq!(llgr(&bgp), None, "and the time deleted");
    }

    /// What an OPEN's graceful-restart capabilities are built from is the
    /// families that set a Restart Time or a long-lived stale time. A
    /// `sub` entry another per-family knob created is not a change.
    #[test]
    fn effective_graceful_restart_ignores_families_without_a_setting() {
        let mut config = crate::bgp::peer::PeerConfig::default();
        assert!(config.effective_graceful_restart().is_empty());
        config.sub.entry(v6()).or_default().next_hop_self = true;
        assert!(config.effective_graceful_restart().is_empty());
        config.sub.entry(v4()).or_default().graceful_restart = Some(120);
        config.sub.entry(v6()).or_default().llgr = Some(300);
        assert_eq!(
            config.effective_graceful_restart(),
            std::collections::BTreeMap::from([
                (v4(), (Some(120), None)),
                (v6(), (None, Some(300)))
            ]),
        );
    }

    /// The same rule on the group path, for the family set and for
    /// ADD-PATH, which the same OPEN carries.
    #[tokio::test]
    async fn group_afi_safi_change_bounces_a_member_whose_open_is_out() {
        use super::super::neighbor_group::config_neighbor_group_afi_safi_add_path;
        use crate::bgp::peer::State;
        for (state, bounces) in [
            (State::Connect, false),
            (State::Active, false),
            (State::OpenSent, true),
            (State::OpenConfirm, true),
        ] {
            let mut bgp = fresh_bgp();
            config_neighbor_group_remote_as(&mut bgp, arg_words(&["G", "65000"]), ConfigOp::Set)
                .unwrap();
            config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
            config_peer_neighbor_group(&mut bgp, arg_words(&["10.0.0.1", "G"]), ConfigOp::Set)
                .unwrap();
            let peer_ident = bgp.peers.get(&peer_addr()).unwrap().ident;
            bgp.peers.get_mut(&peer_addr()).unwrap().state = state;
            let _ = drain_stop_events(&mut bgp);

            config_neighbor_group_afi_safi_enabled(
                &mut bgp,
                arg_words(&["G", "evpn", "true"]),
                ConfigOp::Set,
            )
            .unwrap();
            assert_eq!(
                drain_stop_events(&mut bgp).contains(&peer_ident),
                bounces,
                "{state:?}: a group family change",
            );

            config_neighbor_group_afi_safi_add_path(
                &mut bgp,
                arg_words(&["G", "ipv4", "send-receive"]),
                ConfigOp::Set,
            )
            .unwrap();
            assert_eq!(
                drain_stop_events(&mut bgp).contains(&peer_ident),
                bounces,
                "{state:?}: a group add-path change",
            );
        }
    }

    /// A bounce is not lost when the event queue is full, as it is during
    /// an ingest backlog: the reset waits in `pending_stops`, and the
    /// event loop's upkeep runs it. It used to be dropped with the
    /// `try_send` error, leaving the session up on its old OPEN.
    #[tokio::test]
    async fn a_bounce_survives_a_full_event_queue() {
        use crate::bgp::inst::Message;
        use crate::bgp::peer::State;

        let mut bgp = fresh_bgp();
        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        let peer_ident = bgp.peers.get(&peer_addr()).unwrap().ident;
        bgp.peers.get_mut(&peer_addr()).unwrap().state = State::Established;
        let _ = drain_stop_events(&mut bgp);

        // With room on the queue the reset is queued, as before.
        config_afi_safi(
            &mut bgp,
            arg_words(&["10.0.0.1", "evpn", "true"]),
            ConfigOp::Set,
        )
        .unwrap();
        assert!(bgp.pending_stops.is_empty());
        assert_eq!(drain_stop_events(&mut bgp), vec![peer_ident]);

        // The queue takes nothing more.
        while bgp.tx.try_send(Message::Relisten).is_ok() {}
        config_afi_safi(
            &mut bgp,
            arg_words(&["10.0.0.1", "evpn", "true"]),
            ConfigOp::Delete,
        )
        .unwrap();
        assert!(
            bgp.pending_stops.contains(&peer_ident),
            "the reset is kept, not dropped"
        );

        bgp.event_upkeep();
        assert!(bgp.pending_stops.is_empty());
        assert_eq!(
            bgp.peers.get(&peer_addr()).unwrap().state,
            State::Idle,
            "the session is reset"
        );
    }

    /// Enabling a VPN / Labeled-Unicast family takes no labels: labels
    /// are taken when one is minted (a VRF, EVI, ESI or VPWS label, a
    /// transit row). It used to request a 1024-label block eagerly, and a
    /// route reflector with thousands of `afi-safi vpnv4 enabled`
    /// neighbor statements once drained the dynamic range with them.
    #[tokio::test]
    async fn vpnv4_afi_safi_statements_take_no_labels() {
        let mut bgp = fresh_bgp();
        for addr in ["10.0.0.1", "10.0.0.2", "10.0.0.3"] {
            config_peer(&mut bgp, arg_words(&[addr]), ConfigOp::Set).unwrap();
            config_afi_safi(&mut bgp, arg_words(&[addr, "vpnv4", "true"]), ConfigOp::Set).unwrap();
            config_afi_safi(
                &mut bgp,
                arg_words(&[addr, "label-v4", "true"]),
                ConfigOp::Set,
            )
            .unwrap();
        }
        for group in ["G", "H"] {
            config_neighbor_group_afi_safi_enabled(
                &mut bgp,
                arg_words(&[group, "vpnv4", "true"]),
                ConfigOp::Set,
            )
            .unwrap();
        }
        assert!(
            bgp.rib_subscriber
                .label_space()
                .lock()
                .held_blocks()
                .is_empty()
        );
    }

    /// Deleting one group afi-safi entry (or the whole group) drops
    /// its opinions and the member falls back to the built-in default
    /// plus its own statements.
    #[tokio::test]
    async fn group_afi_safi_delete_restores_default() {
        let mut bgp = fresh_bgp();
        config_neighbor_group_remote_as(&mut bgp, arg_words(&["G", "65000"]), ConfigOp::Set)
            .unwrap();
        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        config_peer_neighbor_group(&mut bgp, arg_words(&["10.0.0.1", "G"]), ConfigOp::Set).unwrap();
        config_neighbor_group_afi_safi_enabled(
            &mut bgp,
            arg_words(&["G", "ipv4", "false"]),
            ConfigOp::Set,
        )
        .unwrap();
        config_neighbor_group_afi_safi_enabled(
            &mut bgp,
            arg_words(&["G", "ipv6", "true"]),
            ConfigOp::Set,
        )
        .unwrap();
        assert_eq!(peer_mp_families(&bgp), vec![v6()]);

        // Whole-entry delete (the per-leaf delete may be skipped by
        // the commit path — the entry callback must cope alone).
        config_neighbor_group_afi_safi(&mut bgp, arg_words(&["G", "ipv4"]), ConfigOp::Delete)
            .unwrap();
        assert_eq!(peer_mp_families(&bgp), vec![v4(), v6()]);

        // Group delete cascade: opinions gone entirely.
        config_neighbor_group(&mut bgp, arg_words(&["G"]), ConfigOp::Delete).unwrap();
        assert_eq!(peer_mp_families(&bgp), vec![v4()]);
    }

    /// Group afi-safi changes must reach interface-keyed (IPv6
    /// unnumbered) members too. `PeerMap::iter_mut` silently skips
    /// interface-keyed peers — sweeping with it left the unnumbered
    /// peer's families frozen (caught by the
    /// `@bgp_unnumbered_afi_safi` BDD, pinned here).
    #[tokio::test]
    async fn group_afi_safi_reaches_interface_keyed_member() {
        use super::super::interface_neighbor::{
            config_interface_neighbor, config_interface_neighbor_neighbor_group,
            config_interface_neighbor_remote_as, materialize_peer,
        };
        use super::super::peer_key::PeerKey;

        let mut bgp = fresh_bgp();
        config_neighbor_group_afi_safi_enabled(
            &mut bgp,
            arg_words(&["G", "ipv6", "true"]),
            ConfigOp::Set,
        )
        .unwrap();
        config_interface_neighbor(&mut bgp, arg_words(&["i1"]), ConfigOp::Set).unwrap();
        config_interface_neighbor_neighbor_group(&mut bgp, arg_words(&["i1", "G"]), ConfigOp::Set)
            .unwrap();
        config_interface_neighbor_remote_as(
            &mut bgp,
            arg_words(&["i1", "internal"]),
            ConfigOp::Set,
        )
        .unwrap();

        let link_local: std::net::Ipv6Addr = "fe80::1".parse().unwrap();
        materialize_peer(&mut bgp, "i1", 7, link_local).expect("peer materializes");

        let families = |bgp: &Bgp| -> Vec<AfiSafi> {
            bgp.peers
                .get_by_key(&PeerKey::Interface(7))
                .expect("interface peer exists")
                .config
                .mp
                .keys()
                .copied()
                .collect()
        };
        assert_eq!(
            families(&bgp),
            vec![v4(), v6()],
            "materialization inherits the group families",
        );

        config_neighbor_group_afi_safi_enabled(
            &mut bgp,
            arg_words(&["G", "ipv4", "false"]),
            ConfigOp::Set,
        )
        .unwrap();
        assert_eq!(
            families(&bgp),
            vec![v6()],
            "the sweep must reach the interface-keyed member",
        );
    }

    // ---- interface-neighbor dormant materialization ---------------
    // A configured `interface-neighbor` must exist as a Peer (and so
    // be listed by `show bgp summary`) even when the remote node has
    // never sent an RA — before dormant materialization the neighbor
    // was invisible until the first NeighborDiscovered event.

    /// Config alone (link already known to RIB) materializes a dormant
    /// Idle peer; the first RA upgrades it in place — address learned,
    /// FSM kicked — instead of re-creating it.
    #[tokio::test]
    async fn interface_neighbor_is_visible_before_first_ra() {
        use super::super::interface_neighbor::{
            config_interface_neighbor, config_interface_neighbor_remote_as, materialize_peer,
        };
        use super::super::peer_key::PeerKey;
        use crate::bgp::peer::State;

        let mut bgp = fresh_bgp();
        // RIB announced the link; no RA has arrived.
        bgp.link_index_by_name.insert("i1".to_string(), 7);
        bgp.link_name_by_index.insert(7, "i1".to_string());
        config_interface_neighbor(&mut bgp, arg_words(&["i1"]), ConfigOp::Set).unwrap();
        config_interface_neighbor_remote_as(&mut bgp, arg_words(&["i1", "65002"]), ConfigOp::Set)
            .unwrap();

        let peer = bgp
            .peers
            .get_by_key(&PeerKey::Interface(7))
            .expect("dormant peer must materialize from config alone");
        assert_eq!(peer.ifname.as_deref(), Some("i1"));
        assert_eq!(peer.remote_as, 65002);
        assert_eq!(peer.state, State::Idle);
        assert!(peer.address.is_unspecified(), "no RA yet — no address");
        assert!(!peer.active, "FSM must not dial an unspecified address");
        let ident = peer.ident;

        let link_local: std::net::Ipv6Addr = "fe80::2".parse().unwrap();
        materialize_peer(&mut bgp, "i1", 7, link_local).expect("RA upgrades the peer");
        let peer = bgp.peers.get_by_key(&PeerKey::Interface(7)).unwrap();
        assert_eq!(peer.ident, ident, "upgraded in place, not re-created");
        assert_eq!(peer.address, IpAddr::from(link_local));
        assert!(peer.active, "the first RA must kick the FSM");
    }

    /// Config typed before RIB announces the interface (startup config
    /// replay races the link dump): the `RibRx::LinkAdd` arm must
    /// materialize the dormant peer.
    #[tokio::test]
    async fn interface_neighbor_materializes_on_link_add() {
        use super::super::interface_neighbor::{
            config_interface_neighbor, config_interface_neighbor_remote_as,
        };
        use super::super::peer_key::PeerKey;

        let mut bgp = fresh_bgp();
        config_interface_neighbor(&mut bgp, arg_words(&["i1"]), ConfigOp::Set).unwrap();
        config_interface_neighbor_remote_as(&mut bgp, arg_words(&["i1", "65002"]), ConfigOp::Set)
            .unwrap();
        assert!(
            bgp.peers.get_by_key(&PeerKey::Interface(7)).is_none(),
            "no link yet — nothing to key the peer by"
        );

        let link = crate::rib::Link {
            index: 7,
            name: "i1".to_string(),
            mtu: 1500,
            original_mtu: 1500,
            metric: 1,
            flags: Default::default(),
            link_type: crate::rib::LinkType::Ethernet,
            label: false,
            mac: None,
            addr4: Vec::new(),
            addr6: Vec::new(),
            master: None,
            vni: None,
            vrf_table: None,
            bridge: false,
            has_port: false,
            vxlan_local: None,
            vxlan_metadata: None,
            parent: None,
            vlan_id: None,
            mtu_error: None,
        };
        bgp.process_rib_msg(crate::rib::api::RibRx::LinkAdd(link));

        let peer = bgp
            .peers
            .get_by_key(&PeerKey::Interface(7))
            .expect("LinkAdd must materialize the configured neighbor");
        assert_eq!(peer.ifname.as_deref(), Some("i1"));
        assert!(!peer.active, "still no RA — stays dormant");
    }

    // ---- interface-neighbor link re-created under a new ifindex ----
    // Peers are keyed by the ifindex they materialized on. A link
    // deleted and re-created under the same name comes back with a new
    // ifindex, and the peer on the old one must not survive beside the
    // new peer.

    fn named_link(index: u32, name: &str) -> crate::rib::Link {
        crate::rib::Link {
            index,
            name: name.to_string(),
            mtu: 1500,
            original_mtu: 1500,
            metric: 1,
            flags: Default::default(),
            link_type: crate::rib::LinkType::Ethernet,
            label: false,
            mac: None,
            addr4: Vec::new(),
            addr6: Vec::new(),
            master: None,
            vni: None,
            vrf_table: None,
            bridge: false,
            has_port: false,
            vxlan_local: None,
            vxlan_metadata: None,
            parent: None,
            vlan_id: None,
            mtu_error: None,
        }
    }

    fn configure_interface_neighbor(bgp: &mut Bgp, name: &str) {
        use super::super::interface_neighbor::{
            config_interface_neighbor, config_interface_neighbor_remote_as,
        };
        config_interface_neighbor(bgp, arg_words(&[name]), ConfigOp::Set).unwrap();
        config_interface_neighbor_remote_as(bgp, arg_words(&[name, "65002"]), ConfigOp::Set)
            .unwrap();
    }

    fn interface_peers(bgp: &Bgp) -> Vec<(u32, String)> {
        use super::super::peer_key::PeerKey;
        bgp.peers
            .iter_all()
            .filter_map(|(key, peer)| match key {
                PeerKey::Interface(ifindex) => Some((*ifindex, peer.ifname.clone()?)),
                _ => None,
            })
            .collect()
    }

    /// Delete and re-create: only the peer on the new ifindex remains.
    /// The link going away alone leaves the peer in place.
    #[tokio::test]
    async fn interface_neighbor_link_recreate_removes_the_old_ifindex_peer() {
        use crate::rib::api::RibRx;

        let mut bgp = fresh_bgp();
        bgp.process_rib_msg(RibRx::LinkAdd(named_link(7, "i1")));
        configure_interface_neighbor(&mut bgp, "i1");
        assert_eq!(interface_peers(&bgp), vec![(7, "i1".to_string())]);

        bgp.process_rib_msg(RibRx::LinkDel(7));
        assert_eq!(
            interface_peers(&bgp),
            vec![(7, "i1".to_string())],
            "the link being gone alone does not drop the peer"
        );

        bgp.process_rib_msg(RibRx::LinkAdd(named_link(9, "i1")));
        assert_eq!(
            interface_peers(&bgp),
            vec![(9, "i1".to_string())],
            "the peer on the old ifindex must be removed"
        );

        // A second re-create does not accumulate either.
        bgp.process_rib_msg(RibRx::LinkDel(9));
        bgp.process_rib_msg(RibRx::LinkAdd(named_link(11, "i1")));
        assert_eq!(interface_peers(&bgp), vec![(11, "i1".to_string())]);
    }

    /// Deleting the neighbor after a re-create leaves no peer behind.
    #[tokio::test]
    async fn interface_neighbor_delete_after_link_recreate_leaves_no_peer() {
        use super::super::interface_neighbor::config_interface_neighbor;
        use crate::rib::api::RibRx;

        let mut bgp = fresh_bgp();
        bgp.process_rib_msg(RibRx::LinkAdd(named_link(7, "i1")));
        configure_interface_neighbor(&mut bgp, "i1");
        bgp.process_rib_msg(RibRx::LinkDel(7));
        bgp.process_rib_msg(RibRx::LinkAdd(named_link(9, "i1")));

        config_interface_neighbor(&mut bgp, arg_words(&["i1"]), ConfigOp::Delete).unwrap();
        assert!(interface_peers(&bgp).is_empty());
    }

    /// A LinkAdd that keeps the ifindex (a flag or MTU update) keeps
    /// the peer as is.
    #[tokio::test]
    async fn interface_neighbor_link_update_keeps_the_peer() {
        use super::super::peer_key::PeerKey;
        use crate::rib::api::RibRx;

        let mut bgp = fresh_bgp();
        bgp.process_rib_msg(RibRx::LinkAdd(named_link(7, "i1")));
        configure_interface_neighbor(&mut bgp, "i1");
        let ident = bgp.peers.get_by_key(&PeerKey::Interface(7)).unwrap().ident;

        bgp.process_rib_msg(RibRx::LinkAdd(named_link(7, "i1")));
        assert_eq!(
            bgp.peers.get_by_key(&PeerKey::Interface(7)).unwrap().ident,
            ident
        );
        assert_eq!(interface_peers(&bgp), vec![(7, "i1".to_string())]);
    }

    /// While the link is gone, `link_index_by_name` still maps the name
    /// to the old ifindex, but a neighbor deleted and added again in that
    /// window has no link to materialize on: no peer until the link
    /// returns, then one on the new ifindex.
    #[tokio::test]
    async fn interface_neighbor_readded_while_link_is_gone_waits_for_the_link() {
        use super::super::interface_neighbor::config_interface_neighbor;
        use crate::rib::api::RibRx;

        let mut bgp = fresh_bgp();
        bgp.process_rib_msg(RibRx::LinkAdd(named_link(7, "i1")));
        configure_interface_neighbor(&mut bgp, "i1");
        bgp.process_rib_msg(RibRx::LinkDel(7));

        config_interface_neighbor(&mut bgp, arg_words(&["i1"]), ConfigOp::Delete).unwrap();
        assert!(interface_peers(&bgp).is_empty());
        configure_interface_neighbor(&mut bgp, "i1");
        assert!(
            interface_peers(&bgp).is_empty(),
            "no peer on the deleted link's ifindex"
        );

        bgp.process_rib_msg(RibRx::LinkAdd(named_link(9, "i1")));
        assert_eq!(interface_peers(&bgp), vec![(9, "i1".to_string())]);
    }

    /// A deleted link's name still maps to its old ifindex. Once another
    /// link reuses that ifindex, the old name's config (neighbor, group,
    /// timers, delete) must not reach the other name's peer.
    #[tokio::test]
    async fn interface_neighbor_gone_name_leaves_the_reused_ifindex_peer() {
        use super::super::interface_neighbor::{
            config_interface_neighbor, config_interface_neighbor_hold_time,
            config_interface_neighbor_neighbor_group,
        };
        use super::super::peer_key::PeerKey;
        use crate::rib::api::RibRx;

        let mut bgp = fresh_bgp();
        bgp.process_rib_msg(RibRx::LinkAdd(named_link(7, "i1")));
        bgp.process_rib_msg(RibRx::LinkDel(7));
        bgp.process_rib_msg(RibRx::LinkAdd(named_link(7, "i2")));
        configure_interface_neighbor(&mut bgp, "i2");

        configure_interface_neighbor(&mut bgp, "i1");
        config_interface_neighbor_neighbor_group(&mut bgp, arg_words(&["i1", "G"]), ConfigOp::Set)
            .unwrap();
        config_interface_neighbor_hold_time(&mut bgp, arg_words(&["i1", "9"]), ConfigOp::Set)
            .unwrap();
        let peer = bgp.peers.get_by_key(&PeerKey::Interface(7)).unwrap();
        assert_eq!(peer.ifname.as_deref(), Some("i2"));
        assert_eq!(
            peer.config.neighbor_group, None,
            "i1's group stays off i2's peer"
        );
        assert_eq!(
            peer.config.timer.hold_time, None,
            "i1's timer stays off i2's peer"
        );

        config_interface_neighbor(&mut bgp, arg_words(&["i1"]), ConfigOp::Delete).unwrap();
        assert_eq!(interface_peers(&bgp), vec![(7, "i2".to_string())]);
    }

    /// Only a peer materialized for the returning name is removed: one
    /// keyed by the old ifindex but belonging to another name stays.
    #[tokio::test]
    async fn interface_neighbor_link_recreate_leaves_another_names_peer() {
        use crate::rib::api::RibRx;

        let mut bgp = fresh_bgp();
        bgp.process_rib_msg(RibRx::LinkAdd(named_link(7, "i1")));
        bgp.process_rib_msg(RibRx::LinkDel(7));
        // ifindex 7 reused by another link, which has its own neighbor.
        bgp.process_rib_msg(RibRx::LinkAdd(named_link(7, "i2")));
        configure_interface_neighbor(&mut bgp, "i2");

        bgp.process_rib_msg(RibRx::LinkAdd(named_link(9, "i1")));
        assert_eq!(interface_peers(&bgp), vec![(7, "i2".to_string())]);
    }

    /// A link renamed in place keeps its ifindex. The peer on it was the
    /// old name's, so it goes, and the new name gets its own instead of
    /// adopting it.
    #[tokio::test]
    async fn interface_neighbor_link_rename_drops_the_old_names_peer() {
        use crate::rib::api::RibRx;

        let mut bgp = fresh_bgp();
        bgp.process_rib_msg(RibRx::LinkAdd(named_link(7, "i1")));
        configure_interface_neighbor(&mut bgp, "i1");
        bgp.process_rib_msg(RibRx::LinkAdd(named_link(7, "x")));
        assert!(interface_peers(&bgp).is_empty(), "i1 has no link any more");

        configure_interface_neighbor(&mut bgp, "x");
        assert_eq!(interface_peers(&bgp), vec![(7, "x".to_string())]);

        // Renamed back: x's peer goes and i1's returns.
        bgp.process_rib_msg(RibRx::LinkAdd(named_link(7, "i1")));
        assert_eq!(interface_peers(&bgp), vec![(7, "i1".to_string())]);
    }

    /// A deleted link's ifindex reused by another name: the peer kept
    /// for the old name goes, and the new name gets its own.
    #[tokio::test]
    async fn interface_neighbor_reused_ifindex_drops_the_old_names_peer() {
        use crate::rib::api::RibRx;

        let mut bgp = fresh_bgp();
        bgp.process_rib_msg(RibRx::LinkAdd(named_link(7, "i1")));
        configure_interface_neighbor(&mut bgp, "i1");
        bgp.process_rib_msg(RibRx::LinkDel(7));
        bgp.process_rib_msg(RibRx::LinkAdd(named_link(7, "i2")));
        configure_interface_neighbor(&mut bgp, "i2");
        assert_eq!(interface_peers(&bgp), vec![(7, "i2".to_string())]);

        // i1's link returns on another ifindex and materializes there.
        bgp.process_rib_msg(RibRx::LinkAdd(named_link(9, "i1")));
        let mut peers = interface_peers(&bgp);
        peers.sort();
        assert_eq!(peers, vec![(7, "i2".to_string()), (9, "i1".to_string())]);
    }

    /// An RA reaches the link's current name. A renamed link's old name
    /// still maps to its ifindex in `link_index_by_name`; resolving the
    /// RA through it found no neighbor for `eth1` and dropped the RA, so
    /// `i2`'s peer never learned its link-local.
    #[tokio::test]
    async fn interface_neighbor_ra_on_renamed_link_reaches_the_current_name() {
        use super::super::peer_key::PeerKey;
        use crate::nd::engine::NdEvent;
        use crate::rib::api::RibRx;

        let mut bgp = fresh_bgp();
        bgp.process_rib_msg(RibRx::LinkAdd(named_link(7, "eth1")));
        bgp.process_rib_msg(RibRx::LinkAdd(named_link(7, "i2")));
        configure_interface_neighbor(&mut bgp, "i2");

        let src: std::net::Ipv6Addr = "fe80::2".parse().unwrap();
        bgp.process_nd_event(NdEvent::NeighborDiscovered { ifindex: 7, src });
        let peer = bgp.peers.get_by_key(&PeerKey::Interface(7)).unwrap();
        assert_eq!(peer.ifname.as_deref(), Some("i2"));
        assert_eq!(peer.address, IpAddr::V6(src), "the RA reached i2's peer");
    }

    /// `i1` on ifindex 7 with BFD enabled and its link-local learned, so
    /// the peer holds a BFD subscription. Returns the subscribed key with
    /// the BFD request channel drained.
    fn interface_neighbor_on_link_with_bfd() -> (Bgp, mpsc::UnboundedReceiver<ClientReq>, SessionKey)
    {
        use super::super::interface_neighbor::materialize_peer;
        use crate::rib::api::RibRx;

        let (mut bgp, mut bfd_rx) = fresh_bgp_with_bfd();
        config_bgp_bfd_enable(&mut bgp, arg_words(&["true"]), ConfigOp::Set).unwrap();
        bgp.process_rib_msg(RibRx::LinkAdd(named_link(7, "i1")));
        configure_interface_neighbor(&mut bgp, "i1");
        let link_local: std::net::Ipv6Addr = "fe80::2".parse().unwrap();
        materialize_peer(&mut bgp, "i1", 7, link_local).expect("RA upgrades the peer");

        let mut subscribed = None;
        while let Ok(req) = bfd_rx.try_recv() {
            if let ClientReq::Subscribe { key, .. } = req {
                subscribed = Some(key);
            }
        }
        let key = subscribed.expect("the RA must trigger a BFD Subscribe");
        (bgp, bfd_rx, key)
    }

    fn unsubscribed(bfd_rx: &mut mpsc::UnboundedReceiver<ClientReq>) -> Vec<SessionKey> {
        let mut keys = Vec::new();
        while let Ok(req) = bfd_rx.try_recv() {
            if let ClientReq::Unsubscribe { key, .. } = req {
                keys.push(key);
            }
        }
        keys
    }

    /// Removing the peer left on the old ifindex releases its BFD
    /// session; the link going away alone keeps it.
    #[tokio::test]
    async fn interface_neighbor_link_recreate_releases_the_old_bfd_session() {
        use crate::rib::api::RibRx;

        let (mut bgp, mut bfd_rx, key) = interface_neighbor_on_link_with_bfd();
        bgp.process_rib_msg(RibRx::LinkDel(7));
        assert!(unsubscribed(&mut bfd_rx).is_empty());

        bgp.process_rib_msg(RibRx::LinkAdd(named_link(9, "i1")));
        assert_eq!(unsubscribed(&mut bfd_rx), vec![key]);
    }

    /// Deleting the neighbor releases its BFD session.
    #[tokio::test]
    async fn interface_neighbor_delete_releases_the_bfd_session() {
        use super::super::interface_neighbor::config_interface_neighbor;

        let (mut bgp, mut bfd_rx, key) = interface_neighbor_on_link_with_bfd();
        config_interface_neighbor(&mut bgp, arg_words(&["i1"]), ConfigOp::Delete).unwrap();
        assert_eq!(unsubscribed(&mut bfd_rx), vec![key]);
    }

    type PolicyWatch = (String, usize, crate::policy::PolicyType);

    /// Drain the policy actor's channel into the watches it was asked
    /// to register and to unregister, each sorted by name.
    fn drain(
        rx: &mut mpsc::UnboundedReceiver<crate::policy::Message>,
    ) -> (Vec<PolicyWatch>, Vec<PolicyWatch>) {
        use crate::policy::Message;
        let (mut registered, mut unregistered) = (Vec::new(), Vec::new());
        while let Ok(msg) = rx.try_recv() {
            match msg {
                Message::Register {
                    name,
                    ident,
                    policy_type,
                    ..
                } => registered.push((name, ident, policy_type)),
                Message::Unregister {
                    name,
                    ident,
                    policy_type,
                    ..
                } => unregistered.push((name, ident, policy_type)),
                _ => {}
            }
        }
        registered.sort_by(|a, b| a.0.cmp(&b.0));
        unregistered.sort_by(|a, b| a.0.cmp(&b.0));
        (registered, unregistered)
    }

    /// Removing the peer left on the old ifindex unregisters the policy
    /// watches its group registered. The new peer has a new ident and
    /// registers its own, so the old ones would pile up per re-create.
    #[tokio::test]
    async fn interface_neighbor_link_recreate_unregisters_the_old_policy_watches() {
        use super::super::interface_neighbor::config_interface_neighbor_neighbor_group;
        use super::super::neighbor_group::{
            config_neighbor_group_policy_in, config_neighbor_group_prefix_set_out,
        };
        use crate::rib::api::RibRx;

        let mut bgp = fresh_bgp();
        let (policy_tx, mut policy_rx) = mpsc::unbounded_channel();
        bgp.policy_tx = policy_tx;
        config_neighbor_group_policy_in(&mut bgp, arg_words(&["G", "P"]), ConfigOp::Set).unwrap();
        config_neighbor_group_prefix_set_out(&mut bgp, arg_words(&["G", "S"]), ConfigOp::Set)
            .unwrap();
        bgp.process_rib_msg(RibRx::LinkAdd(named_link(7, "i1")));
        configure_interface_neighbor(&mut bgp, "i1");
        config_interface_neighbor_neighbor_group(&mut bgp, arg_words(&["i1", "G"]), ConfigOp::Set)
            .unwrap();
        let (old_watches, _) = drain(&mut policy_rx);
        assert_eq!(old_watches.len(), 2, "policy in + prefix-set out");

        bgp.process_rib_msg(RibRx::LinkDel(7));
        bgp.process_rib_msg(RibRx::LinkAdd(named_link(9, "i1")));
        let (new_watches, unregistered) = drain(&mut policy_rx);
        assert_eq!(unregistered, old_watches);
        assert_eq!(new_watches.len(), 2, "the new peer registers its own");
    }

    /// Deleting a neighbor unregisters every watch it holds: per-family
    /// policy and prefix-set, the group's peer-wide policy and the TCP-AO
    /// key-chain. The commit diff deletes the neighbor entry before its
    /// leaves, so the leaf deletes find no peer and can't do it.
    #[tokio::test]
    async fn neighbor_delete_unregisters_its_policy_watches() {
        use super::super::neighbor_group::config_neighbor_group_policy_out;

        let mut bgp = fresh_bgp();
        let (policy_tx, mut policy_rx) = mpsc::unbounded_channel();
        bgp.policy_tx = policy_tx;
        config_neighbor_group_remote_as(&mut bgp, arg_words(&["G", "65000"]), ConfigOp::Set)
            .unwrap();
        config_neighbor_group_policy_out(&mut bgp, arg_words(&["G", "GROUP"]), ConfigOp::Set)
            .unwrap();
        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        config_peer_neighbor_group(&mut bgp, arg_words(&["10.0.0.1", "G"]), ConfigOp::Set).unwrap();
        super::config_afi_safi_policy_in(
            &mut bgp,
            arg_words(&["10.0.0.1", "ipv4", "PER-AFI"]),
            ConfigOp::Set,
        )
        .unwrap();
        super::config_afi_safi_prefix_in(
            &mut bgp,
            arg_words(&["10.0.0.1", "ipv6", "PREFIXES"]),
            ConfigOp::Set,
        )
        .unwrap();
        super::config_peer_tcp_ao_key_chain(
            &mut bgp,
            arg_words(&["10.0.0.1", "CHAIN"]),
            ConfigOp::Set,
        )
        .unwrap();
        let (registered, _) = drain(&mut policy_rx);
        assert_eq!(registered.len(), 4);

        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Delete).unwrap();
        let (_, unregistered) = drain(&mut policy_rx);
        assert_eq!(unregistered, registered);
    }

    /// A neighbor-group's remote-as sets the session type BFD infers
    /// its hop mode from. Binding the group re-keys an enabled session,
    /// and so does a later change to the group's remote-as.
    #[tokio::test]
    async fn group_remote_as_rekeys_the_bfd_hop_mode() {
        let (mut bgp, mut bfd_rx) = fresh_bgp_with_bfd();
        bgp.asn = 65001;
        config_neighbor_group_remote_as(&mut bgp, arg_words(&["G", "65002"]), ConfigOp::Set)
            .unwrap();
        config_peer(&mut bgp, arg_words(&["10.0.0.5"]), ConfigOp::Set).unwrap();
        config_peer_bfd_enable(&mut bgp, arg_words(&["10.0.0.5", "true"]), ConfigOp::Set).unwrap();
        let mut next_key = |what: &str| match bfd_rx.try_recv() {
            Ok(ClientReq::Rekey { old, new, .. }) => (Some(old), new),
            Ok(ClientReq::Subscribe { key, .. }) => (None, key),
            other => panic!("{what}: expected Rekey or Subscribe, got {other:?}"),
        };
        let (_, ibgp) = next_key("enable");
        assert!(ibgp.multihop, "iBGP until the group is bound");

        config_peer_neighbor_group(&mut bgp, arg_words(&["10.0.0.5", "G"]), ConfigOp::Set).unwrap();
        let (gone, ebgp) = next_key("bind");
        assert_eq!(gone, Some(ibgp));
        assert!(!ebgp.multihop, "the group's eBGP remote-as is single-hop");

        config_neighbor_group_remote_as(&mut bgp, arg_words(&["G", "65001"]), ConfigOp::Set)
            .unwrap();
        let (gone, ibgp) = next_key("group remote-as");
        assert_eq!(gone, Some(ebgp));
        assert!(ibgp.multihop, "now iBGP again");
    }

    /// Under an instance-wide `bfd enabled`, a dynamic peer subscribes
    /// its BFD session on accept, not on the next BFD config change or
    /// address event.
    #[tokio::test]
    async fn dynamic_peer_accept_subscribes_its_bfd_session() {
        use super::super::dynamic_neighbors::{
            config_listen_range, config_listen_range_neighbor_group,
        };
        use super::super::peer::try_dynamic_accept;

        let (mut bgp, mut bfd_rx) = fresh_bgp_with_bfd();
        config_neighbor_group_remote_as(&mut bgp, arg_words(&["G", "65002"]), ConfigOp::Set)
            .unwrap();
        config_listen_range(&mut bgp, arg_words(&["10.1.0.0/24"]), ConfigOp::Set).unwrap();
        config_listen_range_neighbor_group(
            &mut bgp,
            arg_words(&["10.1.0.0/24", "G"]),
            ConfigOp::Set,
        )
        .unwrap();
        config_bgp_bfd_enable(&mut bgp, arg_words(&["true"]), ConfigOp::Set).unwrap();
        assert!(bfd_rx.try_recv().is_err(), "no peer yet");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let _client = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let source: IpAddr = "10.1.0.7".parse().unwrap();
        assert!(try_dynamic_accept(&mut bgp, source, server).is_none());

        let key = match bfd_rx.try_recv().expect("the accept subscribed") {
            ClientReq::Subscribe { key, .. } => key,
            other => panic!("expected Subscribe, got {other:?}"),
        };
        assert_eq!(key.remote, source);
        assert_eq!(bgp.peers.get(&source).unwrap().bfd_session_key, Some(key));
        assert!(bfd_rx.try_recv().is_err(), "one Subscribe");
    }

    /// A neighbor configured on a dynamic peer's address replaces the dynamic
    /// peer instead of taking over its ident.
    #[tokio::test]
    async fn a_neighbor_on_a_dynamic_address_replaces_the_dynamic_peer() {
        use super::super::dynamic_neighbors::{
            config_listen_range, config_listen_range_neighbor_group,
        };
        use super::super::peer::{State, try_dynamic_accept};
        use super::super::peer_key::PeerOrigin;
        use super::super::route::{BgpRib, BgpRibType};

        let (mut bgp, _bfd_rx) = fresh_bgp_with_bfd();
        config_neighbor_group_remote_as(&mut bgp, arg_words(&["G", "65002"]), ConfigOp::Set)
            .unwrap();
        config_listen_range(&mut bgp, arg_words(&["10.1.0.0/24"]), ConfigOp::Set).unwrap();
        config_listen_range_neighbor_group(
            &mut bgp,
            arg_words(&["10.1.0.0/24", "G"]),
            ConfigOp::Set,
        )
        .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let _client = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let source: IpAddr = "10.1.0.7".parse().unwrap();
        assert!(try_dynamic_accept(&mut bgp, source, server).is_none());
        assert_eq!(bgp.dynamic_peer_count, 1);
        let old = bgp.peers.get(&source).unwrap().ident;
        bgp.peers.get_mut(&source).unwrap().state = State::Established;
        let prefix = "198.18.0.0/24".parse().unwrap();
        let row = BgpRib::new_arc(
            old,
            "10.1.0.7".parse().unwrap(),
            BgpRibType::EBGP,
            0,
            0,
            std::sync::Arc::new(Default::default()),
            None,
            None,
            false,
        );
        bgp.shard.adj_in_mut(old).add(None, prefix, row.clone());
        bgp.shard.update(None, prefix, row);

        config_peer(&mut bgp, arg_words(&["10.1.0.7"]), ConfigOp::Set).unwrap();
        let peer = bgp.peers.get(&source).unwrap();
        assert_eq!(peer.origin, PeerOrigin::Static);
        assert_ne!(
            peer.ident, old,
            "events queued for the old peer must miss this one"
        );
        assert!(bgp.peers.get_by_idx(old).is_none());
        assert_eq!(
            bgp.dynamic_peer_count, 0,
            "the listen-limit slot is released"
        );
        assert_eq!(bgp.shard.adj_in_count(old, Afi::Ip, Safi::Unicast), 0);
        assert!(
            bgp.shard.select_best_path(prefix).is_empty(),
            "the old session's route is withdrawn"
        );
    }

    /// The dynamic-neighbor reaper releases what the peer held: the BFD
    /// session an instance-wide `bfd enabled` subscribed, and the policy
    /// watches its group registered. Each new source address
    /// materializes a new peer, so these would pile up per session.
    #[tokio::test]
    async fn dynamic_peer_reap_releases_its_bfd_session_and_policy_watches() {
        use super::super::dynamic_neighbors::{
            config_listen_range, config_listen_range_neighbor_group,
        };
        use super::super::neighbor_group::config_neighbor_group_policy_in;
        use super::super::peer::{State, try_dynamic_accept};

        let (mut bgp, mut bfd_rx) = fresh_bgp_with_bfd();
        let (policy_tx, mut policy_rx) = mpsc::unbounded_channel();
        bgp.policy_tx = policy_tx;
        config_neighbor_group_remote_as(&mut bgp, arg_words(&["G", "65002"]), ConfigOp::Set)
            .unwrap();
        config_neighbor_group_policy_in(&mut bgp, arg_words(&["G", "P"]), ConfigOp::Set).unwrap();
        config_listen_range(&mut bgp, arg_words(&["10.1.0.0/24"]), ConfigOp::Set).unwrap();
        config_listen_range_neighbor_group(
            &mut bgp,
            arg_words(&["10.1.0.0/24", "G"]),
            ConfigOp::Set,
        )
        .unwrap();
        // Any connected socket will do: the accept path reads the peer
        // address from its argument, not from the stream.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let _client = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let source: IpAddr = "10.1.0.7".parse().unwrap();
        assert!(try_dynamic_accept(&mut bgp, source, server).is_none());
        config_bgp_bfd_enable(&mut bgp, arg_words(&["true"]), ConfigOp::Set).unwrap();
        let key = match bfd_rx.try_recv().expect("the dynamic peer subscribed") {
            ClientReq::Subscribe { key, .. } => key,
            other => panic!("expected Subscribe, got {other:?}"),
        };
        let (registered, _) = drain(&mut policy_rx);
        assert_eq!(registered.len(), 1, "the group's policy in");

        let ident = bgp.peers.get(&source).unwrap().ident;
        bgp.peers.get_mut(&source).unwrap().state = State::Idle;
        bgp.gc_dynamic_peer_if_session_ended(ident, Some(State::OpenSent));

        assert!(bgp.peers.get(&source).is_none(), "the peer was reaped");
        match bfd_rx.try_recv().expect("the reap unsubscribes") {
            ClientReq::Unsubscribe { key: gone, .. } => assert_eq!(gone, key),
            other => panic!("expected Unsubscribe, got {other:?}"),
        }
        let (_, unregistered) = drain(&mut policy_rx);
        assert_eq!(unregistered, registered);
    }

    /// A dynamic peer held past `maximum-prefix` is not reaped: reaping it
    /// would let every reconnect install routes up to the limit again. The
    /// held peer drops the next connection, and once the hold is cleared the
    /// reaper takes it as usual.
    #[tokio::test]
    async fn dynamic_peer_held_past_maximum_prefix_is_not_reaped() {
        use super::super::dynamic_neighbors::{
            config_listen_range, config_listen_range_neighbor_group,
        };
        use super::super::max_prefix::{MaxPrefixExceeded, clear_overflow};
        use super::super::peer::{State, handle_peer_connection, try_dynamic_accept};
        use bgp_packet::{Afi, AfiSafi, Safi};

        let (mut bgp, _bfd_rx) = fresh_bgp_with_bfd();
        config_neighbor_group_remote_as(&mut bgp, arg_words(&["G", "65002"]), ConfigOp::Set)
            .unwrap();
        config_listen_range(&mut bgp, arg_words(&["10.1.0.0/24"]), ConfigOp::Set).unwrap();
        config_listen_range_neighbor_group(
            &mut bgp,
            arg_words(&["10.1.0.0/24", "G"]),
            ConfigOp::Set,
        )
        .unwrap();
        // Any connected socket will do: the accept path reads the peer
        // address from its argument, not from the stream.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local = listener.local_addr().unwrap();
        let _first_client = tokio::net::TcpStream::connect(local).await.unwrap();
        let (first, _) = listener.accept().await.unwrap();
        let source: IpAddr = "10.1.0.7".parse().unwrap();
        assert!(try_dynamic_accept(&mut bgp, source, first).is_none());

        let ident = bgp.peers.get(&source).unwrap().ident;
        let peer = bgp.peers.get_mut(&source).unwrap();
        peer.max_prefix.overflow = Some(MaxPrefixExceeded {
            afi_safi: AfiSafi::new(Afi::Ip, Safi::Unicast),
            count: 2,
            limit: 1,
        });
        peer.state = State::Idle;
        bgp.gc_dynamic_peer_if_session_ended(ident, Some(State::Established));
        assert!(bgp.peers.get(&source).is_some(), "the held peer is kept");
        assert_eq!(bgp.dynamic_peer_count, 1);

        let _second_client = tokio::net::TcpStream::connect(local).await.unwrap();
        let (second, _) = listener.accept().await.unwrap();
        assert!(
            handle_peer_connection(&mut bgp.peers, source, None, second).is_none(),
            "the held peer drops the connection"
        );
        assert_eq!(bgp.dynamic_peer_count, 1, "no second peer");
        assert_eq!(bgp.peers.get(&source).unwrap().state, State::Idle);

        let peer = bgp.peers.get_mut(&source).unwrap();
        clear_overflow(peer);
        peer.state = State::Idle;
        bgp.gc_dynamic_peer_if_session_ended(ident, Some(State::Established));
        assert!(bgp.peers.get(&source).is_none(), "reaped once released");
        assert_eq!(bgp.dynamic_peer_count, 0);
    }

    // ---- interface-neighbor timers --------------------------------

    /// Timers typed before the peer exists must reach it when it
    /// materializes. This is the case the addressed
    /// `neighbor <addr> timers` callbacks cannot cover for an
    /// interface-keyed peer: they resolve through
    /// `PeerMap::get_mut(&IpAddr)`, which only looks under
    /// `PeerKey::Addr`.
    #[tokio::test]
    async fn interface_neighbor_timers_reach_the_materialized_peer() {
        use super::super::interface_neighbor::{
            config_interface_neighbor, config_interface_neighbor_advertisement_interval,
            config_interface_neighbor_connect_retry_time, config_interface_neighbor_hold_time,
            config_interface_neighbor_idle_hold_time, config_interface_neighbor_remote_as,
        };
        use super::super::peer_key::PeerKey;

        let mut bgp = fresh_bgp();
        // No link yet: every callback below can only stage onto the
        // interface-neighbor config.
        config_interface_neighbor(&mut bgp, arg_words(&["i1"]), ConfigOp::Set).unwrap();
        config_interface_neighbor_remote_as(&mut bgp, arg_words(&["i1", "65002"]), ConfigOp::Set)
            .unwrap();
        config_interface_neighbor_hold_time(&mut bgp, arg_words(&["i1", "30"]), ConfigOp::Set)
            .unwrap();
        config_interface_neighbor_idle_hold_time(&mut bgp, arg_words(&["i1", "1"]), ConfigOp::Set)
            .unwrap();
        config_interface_neighbor_connect_retry_time(
            &mut bgp,
            arg_words(&["i1", "7"]),
            ConfigOp::Set,
        )
        .unwrap();
        config_interface_neighbor_advertisement_interval(
            &mut bgp,
            arg_words(&["i1", "0"]),
            ConfigOp::Set,
        )
        .unwrap();
        assert!(
            bgp.peers.get_by_key(&PeerKey::Interface(7)).is_none(),
            "no link yet — nothing to key the peer by"
        );

        // The link surfaces; the dormant peer is built from the config.
        bgp.link_index_by_name.insert("i1".to_string(), 7);
        bgp.link_name_by_index.insert(7, "i1".to_string());
        super::super::interface_neighbor::materialize_dormant(&mut bgp, "i1")
            .expect("peer materializes");

        let peer = bgp.peers.get_by_key(&PeerKey::Interface(7)).unwrap();
        assert_eq!(peer.config.timer.hold_time, Some(30));
        assert_eq!(peer.config.timer.idle_hold_time, Some(1));
        assert_eq!(peer.config.timer.connect_retry_time, Some(7));
        assert_eq!(peer.config.timer.min_adv_interval, Some(0));
    }

    /// An edit made while the peer is already materialized writes
    /// through to it, and a delete falls back to the built-in default —
    /// matching the addressed `neighbor <addr> timers` callbacks.
    #[tokio::test]
    async fn interface_neighbor_timers_write_through_and_delete() {
        use super::super::interface_neighbor::{
            config_interface_neighbor, config_interface_neighbor_hold_time,
            config_interface_neighbor_remote_as, materialize_peer,
        };
        use super::super::peer_key::PeerKey;

        let mut bgp = fresh_bgp();
        bgp.link_index_by_name.insert("i1".to_string(), 7);
        bgp.link_name_by_index.insert(7, "i1".to_string());
        config_interface_neighbor(&mut bgp, arg_words(&["i1"]), ConfigOp::Set).unwrap();
        config_interface_neighbor_remote_as(&mut bgp, arg_words(&["i1", "65002"]), ConfigOp::Set)
            .unwrap();
        let link_local: std::net::Ipv6Addr = "fe80::2".parse().unwrap();
        materialize_peer(&mut bgp, "i1", 7, link_local).expect("peer materializes");
        assert_eq!(
            bgp.peers
                .get_by_key(&PeerKey::Interface(7))
                .unwrap()
                .config
                .timer
                .hold_time,
            None,
            "no statement — the 180s default applies"
        );

        config_interface_neighbor_hold_time(&mut bgp, arg_words(&["i1", "9"]), ConfigOp::Set)
            .unwrap();
        let peer = bgp.peers.get_by_key(&PeerKey::Interface(7)).unwrap();
        assert_eq!(peer.config.timer.hold_time, Some(9));
        assert_eq!(peer.config.timer.hold_time(), 9);

        config_interface_neighbor_hold_time(&mut bgp, arg_words(&["i1", "9"]), ConfigOp::Delete)
            .unwrap();
        let peer = bgp.peers.get_by_key(&PeerKey::Interface(7)).unwrap();
        assert_eq!(peer.config.timer.hold_time, None);
        assert_eq!(peer.config.timer.hold_time(), 180, "back to the default");
        assert_eq!(
            bgp.interface_neighbors["i1"].timer.hold_time, None,
            "the staged record follows the delete too"
        );
    }

    /// `idle-hold-time` is the one leaf that re-arms a running timer.
    /// On a peer materialized before its first RA the address is still
    /// unspecified, and `timer::update_timers` — unlike `Peer::start()`
    /// — does not re-check that, so the re-arm must stay gated: an
    /// ungated one would drive the peer into `fsm_start` and dial `::`.
    #[tokio::test]
    async fn interface_neighbor_idle_hold_time_does_not_dial_a_dormant_peer() {
        use super::super::interface_neighbor::{
            config_interface_neighbor, config_interface_neighbor_idle_hold_time,
            config_interface_neighbor_remote_as,
        };
        use super::super::peer_key::PeerKey;

        let mut bgp = fresh_bgp();
        bgp.link_index_by_name.insert("i1".to_string(), 7);
        bgp.link_name_by_index.insert(7, "i1".to_string());
        config_interface_neighbor(&mut bgp, arg_words(&["i1"]), ConfigOp::Set).unwrap();
        config_interface_neighbor_remote_as(&mut bgp, arg_words(&["i1", "65002"]), ConfigOp::Set)
            .unwrap();
        let peer = bgp.peers.get_by_key(&PeerKey::Interface(7)).unwrap();
        assert!(peer.address.is_unspecified() && !peer.active, "dormant");

        config_interface_neighbor_idle_hold_time(&mut bgp, arg_words(&["i1", "1"]), ConfigOp::Set)
            .unwrap();

        let peer = bgp.peers.get_by_key(&PeerKey::Interface(7)).unwrap();
        assert_eq!(peer.config.timer.idle_hold_time, Some(1), "value lands");
        assert!(
            peer.timer.idle_hold_timer.is_none(),
            "no idle-hold timer may be armed while the address is unspecified"
        );
        assert!(!peer.active, "the peer must stay dormant");
    }

    /// The positive half of the gate above. On a materialized,
    /// dialable peer the re-arm must happen even though `active` is
    /// already true: `Peer::is_dialable` deliberately does not include
    /// `!active` — `Peer::start` adds that separately, because `start`
    /// is a one-shot kick while this callback re-arms a timer that is
    /// already running. Folding `!active` into the predicate would
    /// silently stop honoring a live `idle-hold-time` change; this
    /// pins the split.
    #[tokio::test]
    async fn interface_neighbor_idle_hold_time_rearms_an_already_active_peer() {
        use super::super::interface_neighbor::{
            config_interface_neighbor, config_interface_neighbor_idle_hold_time,
            config_interface_neighbor_remote_as, materialize_peer,
        };
        use super::super::peer_key::PeerKey;
        use crate::bgp::peer::State;

        let mut bgp = fresh_bgp();
        bgp.link_index_by_name.insert("i1".to_string(), 7);
        bgp.link_name_by_index.insert(7, "i1".to_string());
        config_interface_neighbor(&mut bgp, arg_words(&["i1"]), ConfigOp::Set).unwrap();
        config_interface_neighbor_remote_as(&mut bgp, arg_words(&["i1", "65002"]), ConfigOp::Set)
            .unwrap();
        let link_local: std::net::Ipv6Addr = "fe80::2".parse().unwrap();
        materialize_peer(&mut bgp, "i1", 7, link_local).expect("peer materializes");

        {
            let peer = bgp.peers.get_mut_by_key(&PeerKey::Interface(7)).unwrap();
            assert!(peer.is_dialable(), "RA-learned address and a resolved ASN");
            assert!(peer.active, "materialization kicked the FSM");
            assert_eq!(peer.state, State::Idle, "still dwelling in Idle");
            // `materialize_peer` -> `start()` -> `update_timers` already
            // armed this at the default. Clear it, or the callback's
            // Some -> Some transition would prove nothing.
            peer.timer.idle_hold_timer = None;
        }

        config_interface_neighbor_idle_hold_time(&mut bgp, arg_words(&["i1", "1"]), ConfigOp::Set)
            .unwrap();

        let peer = bgp.peers.get_by_key(&PeerKey::Interface(7)).unwrap();
        assert_eq!(peer.config.timer.idle_hold_time, Some(1), "value lands");
        assert!(
            peer.timer.idle_hold_timer.is_some(),
            "a dialable peer must have its idle-hold timer re-armed, active or not"
        );
    }

    /// `remote-as external`: the peer keeps the placeholder AS 0 but
    /// dials as soon as an RA supplies the neighbor's link-local.
    #[tokio::test]
    async fn interface_neighbor_remote_as_external_dials() {
        use super::super::interface_neighbor::{
            config_interface_neighbor, config_interface_neighbor_remote_as, materialize_peer,
        };
        use super::super::peer::PeerType;
        use super::super::peer_key::PeerKey;

        let mut bgp = fresh_bgp();
        bgp.asn = 65001;
        bgp.link_index_by_name.insert("i1".to_string(), 7);
        bgp.link_name_by_index.insert(7, "i1".to_string());
        config_interface_neighbor(&mut bgp, arg_words(&["i1"]), ConfigOp::Set).unwrap();
        config_interface_neighbor_remote_as(
            &mut bgp,
            arg_words(&["i1", "external"]),
            ConfigOp::Set,
        )
        .unwrap();
        let peer = bgp.peers.get_by_key(&PeerKey::Interface(7)).unwrap();
        assert!(peer.config.remote_as_external);
        assert_eq!((peer.remote_as, peer.peer_type), (0, PeerType::EBGP));
        assert!(!peer.active, "dormant until the RA");

        let link_local: std::net::Ipv6Addr = "fe80::2".parse().unwrap();
        materialize_peer(&mut bgp, "i1", 7, link_local).expect("peer materializes");
        let peer = bgp.peers.get_by_key(&PeerKey::Interface(7)).unwrap();
        assert!(peer.is_dialable() && peer.active, "the RA kicks the FSM");
    }

    /// A changed `remote-as` reaches the interface peer that already
    /// exists, as it does for an addressed neighbor: the AS, the
    /// `external` flag and the session type follow the new spec.
    #[tokio::test]
    async fn interface_neighbor_remote_as_change_reaches_the_peer() {
        use super::super::interface_neighbor::{
            config_interface_neighbor, config_interface_neighbor_remote_as, materialize_peer,
        };
        use super::super::peer::PeerType;
        use super::super::peer_key::PeerKey;

        let mut bgp = fresh_bgp();
        bgp.asn = 65001;
        bgp.link_index_by_name.insert("i1".to_string(), 7);
        bgp.link_name_by_index.insert(7, "i1".to_string());
        config_interface_neighbor(&mut bgp, arg_words(&["i1"]), ConfigOp::Set).unwrap();
        config_interface_neighbor_remote_as(&mut bgp, arg_words(&["i1", "65002"]), ConfigOp::Set)
            .unwrap();
        let link_local: std::net::Ipv6Addr = "fe80::2".parse().unwrap();
        materialize_peer(&mut bgp, "i1", 7, link_local).expect("peer materializes");

        let state = |bgp: &Bgp| {
            let peer = bgp.peers.get_by_key(&PeerKey::Interface(7)).unwrap();
            (
                peer.remote_as,
                peer.config.remote_as_external,
                peer.peer_type,
            )
        };
        let set = |bgp: &mut Bgp, spec: &str| {
            config_interface_neighbor_remote_as(bgp, arg_words(&["i1", spec]), ConfigOp::Set)
                .unwrap();
        };
        assert_eq!(state(&bgp), (65002, false, PeerType::EBGP));
        set(&mut bgp, "external");
        assert_eq!(state(&bgp), (0, true, PeerType::EBGP));
        set(&mut bgp, "65003");
        assert_eq!(state(&bgp), (65003, false, PeerType::EBGP));
        set(&mut bgp, "internal");
        assert_eq!(state(&bgp), (bgp.asn, false, PeerType::IBGP));
    }

    /// A live session switched to `remote-as external` keeps the AS its
    /// OPEN carried instead of the placeholder 0.
    #[tokio::test]
    async fn interface_neighbor_external_keeps_a_live_sessions_as() {
        use super::super::interface_neighbor::{
            config_interface_neighbor, config_interface_neighbor_remote_as, materialize_peer,
        };
        use super::super::peer::State;
        use super::super::peer_key::PeerKey;

        let mut bgp = fresh_bgp();
        bgp.asn = 65001;
        bgp.link_index_by_name.insert("i1".to_string(), 7);
        bgp.link_name_by_index.insert(7, "i1".to_string());
        config_interface_neighbor(&mut bgp, arg_words(&["i1"]), ConfigOp::Set).unwrap();
        config_interface_neighbor_remote_as(&mut bgp, arg_words(&["i1", "65002"]), ConfigOp::Set)
            .unwrap();
        let link_local: std::net::Ipv6Addr = "fe80::2".parse().unwrap();
        materialize_peer(&mut bgp, "i1", 7, link_local).expect("peer materializes");
        bgp.peers
            .get_mut_by_key(&PeerKey::Interface(7))
            .unwrap()
            .state = State::Established;

        config_interface_neighbor_remote_as(
            &mut bgp,
            arg_words(&["i1", "external"]),
            ConfigOp::Set,
        )
        .unwrap();
        let peer = bgp.peers.get_by_key(&PeerKey::Interface(7)).unwrap();
        assert_eq!(peer.remote_as, 65002);
        assert!(peer.config.remote_as_external);
    }

    /// Setting the same `remote-as external` again (a re-applied config)
    /// leaves the AS a live session learned from the OPEN alone.
    #[tokio::test]
    async fn interface_neighbor_same_remote_as_keeps_the_learned_as() {
        use super::super::interface_neighbor::{
            config_interface_neighbor, config_interface_neighbor_remote_as, materialize_peer,
        };
        use super::super::peer_key::PeerKey;

        let mut bgp = fresh_bgp();
        bgp.asn = 65001;
        bgp.link_index_by_name.insert("i1".to_string(), 7);
        bgp.link_name_by_index.insert(7, "i1".to_string());
        config_interface_neighbor(&mut bgp, arg_words(&["i1"]), ConfigOp::Set).unwrap();
        config_interface_neighbor_remote_as(
            &mut bgp,
            arg_words(&["i1", "external"]),
            ConfigOp::Set,
        )
        .unwrap();
        let link_local: std::net::Ipv6Addr = "fe80::2".parse().unwrap();
        materialize_peer(&mut bgp, "i1", 7, link_local).expect("peer materializes");
        // What the OPEN does on a live session.
        bgp.peers
            .get_mut_by_key(&PeerKey::Interface(7))
            .unwrap()
            .remote_as = 65002;

        config_interface_neighbor_remote_as(
            &mut bgp,
            arg_words(&["i1", "external"]),
            ConfigOp::Set,
        )
        .unwrap();
        let peer = bgp.peers.get_by_key(&PeerKey::Interface(7)).unwrap();
        assert_eq!(peer.remote_as, 65002);
    }

    /// The group supplies the remote-as after an interface-neighbor
    /// referenced it: the group callback must surface the dormant
    /// member — the remote-as sweep only reaches peers that already
    /// exist.
    #[tokio::test]
    async fn group_remote_as_materializes_dormant_interface_member() {
        use super::super::interface_neighbor::{
            config_interface_neighbor, config_interface_neighbor_neighbor_group,
        };
        use super::super::peer_key::PeerKey;

        let mut bgp = fresh_bgp();
        bgp.link_index_by_name.insert("i1".to_string(), 7);
        bgp.link_name_by_index.insert(7, "i1".to_string());
        config_interface_neighbor(&mut bgp, arg_words(&["i1"]), ConfigOp::Set).unwrap();
        config_interface_neighbor_neighbor_group(&mut bgp, arg_words(&["i1", "G"]), ConfigOp::Set)
            .unwrap();
        assert!(
            bgp.peers.get_by_key(&PeerKey::Interface(7)).is_none(),
            "no remote-as resolvable yet"
        );

        config_neighbor_group_remote_as(&mut bgp, arg_words(&["G", "65003"]), ConfigOp::Set)
            .unwrap();
        let peer = bgp
            .peers
            .get_by_key(&PeerKey::Interface(7))
            .expect("the group's remote-as completes the config gates");
        assert_eq!(peer.remote_as, 65003);
        assert!(peer.config.remote_as_inherited);
        assert!(!peer.active, "still no RA — stays dormant");
    }

    /// Regression for #2324: an IPv6-unnumbered (`interface-neighbor`)
    /// peer must subscribe its single-hop BFD session pinned to the
    /// interface's ifindex, keyed on the RA-learned link-local — not on
    /// `::`/ifindex-0. Two gaps caused the bug: the ND-materialize path
    /// never re-ran `bfd_apply_ident`, and the ifindex derivation went
    /// through `ConnectedSubnets::ifindex_for`, which returns `None` for
    /// link-locals. Without a pinned ifindex `write_packet_v6` can't
    /// route to `fe80::`, so the session transmits nothing.
    #[tokio::test]
    async fn interface_neighbor_bfd_subscribes_on_interface_ifindex_after_ra() {
        use super::super::interface_neighbor::{
            config_interface_neighbor, config_interface_neighbor_remote_as, materialize_peer,
        };

        let (mut bgp, mut bfd_rx) = fresh_bgp_with_bfd();
        // Blanket `router bgp { bfd { enabled true } }`.
        config_bgp_bfd_enable(&mut bgp, arg_words(&["true"]), ConfigOp::Set).unwrap();
        // RIB announced the link; configure the unnumbered neighbor. The
        // peer materializes dormant (`address == ::`).
        bgp.link_index_by_name.insert("i1".to_string(), 7);
        bgp.link_name_by_index.insert(7, "i1".to_string());
        config_interface_neighbor(&mut bgp, arg_words(&["i1"]), ConfigOp::Set).unwrap();
        config_interface_neighbor_remote_as(&mut bgp, arg_words(&["i1", "65002"]), ConfigOp::Set)
            .unwrap();

        // A dormant peer must NOT subscribe a `::` session — the
        // unspecified-remote guard suppresses it (which is also what
        // keeps two dormant unnumbered peers from colliding onto one
        // `{::, ::, 0}` entry).
        assert!(
            bfd_rx.try_recv().is_err(),
            "no BFD subscribe while the peer is dormant (remote still ::)",
        );

        // RA surfaces the peer's link-local: the materialize path must
        // re-reconcile BFD.
        let link_local: std::net::Ipv6Addr = "fe80::2".parse().unwrap();
        materialize_peer(&mut bgp, "i1", 7, link_local).expect("RA upgrades the peer");

        let mut subscribe = None;
        while let Ok(req) = bfd_rx.try_recv() {
            if let ClientReq::Subscribe { key, .. } = req {
                subscribe = Some(key);
            }
        }
        let key = subscribe.expect("the RA must trigger a BFD Subscribe");
        assert_eq!(
            key.remote,
            IpAddr::from(link_local),
            "session must key on the RA-learned link-local, not ::",
        );
        assert_eq!(
            key.ifindex, 7,
            "single-hop session must pin the interface's ifindex (the #2324 fix)",
        );
        assert!(!key.multihop, "an unnumbered eBGP session is single-hop",);
    }

    /// Bring an `interface-neighbor i1` (ifindex 7) up to the point
    /// where its RA-learned link-local has subscribed a BFD session, and
    /// hand back the instance, the subscribed `SessionKey` and the peer's
    /// ident. Shared by the #2343 teardown tests below.
    fn interface_neighbor_with_bfd_session() -> (Bgp, SessionKey, usize) {
        use super::super::interface_neighbor::{
            config_interface_neighbor, config_interface_neighbor_remote_as, materialize_peer,
        };
        use super::super::peer_key::PeerKey;

        let (mut bgp, mut bfd_rx) = fresh_bgp_with_bfd();
        config_bgp_bfd_enable(&mut bgp, arg_words(&["true"]), ConfigOp::Set).unwrap();
        bgp.link_index_by_name.insert("i1".to_string(), 7);
        bgp.link_name_by_index.insert(7, "i1".to_string());
        config_interface_neighbor(&mut bgp, arg_words(&["i1"]), ConfigOp::Set).unwrap();
        config_interface_neighbor_remote_as(&mut bgp, arg_words(&["i1", "65002"]), ConfigOp::Set)
            .unwrap();
        let link_local: std::net::Ipv6Addr = "fe80::2".parse().unwrap();
        materialize_peer(&mut bgp, "i1", 7, link_local).expect("RA upgrades the peer");

        let mut subscribe = None;
        while let Ok(req) = bfd_rx.try_recv() {
            if let ClientReq::Subscribe { key, .. } = req {
                subscribe = Some(key);
            }
        }
        let key = subscribe.expect("the RA must trigger a BFD Subscribe");
        let ident = bgp
            .peers
            .get_by_key(&PeerKey::Interface(7))
            .expect("interface-keyed peer exists")
            .ident;
        // Materialization queued `Event::Start`; clear the channel so the
        // tests below see only what the BFD event produces.
        while bgp.rx.try_recv().is_ok() {}
        (bgp, key, ident)
    }

    fn bfd_up_to_down(key: SessionKey) -> crate::bfd::inst::BfdEvent {
        crate::bfd::inst::BfdEvent::StateChange {
            key,
            change: crate::bfd::session::StateChange {
                from: bfd_packet::State::Up,
                to: bfd_packet::State::Down,
                diag: bfd_packet::Diag::ControlDetectionTimeExpired,
            },
        }
    }

    /// Regression for #2343: BFD going Down on an IPv6-unnumbered
    /// (`interface-neighbor`) peer must tear the BGP session down, as it
    /// does for an addressed peer. The event's `remote` is the RA-learned
    /// link-local, which is NOT the peer's map key (that is
    /// `PeerKey::Interface(ifindex)`), so `process_bfd_event` has to
    /// resolve the peer through the session's pinned ifindex. Pre-fix
    /// the address lookup missed, the event was logged as "unknown
    /// peer" and dropped, and the session stayed Established.
    #[tokio::test]
    async fn interface_neighbor_bfd_down_tears_session_down() {
        use super::super::peer::PeerDownReason;
        let (mut bgp, key, ident) = interface_neighbor_with_bfd_session();
        assert_eq!(key.ifindex, 7, "precondition: session pinned to i1");

        bgp.process_bfd_event(bfd_up_to_down(key));

        assert_eq!(
            drain_stop_events(&mut bgp),
            vec![ident],
            "BFD Down must queue Event::Stop for the interface-keyed peer",
        );
        assert_eq!(
            bgp.peers.get_by_idx(ident).unwrap().down_reason,
            Some(PeerDownReason::BfdDown),
            "the teardown must be attributed to BFD in `show bgp neighbor`",
        );
    }

    /// The ifindex fallback must not fire for a session key the peer
    /// does not own: a late Down for a session that was re-keyed (the
    /// neighbour surfaced a new link-local) is stale, not a path
    /// failure, and must leave the peer alone.
    #[tokio::test]
    async fn interface_neighbor_ignores_bfd_down_for_stale_session_key() {
        let (mut bgp, key, ident) = interface_neighbor_with_bfd_session();
        let stale = SessionKey {
            remote: "fe80::3".parse().unwrap(),
            ..key
        };

        bgp.process_bfd_event(bfd_up_to_down(stale));

        assert!(
            drain_stop_events(&mut bgp).is_empty(),
            "a Down for a key the peer never subscribed must not stop it",
        );
        assert_eq!(bgp.peers.get_by_idx(ident).unwrap().down_reason, None);
    }

    // ---- whole-session knob inheritance (ttl-security exemplar) --

    use super::super::neighbor_group::config_neighbor_group_ttl_security;

    fn member_ttl_security(bgp: &Bgp) -> bool {
        bgp.peers
            .get(&peer_addr())
            .expect("peer exists")
            .config
            .transport
            .ttl_security
    }

    /// Group ttl-security flows to a member with the same ritual as
    /// the per-neighbor knob: applied on an Idle peer without a
    /// bounce, bounced on a live session, and removed when the group
    /// opinion goes away.
    #[tokio::test]
    async fn group_ttl_security_propagates_and_bounces_live_member() {
        use crate::bgp::peer::State;
        let mut bgp = fresh_bgp();
        config_neighbor_group_remote_as(&mut bgp, arg_words(&["G", "65000"]), ConfigOp::Set)
            .unwrap();
        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        config_peer_neighbor_group(&mut bgp, arg_words(&["10.0.0.1", "G"]), ConfigOp::Set).unwrap();
        let _ = drain_stop_events(&mut bgp);

        // Idle member: flag lands, no bounce.
        config_neighbor_group_ttl_security(&mut bgp, arg_words(&["G"]), ConfigOp::Set).unwrap();
        assert!(member_ttl_security(&bgp), "group opinion must apply");
        assert!(
            drain_stop_events(&mut bgp).is_empty(),
            "an Idle member must not be bounced",
        );

        // Live member: a group flip bounces it, exactly like the
        // per-neighbor callback would.
        bgp.peers.get_mut(&peer_addr()).unwrap().state = State::Established;
        config_neighbor_group_ttl_security(&mut bgp, arg_words(&["G"]), ConfigOp::Delete).unwrap();
        assert!(!member_ttl_security(&bgp), "group delete must clear");
        assert_eq!(
            drain_stop_events(&mut bgp).len(),
            1,
            "a live member must bounce to drop GTSM",
        );
    }

    /// Explicit per-neighbor ttl-security outlives group changes, and
    /// deleting the explicit statement falls back to the group's
    /// opinion instead of off.
    #[tokio::test]
    async fn peer_explicit_ttl_security_wins_and_falls_back() {
        let mut bgp = fresh_bgp();
        config_neighbor_group_remote_as(&mut bgp, arg_words(&["G", "65000"]), ConfigOp::Set)
            .unwrap();
        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        config_peer_neighbor_group(&mut bgp, arg_words(&["10.0.0.1", "G"]), ConfigOp::Set).unwrap();

        config_ttl_security(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        config_neighbor_group_ttl_security(&mut bgp, arg_words(&["G"]), ConfigOp::Set).unwrap();
        assert!(member_ttl_security(&bgp));

        // Deleting the explicit statement keeps GTSM via the group.
        config_ttl_security(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Delete).unwrap();
        assert!(
            member_ttl_security(&bgp),
            "delete of the explicit statement must fall back to the group opinion",
        );

        // Dropping the group opinion finally clears it.
        config_neighbor_group_ttl_security(&mut bgp, arg_words(&["G"]), ConfigOp::Delete).unwrap();
        assert!(!member_ttl_security(&bgp));
    }

    /// A group `add-path` opinion for `mup` must land on BOTH MUP
    /// families, exactly as the `enabled` knob fans out — storing under
    /// the raw key alone left it on IPv4-MUP only, so the group's
    /// opinion never reached the IPv6-MUP capability.
    #[tokio::test]
    async fn group_add_path_mup_fans_out_to_both_afis() {
        use super::super::neighbor_group::config_neighbor_group_afi_safi_add_path;
        use bgp_packet::{Afi, Safi};

        let mut bgp = fresh_bgp();
        config_neighbor_group_afi_safi_add_path(
            &mut bgp,
            arg_words(&["G", "mup", "send-receive"]),
            ConfigOp::Set,
        )
        .unwrap();

        let group = bgp.neighbor_groups.get("G").unwrap();
        for afi in [Afi::Ip, Afi::Ip6] {
            let entry = group.afi_safi.get(&AfiSafi::new(afi, Safi::Mup));
            assert!(
                entry.is_some_and(|e| e.add_path.is_some()),
                "{afi:?}-MUP must carry the group's add-path opinion"
            );
        }

        config_neighbor_group_afi_safi_add_path(
            &mut bgp,
            arg_words(&["G", "mup", "send-receive"]),
            ConfigOp::Delete,
        )
        .unwrap();
        let group = bgp.neighbor_groups.get("G").unwrap();
        for afi in [Afi::Ip, Afi::Ip6] {
            let entry = group.afi_safi.get(&AfiSafi::new(afi, Safi::Mup));
            assert!(
                entry.is_none_or(|e| e.add_path.is_none()),
                "{afi:?}-MUP delete must clear both"
            );
        }
    }

    /// Per-family next-hop-self inherits through the group's afi-safi
    /// entry with explicit-wins semantics.
    #[tokio::test]
    async fn group_next_hop_self_propagates_with_explicit_priority() {
        use super::super::neighbor_group::config_neighbor_group_afi_safi_next_hop_self;

        let mut bgp = fresh_bgp();
        config_neighbor_group_remote_as(&mut bgp, arg_words(&["G", "65000"]), ConfigOp::Set)
            .unwrap();
        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        config_peer_neighbor_group(&mut bgp, arg_words(&["10.0.0.1", "G"]), ConfigOp::Set).unwrap();

        let nhs = |bgp: &Bgp| {
            bgp.peers
                .get(&peer_addr())
                .unwrap()
                .config
                .sub
                .get(&v4())
                .map(|s| s.next_hop_self)
                .unwrap_or(false)
        };

        config_neighbor_group_afi_safi_enabled(
            &mut bgp,
            arg_words(&["G", "ipv4", "true"]),
            ConfigOp::Set,
        )
        .unwrap();
        config_neighbor_group_afi_safi_next_hop_self(
            &mut bgp,
            arg_words(&["G", "ipv4", "true"]),
            ConfigOp::Set,
        )
        .unwrap();
        assert!(nhs(&bgp), "group next-hop-self must apply");

        // Explicit per-neighbor false outranks the group's true.
        config_next_hop_self(
            &mut bgp,
            arg_words(&["10.0.0.1", "ipv4", "false"]),
            ConfigOp::Set,
        )
        .unwrap();
        assert!(!nhs(&bgp), "explicit statement must win");

        // Removing the explicit statement falls back to the group.
        config_next_hop_self(
            &mut bgp,
            arg_words(&["10.0.0.1", "ipv4", "false"]),
            ConfigOp::Delete,
        )
        .unwrap();
        assert!(nhs(&bgp), "fallback to group opinion");

        // Dropping the family entry (enabled delete removes the whole
        // entry, next-hop-self opinion included) clears it.
        config_neighbor_group_afi_safi_enabled(
            &mut bgp,
            arg_words(&["G", "ipv4", "true"]),
            ConfigOp::Delete,
        )
        .unwrap();
        assert!(!nhs(&bgp), "entry delete clears the inherited value");
    }

    /// A peer created AFTER the GR statements must still get them: a
    /// startup config applies `/router/bgp/graceful-restart` before
    /// `/router/bgp/neighbor` in path order, so every real boot hits
    /// this ordering — while the resync only runs from the GR
    /// callbacks. Without creation-time seeding, every startup-config
    /// peer advertised no GR capability and warm reboot flushed all of
    /// its routes.
    #[tokio::test]
    async fn peer_created_after_gr_config_inherits_it() {
        let mut bgp = fresh_bgp();
        config_gr_enabled(&mut bgp, arg_words(&["true"]), ConfigOp::Set).unwrap();
        config_gr_restart_time(&mut bgp, arg_words(&["240"]), ConfigOp::Set).unwrap();
        config_gr_preserve_fw_state(&mut bgp, arg_words(&["true"]), ConfigOp::Set).unwrap();

        // The neighbor arrives last, as it does in a startup config.
        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();

        let gr = bgp.peers.get(&peer_addr()).unwrap().config.gr_global;
        assert!(gr.enabled, "a late-created peer must inherit global GR");
        assert_eq!(gr.restart_time, Some(240));
        assert!(gr.preserve_fw_state);

        // And `disable` set before creation outranks `enabled` for the
        // late peer exactly as the resync would resolve it.
        config_gr_disable(&mut bgp, arg_words(&["true"]), ConfigOp::Set).unwrap();
        config_peer(&mut bgp, arg_words(&["10.0.0.2"]), ConfigOp::Set).unwrap();
        let gr2 = bgp
            .peers
            .get(&"10.0.0.2".parse().unwrap())
            .unwrap()
            .config
            .gr_global;
        assert!(!gr2.enabled, "disable must outrank enabled at seeding too");
    }

    /// Instance-level GR resolves onto peers, and `disable` outranks
    /// `enabled` regardless of which arrives last — the two are set from
    /// different SONiC roles, so an order-dependent result would be a
    /// real bug rather than a theoretical one.
    #[tokio::test]
    async fn graceful_restart_resolves_onto_peers_and_disable_wins() {
        let mut bgp = fresh_bgp();
        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();

        let gr = |bgp: &Bgp| bgp.peers.get(&peer_addr()).unwrap().config.gr_global;

        config_gr_enabled(&mut bgp, arg_words(&["true"]), ConfigOp::Set).unwrap();
        config_gr_restart_time(&mut bgp, arg_words(&["240"]), ConfigOp::Set).unwrap();
        config_gr_preserve_fw_state(&mut bgp, arg_words(&["true"]), ConfigOp::Set).unwrap();
        assert!(gr(&bgp).enabled, "global GR must reach the peer");
        assert_eq!(gr(&bgp).restart_time, Some(240));
        assert!(gr(&bgp).preserve_fw_state);

        // disable arriving AFTER enabled.
        config_gr_disable(&mut bgp, arg_words(&["true"]), ConfigOp::Set).unwrap();
        assert!(!gr(&bgp).enabled, "disable must outrank enabled");

        // …and enabled re-asserted AFTER disable must still lose.
        config_gr_enabled(&mut bgp, arg_words(&["true"]), ConfigOp::Set).unwrap();
        assert!(!gr(&bgp).enabled, "order must not decide the outcome");

        config_gr_disable(&mut bgp, arg_words(&["true"]), ConfigOp::Delete).unwrap();
        assert!(gr(&bgp).enabled, "clearing disable restores GR");
    }

    /// Deleting `restart-time` restores the default rather than 0. A
    /// Restart Time of zero tells the peer to flush our routes at once,
    /// which is the opposite of what removing a tuning knob should mean.
    #[tokio::test]
    async fn deleting_restart_time_restores_the_default_not_zero() {
        let mut bgp = fresh_bgp();
        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        config_gr_enabled(&mut bgp, arg_words(&["true"]), ConfigOp::Set).unwrap();
        config_gr_restart_time(&mut bgp, arg_words(&["240"]), ConfigOp::Set).unwrap();
        config_gr_restart_time(&mut bgp, arg_words(&["240"]), ConfigOp::Delete).unwrap();

        let gr = bgp.peers.get(&peer_addr()).unwrap().config.gr_global;
        assert_eq!(gr.restart_time, None);
        assert_eq!(
            gr.restart_time_or_default(),
            super::super::peer::GR_RESTART_TIME_DEFAULT,
            "delete must not advertise a 0 Restart Time"
        );
    }

    #[tokio::test]
    async fn maximum_prefix_inherits_with_explicit_priority() {
        use super::super::neighbor_group::config_neighbor_group_maximum_prefix_limit;

        let mut bgp = fresh_bgp();
        config_neighbor_group_remote_as(&mut bgp, arg_words(&["G", "65000"]), ConfigOp::Set)
            .unwrap();
        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        config_peer_neighbor_group(&mut bgp, arg_words(&["10.0.0.1", "G"]), ConfigOp::Set).unwrap();
        let limit = |bgp: &Bgp| {
            bgp.peers
                .get(&peer_addr())
                .unwrap()
                .config
                .max_prefix
                .get(&v4())
                .and_then(|block| block.limit)
        };
        assert_eq!(limit(&bgp), None, "no limit unless configured");

        config_neighbor_group_maximum_prefix_limit(
            &mut bgp,
            arg_words(&["G", "ipv4", "200"]),
            ConfigOp::Set,
        )
        .unwrap();
        assert_eq!(limit(&bgp), Some(200), "the member inherits the group's");

        config_maximum_prefix_limit(
            &mut bgp,
            arg_words(&["10.0.0.1", "ipv4", "10"]),
            ConfigOp::Set,
        )
        .unwrap();
        assert_eq!(limit(&bgp), Some(10), "the explicit block wins");

        config_maximum_prefix_limit(
            &mut bgp,
            arg_words(&["10.0.0.1", "ipv4", "10"]),
            ConfigOp::Delete,
        )
        .unwrap();
        assert_eq!(
            limit(&bgp),
            Some(200),
            "deleting it falls back to the group"
        );

        config_neighbor_group_maximum_prefix_limit(
            &mut bgp,
            arg_words(&["G", "ipv4", "200"]),
            ConfigOp::Delete,
        )
        .unwrap();
        assert_eq!(limit(&bgp), None, "no block left, no limit");
    }

    /// The leaves of a deleted `afi-safi` can land after the entry's own
    /// delete has taken the block, and must leave nothing behind: an entry
    /// would mean `enabled: false`, which forces the family off, and an empty
    /// block would pass for the group's first, so that the real first one
    /// warns no VRF neighbor.
    #[tokio::test]
    async fn group_maximum_prefix_delete_leaves_neither_a_family_nor_a_block() {
        use super::super::neighbor_group::{
            config_neighbor_group_maximum_prefix_limit,
            config_neighbor_group_maximum_prefix_warning_only,
        };

        let mut bgp = fresh_bgp();
        config_neighbor_group_remote_as(&mut bgp, arg_words(&["G", "65000"]), ConfigOp::Set)
            .unwrap();
        let _ = config_neighbor_group_maximum_prefix_limit(
            &mut bgp,
            arg_words(&["G", "ipv4", "10"]),
            ConfigOp::Delete,
        );
        let _ = config_neighbor_group_maximum_prefix_warning_only(
            &mut bgp,
            arg_words(&["G", "ipv4"]),
            ConfigOp::Delete,
        );
        let group = &bgp.neighbor_groups["G"];
        assert!(!group.afi_safi.contains_key(&v4()));
        assert!(group.max_prefix.is_empty(), "{:?}", group.max_prefix);
    }

    /// A changed `enabled` arrives as a Delete then a Set. The block's lines
    /// are not in that diff, so the block must outlive the entry's Delete,
    /// and a held member must stay held.
    #[tokio::test]
    async fn group_maximum_prefix_survives_a_change_to_enabled() {
        let mut bgp = fresh_bgp();
        group_member_with_limit(&mut bgp);
        hold_in_overflow(&mut bgp);
        for (old, new) in [("true", "false"), ("false", "true")] {
            config_neighbor_group_afi_safi_enabled(
                &mut bgp,
                arg_words(&["G", "ipv4", old]),
                ConfigOp::Delete,
            )
            .unwrap();
            config_neighbor_group_afi_safi_enabled(
                &mut bgp,
                arg_words(&["G", "ipv4", new]),
                ConfigOp::Set,
            )
            .unwrap();
        }
        let peer = bgp.peers.get(&peer_addr()).unwrap();
        assert_eq!(
            peer.config.max_prefix.get(&v4()).and_then(|b| b.limit),
            Some(10)
        );
        assert!(held(&bgp));
    }

    /// The lines one commit logs about a VRF neighbor whose group has a
    /// `maximum-prefix` block, with the commit as `process_cm_msg` sees it.
    fn vrf_warnings(bgp: &mut Bgp, changes: impl FnOnce(&mut Bgp)) -> Vec<String> {
        use crate::config::ConfigRequest;
        crate::test_log::warnings(|| {
            bgp.process_cm_msg(ConfigRequest::new(vec![], ConfigOp::CommitStart));
            changes(bgp);
            bgp.process_cm_msg(ConfigRequest::new(vec![], ConfigOp::CommitEnd));
        })
        .lines()
        .filter(|line| line.contains("does not apply to a VRF neighbor"))
        .map(str::to_string)
        .collect()
    }

    fn group_limit(bgp: &mut Bgp, limit: &str, op: ConfigOp) {
        use super::super::neighbor_group::config_neighbor_group_maximum_prefix_limit;
        config_neighbor_group_maximum_prefix_limit(bgp, arg_words(&["G", "ipv4", limit]), op)
            .unwrap();
    }

    fn vrf_neighbor_group(bgp: &mut Bgp, op: ConfigOp) {
        use super::super::vrf_config::config_vrf_neighbor_neighbor_group;
        config_vrf_neighbor_neighbor_group(bgp, arg_words(&["V", "192.0.2.1", "G"]), op).unwrap();
    }

    /// The VRF warning is logged once, by the commit in which a VRF neighbor
    /// joins a group that has a block, and names the VRF and the neighbor.
    #[tokio::test]
    async fn the_vrf_warning_is_logged_once_where_group_and_neighbor_meet() {
        use super::super::neighbor_group::config_neighbor_group_maximum_prefix_warning_threshold;

        let mut bgp = fresh_bgp();
        let logged = vrf_warnings(&mut bgp, |bgp| group_limit(bgp, "10", ConfigOp::Set));
        assert!(logged.is_empty(), "no VRF neighbor yet: {logged:?}");

        let logged = vrf_warnings(&mut bgp, |bgp| vrf_neighbor_group(bgp, ConfigOp::Set));
        assert_eq!(logged.len(), 1, "{logged:?}");
        assert!(logged[0].contains("vrf=\"V\""), "{logged:?}");
        assert!(logged[0].contains("neighbor=192.0.2.1"), "{logged:?}");
        assert!(logged[0].contains("group=\"G\""), "{logged:?}");

        let logged = vrf_warnings(&mut bgp, |bgp| {
            config_neighbor_group_maximum_prefix_warning_threshold(
                bgp,
                arg_words(&["G", "ipv4", "80"]),
                ConfigOp::Set,
            )
            .unwrap();
        });
        assert!(logged.is_empty(), "another leaf of the block: {logged:?}");

        let logged = vrf_warnings(&mut bgp, |_| {});
        assert!(logged.is_empty(), "a commit of something else: {logged:?}");
    }

    /// The other order: the group gets its first block after the VRF neighbor
    /// joined it.
    #[tokio::test]
    async fn the_vrf_warning_is_logged_when_the_group_gets_its_first_block() {
        let mut bgp = fresh_bgp();
        config_neighbor_group_remote_as(&mut bgp, arg_words(&["G", "65000"]), ConfigOp::Set)
            .unwrap();
        let logged = vrf_warnings(&mut bgp, |bgp| vrf_neighbor_group(bgp, ConfigOp::Set));
        assert!(logged.is_empty(), "the group has no block: {logged:?}");

        let logged = vrf_warnings(&mut bgp, |bgp| group_limit(bgp, "10", ConfigOp::Set));
        assert_eq!(logged.len(), 1, "{logged:?}");
    }

    /// Both in one commit, whichever lands first: once.
    #[tokio::test]
    async fn the_vrf_warning_is_logged_once_when_both_come_in_one_commit() {
        let mut bgp = fresh_bgp();
        let logged = vrf_warnings(&mut bgp, |bgp| {
            group_limit(bgp, "10", ConfigOp::Set);
            vrf_neighbor_group(bgp, ConfigOp::Set);
        });
        assert_eq!(logged.len(), 1, "{logged:?}");

        let mut bgp = fresh_bgp();
        let logged = vrf_warnings(&mut bgp, |bgp| {
            vrf_neighbor_group(bgp, ConfigOp::Set);
            group_limit(bgp, "10", ConfigOp::Set);
        });
        assert_eq!(logged.len(), 1, "{logged:?}");
    }

    /// A changed `limit` arrives as a Delete and a Set. Where `limit` is the
    /// block's only leaf the group has no block between the two, which must
    /// not pass for its first. A block that is gone when a commit ends and
    /// set by a later one is a first block again.
    #[tokio::test]
    async fn a_changed_limit_does_not_repeat_the_vrf_warning() {
        let mut bgp = fresh_bgp();
        let logged = vrf_warnings(&mut bgp, |bgp| {
            group_limit(bgp, "200", ConfigOp::Set);
            vrf_neighbor_group(bgp, ConfigOp::Set);
        });
        assert_eq!(logged.len(), 1, "{logged:?}");

        let logged = vrf_warnings(&mut bgp, |bgp| {
            group_limit(bgp, "200", ConfigOp::Delete);
            group_limit(bgp, "300", ConfigOp::Set);
        });
        assert!(logged.is_empty(), "the block was there before: {logged:?}");

        let logged = vrf_warnings(&mut bgp, |bgp| group_limit(bgp, "300", ConfigOp::Delete));
        assert!(logged.is_empty(), "{logged:?}");
        let logged = vrf_warnings(&mut bgp, |bgp| group_limit(bgp, "300", ConfigOp::Set));
        assert_eq!(logged.len(), 1, "a first block again: {logged:?}");
    }

    /// A neighbor that moves to another group with a block is told about that
    /// one: it is a pair the commit did not start with.
    #[tokio::test]
    async fn a_vrf_neighbor_that_moves_to_another_group_is_warned_about_that_one() {
        use super::super::neighbor_group::config_neighbor_group_maximum_prefix_limit;
        use super::super::vrf_config::config_vrf_neighbor_neighbor_group;

        let mut bgp = fresh_bgp();
        let logged = vrf_warnings(&mut bgp, |bgp| {
            group_limit(bgp, "200", ConfigOp::Set);
            vrf_neighbor_group(bgp, ConfigOp::Set);
            config_neighbor_group_maximum_prefix_limit(
                bgp,
                arg_words(&["H", "ipv4", "200"]),
                ConfigOp::Set,
            )
            .unwrap();
        });
        assert_eq!(logged.len(), 1, "{logged:?}");

        let logged = vrf_warnings(&mut bgp, |bgp| {
            vrf_neighbor_group(bgp, ConfigOp::Delete);
            config_vrf_neighbor_neighbor_group(
                bgp,
                arg_words(&["V", "192.0.2.1", "H"]),
                ConfigOp::Set,
            )
            .unwrap();
        });
        assert_eq!(logged.len(), 1, "{logged:?}");
        assert!(logged[0].contains("group=\"H\""), "{logged:?}");
    }

    /// Leaf deletes can land after the group's own delete.
    #[tokio::test]
    async fn group_maximum_prefix_delete_does_not_make_the_group_again() {
        use super::super::neighbor_group::config_neighbor_group_maximum_prefix_limit;

        let mut bgp = fresh_bgp();
        group_member_with_limit(&mut bgp);
        config_neighbor_group(&mut bgp, arg_words(&["G"]), ConfigOp::Delete).unwrap();
        let _ = config_neighbor_group_maximum_prefix_limit(
            &mut bgp,
            arg_words(&["G", "ipv4", "10"]),
            ConfigOp::Delete,
        );
        assert!(!bgp.neighbor_groups.contains_key("G"));
    }

    /// A commit that lowers a quiet peer's limit below what it already holds
    /// checks it itself when it ends: no UPDATE is coming to do it, and a
    /// check sent through the event queue is refused when that is full.
    #[tokio::test]
    async fn a_lowered_limit_is_checked_by_the_commit_that_lowers_it() {
        use crate::bgp::Message;
        use crate::bgp::peer::{Event, State};
        use crate::bgp::route::{BgpRib, BgpRibType};
        use crate::config::ConfigRequest;

        let mut bgp = fresh_bgp();
        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        let peer = bgp.peers.get_mut(&peer_addr()).unwrap();
        peer.state = State::Established;
        let ident = peer.ident;
        for prefix in ["198.18.0.0/24", "198.18.1.0/24"] {
            let row = BgpRib::new_arc(
                ident,
                "10.0.0.1".parse().unwrap(),
                BgpRibType::EBGP,
                0,
                0,
                std::sync::Arc::new(Default::default()),
                None,
                None,
                false,
            );
            bgp.shard.update(None, prefix.parse().unwrap(), row);
        }

        bgp.process_cm_msg(ConfigRequest::new(vec![], ConfigOp::CommitStart));
        config_maximum_prefix_limit(
            &mut bgp,
            arg_words(&["10.0.0.1", "ipv4", "1"]),
            ConfigOp::Set,
        )
        .unwrap();
        assert!(!held(&bgp), "the block may be half applied");
        while bgp.tx.try_send(Message::Event(ident, Event::Start)).is_ok() {}
        bgp.process_cm_msg(ConfigRequest::new(vec![], ConfigOp::CommitEnd));

        assert!(held(&bgp), "two paths against a limit of one");
        assert_eq!(bgp.peers.get(&peer_addr()).unwrap().state, State::Idle);
    }

    #[tokio::test]
    async fn maximum_prefix_refuses_a_family_it_cannot_count() {
        let mut bgp = fresh_bgp();
        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        assert!(
            config_maximum_prefix_limit(
                &mut bgp,
                arg_words(&["10.0.0.1", "evpn", "10"]),
                ConfigOp::Set,
            )
            .is_none()
        );
        let peer = bgp.peers.get(&peer_addr()).unwrap();
        assert!(peer.config.max_prefix.is_empty());
        assert!(peer.config.max_prefix_explicit.is_empty());
    }

    fn hold_in_overflow(bgp: &mut Bgp) {
        use bgp_packet::{Afi, Safi};
        let peer = bgp.peers.get_mut(&peer_addr()).unwrap();
        peer.max_prefix.overflow = Some(super::super::max_prefix::MaxPrefixExceeded {
            afi_safi: AfiSafi::new(Afi::Ip, Safi::Unicast),
            count: 11,
            limit: 10,
        });
    }

    fn held(bgp: &Bgp) -> bool {
        let peer = bgp.peers.get(&peer_addr()).unwrap();
        peer.max_prefix.overflow.is_some()
    }

    fn group_member_with_limit(bgp: &mut Bgp) {
        use super::super::neighbor_group::config_neighbor_group_maximum_prefix_limit;
        config_neighbor_group_remote_as(bgp, arg_words(&["G", "65000"]), ConfigOp::Set).unwrap();
        config_peer(bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        config_peer_neighbor_group(bgp, arg_words(&["10.0.0.1", "G"]), ConfigOp::Set).unwrap();
        config_neighbor_group_afi_safi_enabled(
            bgp,
            arg_words(&["G", "ipv4", "true"]),
            ConfigOp::Set,
        )
        .unwrap();
        config_neighbor_group_maximum_prefix_limit(
            bgp,
            arg_words(&["G", "ipv4", "10"]),
            ConfigOp::Set,
        )
        .unwrap();
    }

    /// A held member that leaves the group it took its remote-as from is
    /// released from the hold while it still has that remote-as, which arms
    /// the idle hold timer, and is reset to AS 0 after. The timer's Start
    /// must not dial it.
    #[tokio::test]
    async fn a_held_member_that_leaves_its_group_is_not_dialed() {
        use crate::bgp::peer::{State, fsm_start};

        let mut bgp = fresh_bgp();
        group_member_with_limit(&mut bgp);
        hold_in_overflow(&mut bgp);
        config_peer_neighbor_group(&mut bgp, arg_words(&["10.0.0.1", "G"]), ConfigOp::Delete)
            .unwrap();
        assert!(!held(&bgp));
        let peer = bgp.peers.get_mut(&peer_addr()).unwrap();
        assert_eq!(peer.remote_as, 0, "setup: the remote-as was the group's");

        assert_eq!(fsm_start(peer), State::Idle);
        assert!(peer.task.connect.is_none(), "no dial");
        assert!(peer.timer.idle_hold_timer.is_none());
    }

    /// A group change that leaves a member's effective block alone must not
    /// release its hold: it would only reconnect and trip again.
    #[tokio::test]
    async fn a_group_change_a_member_overrides_keeps_its_hold() {
        use super::super::neighbor_group::config_neighbor_group_maximum_prefix_warning_threshold;

        let mut bgp = fresh_bgp();
        group_member_with_limit(&mut bgp);
        config_maximum_prefix_limit(
            &mut bgp,
            arg_words(&["10.0.0.1", "ipv4", "5"]),
            ConfigOp::Set,
        )
        .unwrap();
        hold_in_overflow(&mut bgp);
        config_neighbor_group_maximum_prefix_warning_threshold(
            &mut bgp,
            arg_words(&["G", "ipv4", "80"]),
            ConfigOp::Set,
        )
        .unwrap();
        assert!(held(&bgp));
    }

    /// A whole-entry delete skips the per-leaf callbacks, so the family's
    /// delete takes the block with it and releases the member.
    #[tokio::test]
    async fn deleting_a_group_family_releases_a_member() {
        let mut bgp = fresh_bgp();
        group_member_with_limit(&mut bgp);
        hold_in_overflow(&mut bgp);
        config_neighbor_group_afi_safi(&mut bgp, arg_words(&["G", "ipv4"]), ConfigOp::Delete)
            .unwrap();
        assert!(bgp.neighbor_groups["G"].max_prefix.is_empty());
        assert!(!held(&bgp));
    }

    /// A held peer has negotiated nothing, which must not take it out of
    /// `clear bgp ipv4 all`. A soft clear leaves the hold alone.
    #[tokio::test]
    async fn clear_by_family_reaches_a_held_peer() {
        use crate::bgp::peer::{BgpClearOp, clear_bgp_action};
        use bgp_packet::{Afi, Safi};

        let mut bgp = fresh_bgp();
        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        hold_in_overflow(&mut bgp);
        let family = Some((Afi::Ip, Safi::Unicast));
        clear_bgp_action(
            &mut bgp,
            &mut arg_words(&["all"]),
            family,
            BgpClearOp::SoftIn,
        )
        .unwrap();
        assert!(held(&bgp));
        clear_bgp_action(&mut bgp, &mut arg_words(&["all"]), family, BgpClearOp::Hard).unwrap();
        assert!(!held(&bgp));
    }

    /// `clear bgp` on a held peer only releases it: there is no session to
    /// stop, and a Stop could drop the connection a passive peer accepts next.
    /// A peer that is not held is still stopped.
    #[tokio::test]
    async fn clearing_a_held_peer_queues_no_stop() {
        use crate::bgp::peer::{BgpClearOp, clear_bgp_action};

        let mut bgp = fresh_bgp();
        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        while bgp.rx.try_recv().is_ok() {}
        hold_in_overflow(&mut bgp);
        clear_bgp_action(
            &mut bgp,
            &mut arg_words(&["10.0.0.1"]),
            None,
            BgpClearOp::Hard,
        )
        .unwrap();
        assert!(!held(&bgp));
        assert!(bgp.rx.try_recv().is_err(), "no Stop for a released peer");
        assert!(bgp.peers.get(&peer_addr()).unwrap().down_reason.is_none());

        clear_bgp_action(
            &mut bgp,
            &mut arg_words(&["10.0.0.1"]),
            None,
            BgpClearOp::Hard,
        )
        .unwrap();
        assert!(matches!(
            bgp.rx.try_recv(),
            Ok(crate::bgp::Message::Event(_, crate::bgp::peer::Event::Stop))
        ));
    }

    /// A block needs `limit` to mean anything, whatever order its leaves land.
    #[tokio::test]
    async fn maximum_prefix_leaves_without_a_limit_set_no_limit() {
        let mut bgp = fresh_bgp();
        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        config_maximum_prefix_restart(
            &mut bgp,
            arg_words(&["10.0.0.1", "ipv4", "5"]),
            ConfigOp::Set,
        )
        .unwrap();
        let block = |bgp: &Bgp| {
            bgp.peers
                .get(&peer_addr())
                .unwrap()
                .config
                .max_prefix
                .get(&v4())
                .copied()
        };
        assert_eq!(block(&bgp), None);
        config_maximum_prefix_limit(
            &mut bgp,
            arg_words(&["10.0.0.1", "ipv4", "10"]),
            ConfigOp::Set,
        )
        .unwrap();
        let got = block(&bgp).unwrap();
        assert_eq!((got.limit, got.restart), (Some(10), Some(5)));
    }

    /// Per-family `add-path` inherits through the group's afi-safi entry
    /// with the same explicit-wins semantics as `next-hop-self`.
    ///
    /// The delete leg is the one that earns its keep: `add-path`'s pure
    /// setter writes the effective value directly, so without the
    /// re-resolve in `config_add_path` a deleted per-neighbor statement
    /// would drop the capability entirely instead of falling back to the
    /// group.
    #[tokio::test]
    async fn group_add_path_propagates_with_explicit_priority() {
        use super::super::neighbor_group::config_neighbor_group_afi_safi_add_path;
        use bgp_packet::AddPathSendReceive;

        let mut bgp = fresh_bgp();
        config_neighbor_group_remote_as(&mut bgp, arg_words(&["G", "65000"]), ConfigOp::Set)
            .unwrap();
        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        config_peer_neighbor_group(&mut bgp, arg_words(&["10.0.0.1", "G"]), ConfigOp::Set).unwrap();

        let mode = |bgp: &Bgp| {
            bgp.peers
                .get(&peer_addr())
                .unwrap()
                .config
                .addpath
                .get(&v4())
                .map(|v| v.send_receive)
        };

        config_neighbor_group_afi_safi_enabled(
            &mut bgp,
            arg_words(&["G", "ipv4", "true"]),
            ConfigOp::Set,
        )
        .unwrap();
        assert_eq!(mode(&bgp), None, "no opinion on either side requests none");

        config_neighbor_group_afi_safi_add_path(
            &mut bgp,
            arg_words(&["G", "ipv4", "send"]),
            ConfigOp::Set,
        )
        .unwrap();
        assert_eq!(
            mode(&bgp),
            Some(AddPathSendReceive::Send),
            "group add-path must apply to the member"
        );

        // Explicit per-neighbor send-receive outranks the group's send.
        config_add_path(
            &mut bgp,
            arg_words(&["10.0.0.1", "ipv4", "send-receive"]),
            ConfigOp::Set,
        )
        .unwrap();
        assert_eq!(
            mode(&bgp),
            Some(AddPathSendReceive::SendReceive),
            "explicit statement must win"
        );

        // Removing the explicit statement falls back to the group.
        config_add_path(
            &mut bgp,
            arg_words(&["10.0.0.1", "ipv4", "send-receive"]),
            ConfigOp::Delete,
        )
        .unwrap();
        assert_eq!(
            mode(&bgp),
            Some(AddPathSendReceive::Send),
            "delete of the explicit statement must fall back to the group opinion"
        );

        // Dropping the group's opinion clears it: the union sweep is what
        // removes the entry rather than leaving the last value latched.
        config_neighbor_group_afi_safi_add_path(
            &mut bgp,
            arg_words(&["G", "ipv4", "send"]),
            ConfigOp::Delete,
        )
        .unwrap();
        assert_eq!(mode(&bgp), None, "dropping the group opinion clears it");
    }

    /// A member that joins the group *after* the opinion was recorded
    /// still gets it. This is the listen-range case the knob exists for:
    /// a dynamic peer is materialized on accept, long after the group was
    /// configured, so inheritance cannot depend on config ordering.
    #[tokio::test]
    async fn group_add_path_applies_to_a_later_joining_member() {
        use super::super::neighbor_group::config_neighbor_group_afi_safi_add_path;
        use bgp_packet::AddPathSendReceive;

        let mut bgp = fresh_bgp();
        config_neighbor_group_remote_as(&mut bgp, arg_words(&["G", "65000"]), ConfigOp::Set)
            .unwrap();
        config_neighbor_group_afi_safi_enabled(
            &mut bgp,
            arg_words(&["G", "ipv4", "true"]),
            ConfigOp::Set,
        )
        .unwrap();
        config_neighbor_group_afi_safi_add_path(
            &mut bgp,
            arg_words(&["G", "ipv4", "send"]),
            ConfigOp::Set,
        )
        .unwrap();

        // Peer arrives only now, and binds to the group afterwards.
        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        config_peer_neighbor_group(&mut bgp, arg_words(&["10.0.0.1", "G"]), ConfigOp::Set).unwrap();

        assert_eq!(
            bgp.peers
                .get(&peer_addr())
                .unwrap()
                .config
                .addpath
                .get(&v4())
                .map(|v| v.send_receive),
            Some(AddPathSendReceive::Send),
            "a peer binding to the group later must still inherit add-path"
        );
    }

    // ---- the nine additional inheritable whole-session knobs --------
    //
    // One focused test per knob. Bounce-family knobs (port,
    // ebgp-multihop, disable-connected-check) mirror the ttl-security
    // exemplar: value propagates, a live member bounces, explicit wins
    // and falls back. Write-only knobs (passive, allowas-in,
    // as-override, remove-private-as, enforce-first-as,
    // route-reflector) additionally assert the sweep never bounces.

    use super::super::neighbor_group::{
        config_neighbor_group_allowas_in, config_neighbor_group_allowas_in_count,
        config_neighbor_group_allowas_in_origin, config_neighbor_group_as_override,
        config_neighbor_group_disable_connected_check, config_neighbor_group_ebgp_multihop,
        config_neighbor_group_enforce_first_as, config_neighbor_group_otc_local_role,
        config_neighbor_group_otc_local_role_strict, config_neighbor_group_passive,
        config_neighbor_group_port, config_neighbor_group_remove_private_as,
        config_neighbor_group_remove_private_as_all,
        config_neighbor_group_remove_private_as_replace_as,
        config_neighbor_group_route_reflector_client, config_neighbor_group_route_server_client,
        config_neighbor_group_rpki_accept_state_community,
        config_neighbor_group_rpki_send_state_community,
    };

    /// Attach `10.0.0.1` to group `G` (which has a remote-as so the
    /// member can start), draining the setup events. Returns a `Bgp`
    /// with the member parked Idle.
    fn bgp_with_member() -> Bgp {
        let mut bgp = fresh_bgp();
        config_neighbor_group_remote_as(&mut bgp, arg_words(&["G", "65000"]), ConfigOp::Set)
            .unwrap();
        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        config_peer_neighbor_group(&mut bgp, arg_words(&["10.0.0.1", "G"]), ConfigOp::Set).unwrap();
        let _ = drain_stop_events(&mut bgp);
        bgp
    }

    fn member(bgp: &Bgp) -> &Peer {
        bgp.peers.get(&peer_addr()).expect("peer exists")
    }

    /// Group `port` flows to an Idle member without a bounce, bounces a
    /// live member, and the explicit per-neighbor value wins and falls
    /// back to the group on explicit-delete.
    #[tokio::test]
    async fn group_port_propagates_explicit_wins_and_bounces_live() {
        use crate::bgp::peer::State;
        let mut bgp = bgp_with_member();

        // Idle member: value lands, no bounce.
        config_neighbor_group_port(&mut bgp, arg_words(&["G", "1790"]), ConfigOp::Set).unwrap();
        assert_eq!(member(&bgp).config.transport.port, Some(1790));
        assert!(
            drain_stop_events(&mut bgp).is_empty(),
            "an Idle member must not be bounced",
        );

        // Explicit per-neighbor value wins over the group's.
        config_peer_port(&mut bgp, arg_words(&["10.0.0.1", "1791"]), ConfigOp::Set).unwrap();
        assert_eq!(member(&bgp).config.transport.port, Some(1791));
        let _ = drain_stop_events(&mut bgp);

        // Live member: a group flip bounces it (only matters once the
        // explicit value is gone, so delete it first).
        config_peer_port(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Delete).unwrap();
        assert_eq!(
            member(&bgp).config.transport.port,
            Some(1790),
            "explicit delete falls back to the group opinion",
        );
        let _ = drain_stop_events(&mut bgp);

        bgp.peers.get_mut(&peer_addr()).unwrap().state = State::Established;
        config_neighbor_group_port(&mut bgp, arg_words(&["G"]), ConfigOp::Delete).unwrap();
        assert_eq!(
            member(&bgp).config.transport.port,
            None,
            "group delete clears"
        );
        assert_eq!(
            drain_stop_events(&mut bgp).len(),
            1,
            "a live member must bounce to re-dial on the new port",
        );
    }

    /// Group `ebgp-multihop` propagates with explicit-wins / fallback
    /// and bounces a live member.
    #[tokio::test]
    async fn group_ebgp_multihop_propagates_explicit_wins_and_bounces_live() {
        use crate::bgp::peer::State;
        let mut bgp = bgp_with_member();

        config_neighbor_group_ebgp_multihop(&mut bgp, arg_words(&["G", "5"]), ConfigOp::Set)
            .unwrap();
        assert_eq!(member(&bgp).config.transport.ebgp_multihop, Some(5));
        assert!(
            drain_stop_events(&mut bgp).is_empty(),
            "an Idle member must not be bounced",
        );

        config_ebgp_multihop(&mut bgp, arg_words(&["10.0.0.1", "10"]), ConfigOp::Set).unwrap();
        assert_eq!(member(&bgp).config.transport.ebgp_multihop, Some(10));
        let _ = drain_stop_events(&mut bgp);

        config_ebgp_multihop(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Delete).unwrap();
        assert_eq!(
            member(&bgp).config.transport.ebgp_multihop,
            Some(5),
            "explicit delete falls back to the group opinion",
        );
        let _ = drain_stop_events(&mut bgp);

        bgp.peers.get_mut(&peer_addr()).unwrap().state = State::Established;
        config_neighbor_group_ebgp_multihop(&mut bgp, arg_words(&["G"]), ConfigOp::Delete).unwrap();
        assert_eq!(member(&bgp).config.transport.ebgp_multihop, None);
        assert_eq!(
            drain_stop_events(&mut bgp).len(),
            1,
            "a live member must bounce to apply the new TTL",
        );
    }

    /// Group `disable-connected-check` (a presence flag)
    /// propagates with explicit-wins / fallback and bounces a live
    /// member.
    #[tokio::test]
    async fn group_disable_connected_check_propagates_and_bounces_live() {
        use crate::bgp::peer::State;
        let mut bgp = bgp_with_member();

        config_neighbor_group_disable_connected_check(&mut bgp, arg_words(&["G"]), ConfigOp::Set)
            .unwrap();
        assert!(member(&bgp).config.transport.disable_connected_check);
        assert!(
            drain_stop_events(&mut bgp).is_empty(),
            "an Idle member must not be bounced",
        );

        // Live member: dropping the group opinion bounces it.
        bgp.peers.get_mut(&peer_addr()).unwrap().state = State::Established;
        config_neighbor_group_disable_connected_check(
            &mut bgp,
            arg_words(&["G"]),
            ConfigOp::Delete,
        )
        .unwrap();
        assert!(
            !member(&bgp).config.transport.disable_connected_check,
            "group delete clears"
        );
        assert_eq!(
            drain_stop_events(&mut bgp).len(),
            1,
            "a live member must bounce when the check is re-enabled",
        );
    }

    /// Group `passive` flows to the member, the explicit per-neighbor
    /// value wins and falls back, and the sweep never bounces.
    #[tokio::test]
    async fn group_passive_propagates_explicit_wins_no_bounce() {
        use crate::bgp::peer::State;
        let mut bgp = bgp_with_member();
        bgp.peers.get_mut(&peer_addr()).unwrap().state = State::Established;

        config_neighbor_group_passive(&mut bgp, arg_words(&["G", "true"]), ConfigOp::Set).unwrap();
        assert!(
            member(&bgp).config.transport.passive,
            "group opinion must apply"
        );

        // Explicit per-neighbor false outranks the group's true.
        config_transport_passive(&mut bgp, arg_words(&["10.0.0.1", "false"]), ConfigOp::Set)
            .unwrap();
        assert!(
            !member(&bgp).config.transport.passive,
            "explicit statement must win"
        );

        // Removing the explicit statement falls back to the group.
        config_transport_passive(
            &mut bgp,
            arg_words(&["10.0.0.1", "false"]),
            ConfigOp::Delete,
        )
        .unwrap();
        assert!(
            member(&bgp).config.transport.passive,
            "fallback to group opinion"
        );

        // Dropping the group opinion clears it.
        config_neighbor_group_passive(&mut bgp, arg_words(&["G"]), ConfigOp::Delete).unwrap();
        assert!(
            !member(&bgp).config.transport.passive,
            "group delete clears"
        );

        assert!(
            drain_stop_events(&mut bgp).is_empty(),
            "passive changes must never bounce the session",
        );
    }

    /// Group `allowas-in` (bare + count + origin) propagates with
    /// explicit-wins / fallback and never bounces.
    #[tokio::test]
    async fn group_allowas_in_propagates_explicit_wins_no_bounce() {
        use crate::bgp::peer::AllowAsIn;
        use crate::bgp::peer::State;
        let mut bgp = bgp_with_member();
        bgp.peers.get_mut(&peer_addr()).unwrap().state = State::Established;

        // Bare form → default count.
        config_neighbor_group_allowas_in(&mut bgp, arg_words(&["G"]), ConfigOp::Set).unwrap();
        assert_eq!(member(&bgp).config.allowas_in, Some(AllowAsIn::Count(3)));

        // Group count then origin (order-independent cooperative leaves).
        config_neighbor_group_allowas_in_count(&mut bgp, arg_words(&["G", "7"]), ConfigOp::Set)
            .unwrap();
        assert_eq!(member(&bgp).config.allowas_in, Some(AllowAsIn::Count(7)));
        config_neighbor_group_allowas_in_origin(&mut bgp, arg_words(&["G"]), ConfigOp::Set)
            .unwrap();
        assert_eq!(member(&bgp).config.allowas_in, Some(AllowAsIn::Origin));

        // Explicit per-neighbor count wins over the group's origin.
        config_allowas_in_count(&mut bgp, arg_words(&["10.0.0.1", "5"]), ConfigOp::Set).unwrap();
        assert_eq!(member(&bgp).config.allowas_in, Some(AllowAsIn::Count(5)));

        // Removing the whole explicit container falls back to the group.
        config_allowas_in(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Delete).unwrap();
        assert_eq!(
            member(&bgp).config.allowas_in,
            Some(AllowAsIn::Origin),
            "fallback to group opinion",
        );

        // Dropping the group container clears it.
        config_neighbor_group_allowas_in(&mut bgp, arg_words(&["G"]), ConfigOp::Delete).unwrap();
        assert_eq!(member(&bgp).config.allowas_in, None, "group delete clears");

        assert!(
            drain_stop_events(&mut bgp).is_empty(),
            "allowas-in changes must never bounce the session",
        );
    }

    /// Group `rpki accept-state-community` propagates with explicit-wins
    /// / fallback and never bounces; each change of the resolved value on
    /// an established neighbor with the Route Refresh capability asks it
    /// for its routes again, once per family it has, and a statement that
    /// changes nothing asks nothing. Without the capability nothing is
    /// asked.
    #[tokio::test]
    async fn group_rpki_accept_state_community_propagates_and_asks_again() {
        use crate::bgp::peer::State;
        use bgp_packet::{AfiSafi, BgpType, CapMultiProtocol, CapRefresh};
        let mut bgp = bgp_with_member();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        {
            let peer = bgp.peers.get_mut(&peer_addr()).unwrap();
            peer.state = State::Established;
            peer.packet_tx = Some(tx);
            peer.cap_recv.refresh = Some(CapRefresh::default());
            for (afi, safi) in [(Afi::Ip, Safi::Unicast), (Afi::Ip6, Safi::Unicast)] {
                peer.cap_recv
                    .mp
                    .insert(AfiSafi::new(afi, safi), CapMultiProtocol::new(&afi, &safi));
            }
        }
        let asked = |bgp: &Bgp| member(bgp).counter[BgpType::RouteRefresh as usize].sent;

        config_neighbor_group_rpki_accept_state_community(
            &mut bgp,
            arg_words(&["G"]),
            ConfigOp::Set,
        )
        .unwrap();
        assert!(
            member(&bgp).config.rpki_accept_state_community,
            "group opinion applies"
        );
        assert_eq!(asked(&bgp), 2, "asked again, IPv4 and IPv6");

        config_rpki_accept_state_community(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set)
            .unwrap();
        config_neighbor_group_rpki_accept_state_community(
            &mut bgp,
            arg_words(&["G"]),
            ConfigOp::Delete,
        )
        .unwrap();
        assert!(
            member(&bgp).config.rpki_accept_state_community,
            "explicit statement survives the group delete",
        );
        assert_eq!(asked(&bgp), 2, "nothing changed, nothing asked");

        config_rpki_accept_state_community(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Delete)
            .unwrap();
        assert!(
            !member(&bgp).config.rpki_accept_state_community,
            "dropping both clears it"
        );
        assert_eq!(asked(&bgp), 4);
        let mut sent = 0;
        while rx.try_recv().is_ok() {
            sent += 1;
        }
        assert_eq!(sent, 4, "each one went to the socket");

        bgp.peers.get_mut(&peer_addr()).unwrap().cap_recv.refresh = None;
        config_rpki_accept_state_community(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set)
            .unwrap();
        assert!(member(&bgp).config.rpki_accept_state_community);
        assert_eq!(asked(&bgp), 4, "no capability, nothing asked");

        {
            let peer = bgp.peers.get_mut(&peer_addr()).unwrap();
            peer.cap_recv.refresh = Some(CapRefresh::default());
            peer.state = State::Idle;
        }
        config_rpki_accept_state_community(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Delete)
            .unwrap();
        assert!(!member(&bgp).config.rpki_accept_state_community);
        assert_eq!(asked(&bgp), 4, "no session, nothing asked");

        assert!(
            drain_stop_events(&mut bgp).is_empty(),
            "rpki accept-state-community never bounces the session",
        );
    }

    /// Group `rpki send-state-community` propagates with explicit-wins /
    /// fallback and never bounces; a neighbor bound to the group takes it.
    #[tokio::test]
    async fn group_rpki_send_state_community_propagates() {
        let mut bgp = bgp_with_member();
        config_neighbor_group_rpki_send_state_community(&mut bgp, arg_words(&["G"]), ConfigOp::Set)
            .unwrap();
        assert!(
            member(&bgp).config.rpki_send_state_community,
            "group opinion applies"
        );
        config_rpki_send_state_community(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set)
            .unwrap();
        config_rpki_send_state_community(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Delete)
            .unwrap();
        assert!(
            member(&bgp).config.rpki_send_state_community,
            "its own statement deleted: the group's again",
        );
        config_rpki_send_state_community(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set)
            .unwrap();
        config_neighbor_group_rpki_send_state_community(
            &mut bgp,
            arg_words(&["G"]),
            ConfigOp::Delete,
        )
        .unwrap();
        assert!(
            member(&bgp).config.rpki_send_state_community,
            "explicit survives"
        );
        config_rpki_send_state_community(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Delete)
            .unwrap();
        assert!(
            !member(&bgp).config.rpki_send_state_community,
            "dropping both clears it"
        );
        assert!(drain_stop_events(&mut bgp).is_empty(), "never bounces");

        config_neighbor_group_rpki_send_state_community(&mut bgp, arg_words(&["G"]), ConfigOp::Set)
            .unwrap();
        config_peer_neighbor_group(&mut bgp, arg_words(&["10.0.0.1", "G"]), ConfigOp::Delete)
            .unwrap();
        assert!(
            !member(&bgp).config.rpki_send_state_community,
            "unbound: none"
        );
        config_peer_neighbor_group(&mut bgp, arg_words(&["10.0.0.1", "G"]), ConfigOp::Set).unwrap();
        assert!(
            member(&bgp).config.rpki_send_state_community,
            "bound: the group's"
        );
    }

    /// A neighbor bound to a group that already has `rpki
    /// accept-state-community` takes it, and loses it when unbound.
    #[tokio::test]
    async fn binding_to_a_group_brings_rpki_accept_state_community() {
        let mut bgp = fresh_bgp();
        config_neighbor_group_remote_as(&mut bgp, arg_words(&["G", "65000"]), ConfigOp::Set)
            .unwrap();
        config_neighbor_group_rpki_accept_state_community(
            &mut bgp,
            arg_words(&["G"]),
            ConfigOp::Set,
        )
        .unwrap();
        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        assert!(!member(&bgp).config.rpki_accept_state_community);
        config_peer_neighbor_group(&mut bgp, arg_words(&["10.0.0.1", "G"]), ConfigOp::Set).unwrap();
        assert!(
            member(&bgp).config.rpki_accept_state_community,
            "bound: the group's"
        );
        config_rpki_accept_state_community(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set)
            .unwrap();
        config_rpki_accept_state_community(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Delete)
            .unwrap();
        assert!(
            member(&bgp).config.rpki_accept_state_community,
            "its own statement deleted: the group's again",
        );
        config_peer_neighbor_group(&mut bgp, arg_words(&["10.0.0.1", "G"]), ConfigOp::Delete)
            .unwrap();
        assert!(
            !member(&bgp).config.rpki_accept_state_community,
            "unbound: none"
        );
    }

    /// Group `as-override` (presence) propagates with explicit-wins /
    /// fallback and never bounces.
    #[tokio::test]
    async fn group_as_override_propagates_explicit_wins_no_bounce() {
        use crate::bgp::peer::State;
        let mut bgp = bgp_with_member();
        bgp.peers.get_mut(&peer_addr()).unwrap().state = State::Established;

        config_neighbor_group_as_override(&mut bgp, arg_words(&["G"]), ConfigOp::Set).unwrap();
        assert!(member(&bgp).config.as_override, "group opinion must apply");

        // Presence knob: explicit can only assert "on", so explicit-wins
        // is exercised via the fallback path like the ttl-security
        // exemplar — an explicit statement keeps the value through a
        // group delete, then dropping the explicit one finally clears it.
        config_as_override(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        config_neighbor_group_as_override(&mut bgp, arg_words(&["G"]), ConfigOp::Delete).unwrap();
        assert!(
            member(&bgp).config.as_override,
            "explicit statement survives the group delete",
        );
        config_as_override(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Delete).unwrap();
        assert!(!member(&bgp).config.as_override, "dropping both clears it");

        assert!(
            drain_stop_events(&mut bgp).is_empty(),
            "as-override changes must never bounce the session",
        );
    }

    /// Group `remove-private-as` (bare + all + replace-as) propagates
    /// with explicit-wins / fallback and never bounces.
    #[tokio::test]
    async fn group_remove_private_as_propagates_explicit_wins_no_bounce() {
        use crate::bgp::peer::State;
        let mut bgp = bgp_with_member();
        bgp.peers.get_mut(&peer_addr()).unwrap().state = State::Established;

        config_neighbor_group_remove_private_as(&mut bgp, arg_words(&["G"]), ConfigOp::Set)
            .unwrap();
        let rpa = member(&bgp)
            .config
            .remove_private_as
            .expect("group opinion applies");
        assert!(!rpa.all && !rpa.replace_as, "bare form: both modifiers off");

        config_neighbor_group_remove_private_as_all(&mut bgp, arg_words(&["G"]), ConfigOp::Set)
            .unwrap();
        config_neighbor_group_remove_private_as_replace_as(
            &mut bgp,
            arg_words(&["G"]),
            ConfigOp::Set,
        )
        .unwrap();
        let rpa = member(&bgp)
            .config
            .remove_private_as
            .expect("group opinion applies");
        assert!(rpa.all && rpa.replace_as, "both modifiers on");

        // Explicit per-neighbor bare form (both off) wins over the
        // group's all+replace-as.
        config_remove_private_as(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        let rpa = member(&bgp)
            .config
            .remove_private_as
            .expect("explicit applies");
        assert!(!rpa.all && !rpa.replace_as, "explicit statement must win");

        // Removing the explicit container falls back to the group.
        config_remove_private_as(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Delete).unwrap();
        let rpa = member(&bgp)
            .config
            .remove_private_as
            .expect("fallback to group");
        assert!(rpa.all && rpa.replace_as, "fallback to group opinion");

        // Dropping the group container clears it.
        config_neighbor_group_remove_private_as(&mut bgp, arg_words(&["G"]), ConfigOp::Delete)
            .unwrap();
        assert_eq!(
            member(&bgp).config.remove_private_as,
            None,
            "group delete clears"
        );

        assert!(
            drain_stop_events(&mut bgp).is_empty(),
            "remove-private-as changes must never bounce the session",
        );
    }

    /// Group `enforce-first-as` (presence) propagates and never
    /// bounces.
    #[tokio::test]
    async fn group_enforce_first_as_propagates_no_bounce() {
        use crate::bgp::peer::State;
        let mut bgp = bgp_with_member();
        bgp.peers.get_mut(&peer_addr()).unwrap().state = State::Established;

        config_neighbor_group_enforce_first_as(&mut bgp, arg_words(&["G"]), ConfigOp::Set).unwrap();
        assert!(
            member(&bgp).config.enforce_first_as,
            "group opinion must apply"
        );

        // Presence knob: explicit-wins via the fallback path (see
        // as-override test).
        config_enforce_first_as(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        config_neighbor_group_enforce_first_as(&mut bgp, arg_words(&["G"]), ConfigOp::Delete)
            .unwrap();
        assert!(
            member(&bgp).config.enforce_first_as,
            "explicit statement survives the group delete",
        );
        config_enforce_first_as(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Delete).unwrap();
        assert!(
            !member(&bgp).config.enforce_first_as,
            "dropping both clears it"
        );

        assert!(
            drain_stop_events(&mut bgp).is_empty(),
            "enforce-first-as changes must never bounce the session",
        );
    }

    /// Group `route-server-client` propagates, bounces a live member (its
    /// advertised routes change shape), and the explicit statement wins.
    #[tokio::test]
    async fn group_route_server_client_propagates_explicit_wins_and_bounces_live() {
        use crate::bgp::peer::State;
        let mut bgp = bgp_with_member();
        bgp.peers.get_mut(&peer_addr()).unwrap().state = State::Established;

        config_neighbor_group_route_server_client(&mut bgp, arg_words(&["G"]), ConfigOp::Set)
            .unwrap();
        assert!(
            member(&bgp).config.route_server_client,
            "group opinion must apply"
        );
        assert_eq!(
            drain_stop_events(&mut bgp).len(),
            1,
            "a live member is bounced"
        );

        config_route_server_client(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        config_neighbor_group_route_server_client(&mut bgp, arg_words(&["G"]), ConfigOp::Delete)
            .unwrap();
        assert!(
            member(&bgp).config.route_server_client,
            "explicit statement survives the group delete",
        );
        let _ = drain_stop_events(&mut bgp);
        config_route_server_client(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Delete).unwrap();
        assert!(
            !member(&bgp).config.route_server_client,
            "dropping both clears it"
        );
    }

    /// Group `otc-local-role` propagates, bounces a live member (the
    /// role rides the OPEN), and the explicit per-neighbor role wins.
    #[tokio::test]
    async fn group_otc_local_role_propagates_explicit_wins_and_bounces_live() {
        use crate::bgp::peer::{OtcLocalRole, State};
        use bgp_packet::BgpRole;
        let mut bgp = bgp_with_member();
        bgp.peers.get_mut(&peer_addr()).unwrap().state = State::Established;

        config_neighbor_group_otc_local_role(
            &mut bgp,
            arg_words(&["G", "customer"]),
            ConfigOp::Set,
        )
        .unwrap();
        assert_eq!(
            member(&bgp).config.otc_local_role,
            Some(OtcLocalRole {
                role: BgpRole::Customer,
                strict: false
            }),
            "group opinion must apply"
        );
        assert_eq!(
            drain_stop_events(&mut bgp).len(),
            1,
            "a changed role bounces a live member"
        );

        // Strict via the group, no role change on the member beyond mode.
        config_neighbor_group_otc_local_role_strict(
            &mut bgp,
            arg_words(&["G", "customer"]),
            ConfigOp::Set,
        )
        .unwrap();
        assert_eq!(
            member(&bgp).config.otc_local_role.map(|r| r.strict),
            Some(true)
        );

        // Explicit wins over the group and survives the group delete.
        config_otc_local_role(
            &mut bgp,
            arg_words(&["10.0.0.1", "provider"]),
            ConfigOp::Set,
        )
        .unwrap();
        assert_eq!(
            member(&bgp).config.otc_local_role.map(|r| r.role),
            Some(BgpRole::Provider)
        );
        config_neighbor_group_otc_local_role(&mut bgp, arg_words(&["G"]), ConfigOp::Delete)
            .unwrap();
        assert_eq!(
            member(&bgp).config.otc_local_role.map(|r| r.role),
            Some(BgpRole::Provider),
            "explicit statement survives the group delete",
        );
        config_otc_local_role(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Delete).unwrap();
        assert_eq!(member(&bgp).config.otc_local_role, None);

        // Re-applying an unchanged value never bounces.
        let _ = drain_stop_events(&mut bgp);
        config_neighbor_group_otc_local_role(&mut bgp, arg_words(&["G"]), ConfigOp::Delete)
            .unwrap();
        assert!(drain_stop_events(&mut bgp).is_empty());
    }

    /// Group `route-reflector client` flows to the member's
    /// `reflector_client` (a `Peer` field), explicit wins / falls back,
    /// and the sweep never bounces.
    #[tokio::test]
    async fn group_route_reflector_client_propagates_explicit_wins_and_bounces_live() {
        use crate::bgp::peer::State;
        let mut bgp = bgp_with_member();
        bgp.peers.get_mut(&peer_addr()).unwrap().state = State::Established;
        let ident = member(&bgp).ident;
        let _ = drain_stop_events(&mut bgp);

        // Every effective role change on the live member bounces it once:
        // the paths learned from it carry the old `from_client`, and what
        // it is sent changes — a relearn/resync is the one motion that
        // fixes both (FRR resets on this knob as well).
        config_neighbor_group_route_reflector_client(
            &mut bgp,
            arg_words(&["G", "true"]),
            ConfigOp::Set,
        )
        .unwrap();
        assert!(member(&bgp).reflector_client, "group opinion must apply");
        assert_eq!(
            drain_stop_events(&mut bgp),
            vec![ident],
            "role changed: bounce"
        );

        // Explicit per-neighbor false outranks the group's true.
        config_route_reflector(&mut bgp, arg_words(&["10.0.0.1", "false"]), ConfigOp::Set).unwrap();
        assert!(
            !member(&bgp).reflector_client,
            "explicit statement must win"
        );
        assert_eq!(
            drain_stop_events(&mut bgp),
            vec![ident],
            "role changed: bounce"
        );

        // Re-stating the same explicit value changes nothing: no bounce.
        config_route_reflector(&mut bgp, arg_words(&["10.0.0.1", "false"]), ConfigOp::Set).unwrap();
        assert!(
            drain_stop_events(&mut bgp).is_empty(),
            "an unchanged role must not bounce"
        );

        // Removing the explicit statement falls back to the group.
        config_route_reflector(
            &mut bgp,
            arg_words(&["10.0.0.1", "false"]),
            ConfigOp::Delete,
        )
        .unwrap();
        assert!(member(&bgp).reflector_client, "fallback to group opinion");
        assert_eq!(
            drain_stop_events(&mut bgp),
            vec![ident],
            "role changed: bounce"
        );

        // Dropping the group opinion clears it.
        config_neighbor_group_route_reflector_client(&mut bgp, arg_words(&["G"]), ConfigOp::Delete)
            .unwrap();
        assert!(!member(&bgp).reflector_client, "group delete clears");
        assert_eq!(
            drain_stop_events(&mut bgp),
            vec![ident],
            "role changed: bounce"
        );
    }

    // ---- side-effectful knobs: tcp-mss / password / update-source /
    // ---- policy refs ---------------------------------------------

    /// Group tcp-mss flows to a member without a bounce; explicit
    /// wins; explicit-delete falls back to the group clamp.
    #[tokio::test]
    async fn group_tcp_mss_propagates_with_explicit_priority() {
        use super::super::neighbor_group::config_neighbor_group_tcp_mss;
        let mut bgp = fresh_bgp();
        config_neighbor_group_remote_as(&mut bgp, arg_words(&["G", "65000"]), ConfigOp::Set)
            .unwrap();
        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        config_peer_neighbor_group(&mut bgp, arg_words(&["10.0.0.1", "G"]), ConfigOp::Set).unwrap();
        let _ = drain_stop_events(&mut bgp);

        let mss = |bgp: &Bgp| {
            bgp.peers
                .get(&peer_addr())
                .unwrap()
                .config
                .transport
                .tcp_mss
        };

        config_neighbor_group_tcp_mss(&mut bgp, arg_words(&["G", "1300"]), ConfigOp::Set).unwrap();
        assert_eq!(mss(&bgp), Some(1300), "group clamp must apply");

        config_tcp_mss(&mut bgp, arg_words(&["10.0.0.1", "1200"]), ConfigOp::Set).unwrap();
        assert_eq!(mss(&bgp), Some(1200), "explicit statement must win");

        config_tcp_mss(&mut bgp, arg_words(&["10.0.0.1", "1200"]), ConfigOp::Delete).unwrap();
        assert_eq!(mss(&bgp), Some(1300), "fallback to group clamp");

        config_neighbor_group_tcp_mss(&mut bgp, arg_words(&["G", "1300"]), ConfigOp::Delete)
            .unwrap();
        assert_eq!(mss(&bgp), None, "group delete clears");
        assert!(
            drain_stop_events(&mut bgp).is_empty(),
            "tcp-mss changes must never bounce the session",
        );
    }

    /// Group MD5 password flows to a member; explicit wins; fallback
    /// on explicit-delete; never bounces.
    #[tokio::test]
    async fn group_password_propagates_with_explicit_priority() {
        use super::super::neighbor_group::config_neighbor_group_password;
        let mut bgp = fresh_bgp();
        config_neighbor_group_remote_as(&mut bgp, arg_words(&["G", "65000"]), ConfigOp::Set)
            .unwrap();
        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        config_peer_neighbor_group(&mut bgp, arg_words(&["10.0.0.1", "G"]), ConfigOp::Set).unwrap();
        let _ = drain_stop_events(&mut bgp);

        let pw = |bgp: &Bgp| {
            bgp.peers
                .get(&peer_addr())
                .unwrap()
                .config
                .transport
                .md5_password
                .clone()
        };

        config_neighbor_group_password(&mut bgp, arg_words(&["G", "groupsecret"]), ConfigOp::Set)
            .unwrap();
        assert_eq!(pw(&bgp).as_deref(), Some("groupsecret"));

        config_peer_tcp_md5_password(
            &mut bgp,
            arg_words(&["10.0.0.1", "mysecret"]),
            ConfigOp::Set,
        )
        .unwrap();
        assert_eq!(pw(&bgp).as_deref(), Some("mysecret"), "explicit wins");

        config_peer_tcp_md5_password(
            &mut bgp,
            arg_words(&["10.0.0.1", "mysecret"]),
            ConfigOp::Delete,
        )
        .unwrap();
        assert_eq!(
            pw(&bgp).as_deref(),
            Some("groupsecret"),
            "fallback to group password",
        );

        config_neighbor_group_password(
            &mut bgp,
            arg_words(&["G", "groupsecret"]),
            ConfigOp::Delete,
        )
        .unwrap();
        assert_eq!(pw(&bgp), None, "group delete clears");
        assert!(
            drain_stop_events(&mut bgp).is_empty(),
            "password changes must never bounce the session",
        );
    }

    /// A group update-source applies only to members whose address
    /// family matches the source — a v4 source lands on the v4 member
    /// and is skipped (with a warning) on the v6 member.
    #[tokio::test]
    async fn group_update_source_respects_address_family() {
        use super::super::neighbor_group::config_neighbor_group_update_source;
        let mut bgp = fresh_bgp();
        config_neighbor_group_remote_as(&mut bgp, arg_words(&["G", "65000"]), ConfigOp::Set)
            .unwrap();
        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        config_peer_neighbor_group(&mut bgp, arg_words(&["10.0.0.1", "G"]), ConfigOp::Set).unwrap();
        config_peer(&mut bgp, arg_words(&["2001:db8::2"]), ConfigOp::Set).unwrap();
        config_peer_neighbor_group(&mut bgp, arg_words(&["2001:db8::2", "G"]), ConfigOp::Set)
            .unwrap();
        let _ = drain_stop_events(&mut bgp);

        config_neighbor_group_update_source(
            &mut bgp,
            arg_words(&["G", "192.0.2.10"]),
            ConfigOp::Set,
        )
        .unwrap();

        let src = |bgp: &Bgp, addr: &str| {
            bgp.peers
                .get(&addr.parse().unwrap())
                .unwrap()
                .config
                .transport
                .update_source
        };
        assert_eq!(
            src(&bgp, "10.0.0.1"),
            Some("192.0.2.10".parse().unwrap()),
            "v4 member adopts the v4 source",
        );
        assert_eq!(
            src(&bgp, "2001:db8::2"),
            None,
            "v6 member must skip the mismatched-family source",
        );
    }

    /// A group address that is not of a member's family gives that
    /// member no source — not the one an earlier statement gave it,
    /// which the configuration no longer says.
    #[tokio::test]
    async fn group_update_source_of_the_other_family_leaves_no_source() {
        use super::super::neighbor_group::config_neighbor_group_update_source;
        let mut bgp = fresh_bgp();
        config_neighbor_group_remote_as(&mut bgp, arg_words(&["G", "65000"]), ConfigOp::Set)
            .unwrap();
        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        config_peer_neighbor_group(&mut bgp, arg_words(&["10.0.0.1", "G"]), ConfigOp::Set).unwrap();

        config_neighbor_group_update_source(
            &mut bgp,
            arg_words(&["G", "192.0.2.10"]),
            ConfigOp::Set,
        )
        .unwrap();
        assert_eq!(
            source_of(&bgp, "10.0.0.1"),
            (Some("192.0.2.10".parse().unwrap()), None)
        );

        config_neighbor_group_update_source(
            &mut bgp,
            arg_words(&["G", "2001:db8::10"]),
            ConfigOp::Set,
        )
        .unwrap();
        assert_eq!(
            source_of(&bgp, "10.0.0.1"),
            (None, None),
            "the v4 source went with the statement that gave it",
        );
    }

    // ---- `update-source <interface>` -------------------------------------

    /// (effective address, interface) of a neighbor's source.
    fn source_of(bgp: &Bgp, addr: &str) -> (Option<IpAddr>, Option<String>) {
        let transport = &bgp
            .peers
            .get(&addr.parse().unwrap())
            .unwrap()
            .config
            .transport;
        (transport.update_source, transport.update_source_if.clone())
    }

    fn pending(bgp: &Bgp, addr: &str) -> bool {
        bgp.peers
            .get(&addr.parse().unwrap())
            .unwrap()
            .update_source_pending()
    }

    /// The source follows the interface: nothing while the interface or
    /// its address is missing, the address when it is there, and again
    /// nothing when it goes. An interface of the same name that comes
    /// back gives its new address.
    #[tokio::test]
    async fn update_source_interface_follows_the_interface() {
        use crate::rib::api::RibRx;
        let mut bgp = fresh_bgp();
        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        config_remote_as(&mut bgp, arg_words(&["10.0.0.1", "65001"]), ConfigOp::Set).unwrap();

        // Written before the interface is known (config replay at
        // startup races the link dump).
        config_transport_local_address(
            &mut bgp,
            arg_words(&["10.0.0.1", "Loopback0"]),
            ConfigOp::Set,
        )
        .unwrap();
        let named = |source| (source, Some("Loopback0".to_string()));
        assert_eq!(source_of(&bgp, "10.0.0.1"), named(None));
        assert!(pending(&bgp, "10.0.0.1"));

        // The interface, still without an address.
        bgp.process_rib_msg(RibRx::LinkAdd(named_link(7, "Loopback0")));
        assert_eq!(source_of(&bgp, "10.0.0.1"), named(None));

        // An address of the other family does not serve.
        bgp.process_rib_msg(RibRx::AddrAdd(link_addr_on("2001:db8::32/128", 7)));
        assert!(pending(&bgp, "10.0.0.1"));

        // Nor does another interface's.
        bgp.process_rib_msg(RibRx::LinkAdd(named_link(8, "Ethernet0")));
        bgp.process_rib_msg(RibRx::AddrAdd(link_addr_on("10.0.0.2/24", 8)));
        assert!(pending(&bgp, "10.0.0.1"));

        bgp.process_rib_msg(RibRx::AddrAdd(link_addr_on("10.1.0.32/32", 7)));
        assert_eq!(
            source_of(&bgp, "10.0.0.1"),
            named(Some("10.1.0.32".parse().unwrap()))
        );
        assert!(!pending(&bgp, "10.0.0.1"));

        // The loopback is renumbered.
        bgp.process_rib_msg(RibRx::AddrDel(link_addr_on("10.1.0.32/32", 7)));
        assert!(pending(&bgp, "10.0.0.1"));
        bgp.process_rib_msg(RibRx::AddrAdd(link_addr_on("10.1.0.33/32", 7)));
        assert_eq!(
            source_of(&bgp, "10.0.0.1"),
            named(Some("10.1.0.33".parse().unwrap()))
        );

        // The interface is deleted. Another link that takes its ifindex
        // is not Loopback0, though the name is still remembered with
        // that ifindex (`Bgp::live_link_index`).
        bgp.process_rib_msg(RibRx::LinkDel(7));
        assert!(pending(&bgp, "10.0.0.1"));
        bgp.process_rib_msg(RibRx::LinkAdd(named_link(7, "Ethernet4")));
        bgp.process_rib_msg(RibRx::AddrAdd(link_addr_on("10.9.9.9/24", 7)));
        assert_eq!(
            source_of(&bgp, "10.0.0.1"),
            named(None),
            "Ethernet4's address is not Loopback0's",
        );

        // Loopback0 comes back under a new ifindex.
        bgp.process_rib_msg(RibRx::LinkAdd(named_link(9, "Loopback0")));
        assert!(pending(&bgp, "10.0.0.1"));
        bgp.process_rib_msg(RibRx::AddrAdd(link_addr_on("10.1.0.34/32", 9)));
        assert_eq!(
            source_of(&bgp, "10.0.0.1"),
            named(Some("10.1.0.34".parse().unwrap()))
        );

        // An address in place of the name, and no statement at all.
        config_transport_local_address(
            &mut bgp,
            arg_words(&["10.0.0.1", "192.0.2.1"]),
            ConfigOp::Set,
        )
        .unwrap();
        assert_eq!(
            source_of(&bgp, "10.0.0.1"),
            (Some("192.0.2.1".parse().unwrap()), None)
        );
        config_transport_local_address(
            &mut bgp,
            arg_words(&["10.0.0.1", "192.0.2.1"]),
            ConfigOp::Delete,
        )
        .unwrap();
        assert_eq!(source_of(&bgp, "10.0.0.1"), (None, None));
        assert!(!pending(&bgp, "10.0.0.1"));
    }

    // Each event that changes what an interface gives must make the
    // choice again by itself. One test per event, and each set up so
    // that only its own event can produce the outcome: the statement is
    // resolved by its callback where a resolved start is needed.

    /// A neighbor 10.0.0.1 with `update-source Loopback0`.
    fn bgp_with_source_loopback0(before: impl FnOnce(&mut Bgp)) -> Bgp {
        let mut bgp = fresh_bgp();
        before(&mut bgp);
        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        config_remote_as(&mut bgp, arg_words(&["10.0.0.1", "65001"]), ConfigOp::Set).unwrap();
        config_transport_local_address(
            &mut bgp,
            arg_words(&["10.0.0.1", "Loopback0"]),
            ConfigOp::Set,
        )
        .unwrap();
        bgp
    }

    fn loopback0_gives(bgp: &Bgp, source: Option<&str>) -> bool {
        source_of(bgp, "10.0.0.1")
            == (
                source.map(|s| s.parse().unwrap()),
                Some("Loopback0".to_string()),
            )
    }

    #[tokio::test]
    async fn update_source_interface_resolves_on_address_add() {
        use crate::rib::api::RibRx;
        let mut bgp = bgp_with_source_loopback0(|bgp| {
            bgp.process_rib_msg(RibRx::LinkAdd(named_link(7, "Loopback0")));
        });
        assert!(loopback0_gives(&bgp, None));
        bgp.process_rib_msg(RibRx::AddrAdd(link_addr_on("10.1.0.32/32", 7)));
        assert!(loopback0_gives(&bgp, Some("10.1.0.32")));
    }

    #[tokio::test]
    async fn update_source_interface_resolves_on_address_del() {
        use crate::rib::api::RibRx;
        let mut bgp = bgp_with_source_loopback0(|bgp| {
            bgp.process_rib_msg(RibRx::LinkAdd(named_link(7, "Loopback0")));
            bgp.process_rib_msg(RibRx::AddrAdd(link_addr_on("10.1.0.32/32", 7)));
        });
        assert!(loopback0_gives(&bgp, Some("10.1.0.32")));
        bgp.process_rib_msg(RibRx::AddrDel(link_addr_on("10.1.0.32/32", 7)));
        assert!(loopback0_gives(&bgp, None));
    }

    /// The addresses of an ifindex can be known before its name is.
    #[tokio::test]
    async fn update_source_interface_resolves_on_link_add() {
        use crate::rib::api::RibRx;
        let mut bgp = bgp_with_source_loopback0(|bgp| {
            bgp.process_rib_msg(RibRx::AddrAdd(link_addr_on("10.1.0.32/32", 7)));
        });
        assert!(loopback0_gives(&bgp, None));
        bgp.process_rib_msg(RibRx::LinkAdd(named_link(7, "Loopback0")));
        assert!(loopback0_gives(&bgp, Some("10.1.0.32")));
    }

    #[tokio::test]
    async fn update_source_interface_resolves_on_link_del() {
        use crate::rib::api::RibRx;
        let mut bgp = bgp_with_source_loopback0(|bgp| {
            bgp.process_rib_msg(RibRx::LinkAdd(named_link(7, "Loopback0")));
            bgp.process_rib_msg(RibRx::AddrAdd(link_addr_on("10.1.0.32/32", 7)));
        });
        assert!(loopback0_gives(&bgp, Some("10.1.0.32")));
        bgp.process_rib_msg(RibRx::LinkDel(7));
        assert!(loopback0_gives(&bgp, None));
    }

    /// The end of a commit resolves a name that reached a neighbor by a
    /// path that did not.
    #[tokio::test]
    async fn update_source_interface_resolves_at_commit_end() {
        use crate::config::ConfigRequest;
        use crate::rib::api::RibRx;
        let mut bgp = fresh_bgp();
        bgp.process_rib_msg(RibRx::LinkAdd(named_link(7, "Loopback0")));
        bgp.process_rib_msg(RibRx::AddrAdd(link_addr_on("10.1.0.32/32", 7)));
        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        let by_name = UpdateSource::Interface("Loopback0".to_string());
        let peer = bgp.peers.get_mut(&peer_addr()).unwrap();
        assert!(apply_update_source(peer, Some(&by_name)));
        assert!(loopback0_gives(&bgp, None));
        bgp.process_cm_msg(ConfigRequest::new(vec![], ConfigOp::CommitEnd));
        assert!(loopback0_gives(&bgp, Some("10.1.0.32")));
    }

    /// A neighbor 10.0.0.1 held for want of a source: `update-source
    /// Loopback0`, the interface known and without an address, the FSM
    /// parked in Active as `fsm_start` leaves it.
    fn bgp_with_held_neighbor() -> (Bgp, usize) {
        use crate::rib::api::RibRx;
        let mut bgp = bgp_with_source_loopback0(|bgp| {
            bgp.process_rib_msg(RibRx::LinkAdd(named_link(7, "Loopback0")));
        });
        while bgp.rx.try_recv().is_ok() {}
        let peer = bgp.peers.get_mut(&peer_addr()).unwrap();
        peer.state = crate::bgp::peer::State::Active;
        let ident = peer.ident;
        (bgp, ident)
    }

    /// A neighbor whose interface gives no address is not dialed: the
    /// FSM holds it in Active, with the connect-retry backstop running.
    #[tokio::test]
    async fn update_source_interface_without_address_is_held_by_the_fsm() {
        use crate::bgp::peer::{State, fsm_start};
        let (mut bgp, _ident) = bgp_with_held_neighbor();
        let peer = bgp.peers.get_mut(&peer_addr()).unwrap();
        assert_eq!(fsm_start(peer), State::Active, "held, as the FSM parks it");
        assert!(peer.task.connect.is_none(), "no dial was started");
        assert!(peer.timer.connect_retry.is_some(), "the backstop runs");
    }

    /// The other ways into a dial fail it instead of dialing from
    /// whatever source the kernel picks.
    #[tokio::test]
    async fn update_source_interface_without_address_fails_a_dial() {
        use crate::bgp::peer::peer_start_connection;
        let (mut bgp, ident) = bgp_with_held_neighbor();
        let peer = bgp.peers.get_mut(&peer_addr()).unwrap();
        let task = peer_start_connection(peer);
        tokio::task::yield_now().await;
        assert!(
            matches!(
                bgp.rx.try_recv(),
                Ok(Message::Event(i, Event::DialFail)) if i == ident
            ),
            "a dial without the source fails at once",
        );
        drop(task);
    }

    /// A held neighbor is started the moment the interface gives its
    /// address, not at the connect-retry tick.
    #[tokio::test]
    async fn update_source_interface_address_starts_a_held_neighbor() {
        use crate::rib::api::RibRx;
        let (mut bgp, ident) = bgp_with_held_neighbor();

        // An address of the other family: still held, and not started.
        bgp.process_rib_msg(RibRx::AddrAdd(link_addr_on("2001:db8::32/128", 7)));
        assert!(drain_start_events(&mut bgp).is_empty());
        assert!(pending(&bgp, "10.0.0.1"));

        bgp.process_rib_msg(RibRx::AddrAdd(link_addr_on("10.1.0.32/32", 7)));
        assert_eq!(drain_start_events(&mut bgp), vec![ident]);
        assert!(!pending(&bgp, "10.0.0.1"));

        // The same address announced again (its state moved) changes
        // nothing and starts nothing.
        bgp.process_rib_msg(RibRx::AddrAdd(link_addr_on("10.1.0.32/32", 7)));
        assert!(drain_start_events(&mut bgp).is_empty());
    }

    /// A session that is up keeps the address it was opened with when
    /// the interface gives another: no stop, the next connect binds the
    /// new one. And a passive neighbor is never started.
    #[tokio::test]
    async fn update_source_interface_change_does_not_bounce_a_live_session() {
        use crate::bgp::peer::State;
        use crate::rib::api::RibRx;
        let mut bgp = fresh_bgp();
        for addr in ["10.0.0.1", "10.0.0.2"] {
            config_peer(&mut bgp, arg_words(&[addr]), ConfigOp::Set).unwrap();
            config_remote_as(&mut bgp, arg_words(&[addr, "65001"]), ConfigOp::Set).unwrap();
            config_transport_local_address(
                &mut bgp,
                arg_words(&[addr, "Loopback0"]),
                ConfigOp::Set,
            )
            .unwrap();
        }
        // 10.0.0.2 only listens: it sits in Active, as a held neighbor
        // does, and must not be started into a dial.
        let passive = bgp.peers.get_mut(&"10.0.0.2".parse().unwrap()).unwrap();
        passive.config.transport.passive = true;
        passive.state = State::Active;
        while bgp.rx.try_recv().is_ok() {}
        bgp.process_rib_msg(RibRx::LinkAdd(named_link(7, "Loopback0")));
        bgp.process_rib_msg(RibRx::AddrAdd(link_addr_on("10.1.0.32/32", 7)));
        assert!(!pending(&bgp, "10.0.0.2"));
        assert!(
            drain_start_events(&mut bgp).is_empty(),
            "a passive neighbor is not started; an Idle one has its own timer",
        );
        bgp.peers.get_mut(&peer_addr()).unwrap().state = State::Established;

        // A second address, closer to both neighbors, takes over.
        bgp.process_rib_msg(RibRx::AddrAdd(link_addr_on("10.0.0.32/32", 7)));
        assert_eq!(
            source_of(&bgp, "10.0.0.1").0,
            Some("10.0.0.32".parse().unwrap())
        );
        // The first goes: pending for a moment is not the case either,
        // the second is still there.
        bgp.process_rib_msg(RibRx::AddrDel(link_addr_on("10.1.0.32/32", 7)));
        assert!(
            bgp.rx.try_recv().is_err(),
            "no stop for the live session, no start for the passive neighbor",
        );
        assert_eq!(
            bgp.peers.get(&peer_addr()).unwrap().state,
            State::Established
        );
    }

    /// One statement on a neighbor-group serves its IPv4 and its IPv6
    /// members, each with the interface's address of its own family —
    /// where a group address serves one family only.
    #[tokio::test]
    async fn group_update_source_interface_serves_both_families() {
        use super::super::neighbor_group::config_neighbor_group_update_source;
        use crate::rib::api::RibRx;
        let mut bgp = fresh_bgp();
        bgp.process_rib_msg(RibRx::LinkAdd(named_link(7, "Loopback4096")));
        bgp.process_rib_msg(RibRx::AddrAdd(link_addr_on("10.1.0.32/32", 7)));
        bgp.process_rib_msg(RibRx::AddrAdd(link_addr_on("fc00:1::32/128", 7)));
        config_neighbor_group_remote_as(&mut bgp, arg_words(&["BGPMON", "65000"]), ConfigOp::Set)
            .unwrap();
        // One member bound before the statement, one after.
        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        config_peer_neighbor_group(&mut bgp, arg_words(&["10.0.0.1", "BGPMON"]), ConfigOp::Set)
            .unwrap();
        config_neighbor_group_update_source(
            &mut bgp,
            arg_words(&["BGPMON", "Loopback4096"]),
            ConfigOp::Set,
        )
        .unwrap();
        config_peer(&mut bgp, arg_words(&["2001:db8::2"]), ConfigOp::Set).unwrap();
        config_peer_neighbor_group(
            &mut bgp,
            arg_words(&["2001:db8::2", "BGPMON"]),
            ConfigOp::Set,
        )
        .unwrap();

        let named = |source: &str| {
            (
                Some(source.parse().unwrap()),
                Some("Loopback4096".to_string()),
            )
        };
        assert_eq!(source_of(&bgp, "10.0.0.1"), named("10.1.0.32"));
        assert_eq!(source_of(&bgp, "2001:db8::2"), named("fc00:1::32"));

        // The neighbor's own statement wins, and gives way again.
        config_transport_local_address(
            &mut bgp,
            arg_words(&["10.0.0.1", "192.0.2.1"]),
            ConfigOp::Set,
        )
        .unwrap();
        assert_eq!(
            source_of(&bgp, "10.0.0.1"),
            (Some("192.0.2.1".parse().unwrap()), None)
        );
        config_transport_local_address(
            &mut bgp,
            arg_words(&["10.0.0.1", "192.0.2.1"]),
            ConfigOp::Delete,
        )
        .unwrap();
        assert_eq!(source_of(&bgp, "10.0.0.1"), named("10.1.0.32"));

        // The group's statement goes: so does every member's source.
        config_neighbor_group_update_source(
            &mut bgp,
            arg_words(&["BGPMON", "Loopback4096"]),
            ConfigOp::Delete,
        )
        .unwrap();
        assert_eq!(source_of(&bgp, "10.0.0.1"), (None, None));
        assert_eq!(source_of(&bgp, "2001:db8::2"), (None, None));
    }

    /// An interface name is not applied to a neighbor reached over a
    /// link-local address: it keeps the kernel's choice and is dialed.
    /// The per-VRF apply path takes a name as the default one does; the
    /// per-VRF task then resolves it among its own interfaces.
    #[tokio::test]
    async fn update_source_interface_is_not_applied_to_a_link_local_neighbor() {
        use super::super::neighbor_group::{InheritableKnobs, apply_resolved_session_knobs};
        let by_name = UpdateSource::Interface("Loopback0".to_string());
        let mut bgp = fresh_bgp();
        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        let peer = bgp.peers.get_mut(&peer_addr()).unwrap();

        // An interface-neighbor, dormant and with its link-local.
        peer.origin = crate::bgp::peer_key::PeerOrigin::Interface { ifindex: 3 };
        for address in ["::", "fe80::1"] {
            peer.address = address.parse().unwrap();
            assert!(!apply_update_source(peer, Some(&by_name)));
            assert!(!peer.update_source_pending());
        }
        // A link-local neighbor typed by address.
        peer.origin = crate::bgp::peer_key::PeerOrigin::Static;
        assert!(!apply_update_source(peer, Some(&by_name)));
        assert!(!peer.update_source_pending());

        // The per-VRF apply path: an address, and a name.
        peer.address = peer_addr();
        let knobs = |source| InheritableKnobs {
            update_source: Some(source),
            ..Default::default()
        };
        apply_resolved_session_knobs(peer, &knobs(UpdateSource::parse("192.0.2.1")));
        assert_eq!(
            peer.config.transport.update_source,
            Some("192.0.2.1".parse().unwrap())
        );
        apply_resolved_session_knobs(peer, &knobs(by_name.clone()));
        assert_eq!(
            peer.config.transport.update_source_if.as_deref(),
            Some("Loopback0")
        );
        assert!(peer.update_source_pending(), "a name, until it is resolved");
    }

    /// BFD is sourced from the interface's address too: no session
    /// while the interface gives none (the wildcard would let the kernel
    /// pick), one from the address once it does, and none again when it
    /// goes.
    #[tokio::test]
    async fn bfd_waits_for_the_update_source_interface() {
        use crate::rib::api::RibRx;
        let (mut bgp, mut bfd_rx) = fresh_bgp_with_bfd();
        config_peer(&mut bgp, arg_words(&["10.0.0.5"]), ConfigOp::Set).unwrap();
        config_transport_local_address(
            &mut bgp,
            arg_words(&["10.0.0.5", "Loopback0"]),
            ConfigOp::Set,
        )
        .unwrap();
        config_peer_bfd_enable(&mut bgp, arg_words(&["10.0.0.5", "true"]), ConfigOp::Set).unwrap();
        assert!(bfd_rx.try_recv().is_err(), "no session without the source");

        bgp.process_rib_msg(RibRx::LinkAdd(named_link(7, "Loopback0")));
        assert!(bfd_rx.try_recv().is_err());
        bgp.process_rib_msg(RibRx::AddrAdd(link_addr_on("10.1.0.32/32", 7)));
        let key = match bfd_rx
            .try_recv()
            .expect("subscribe from the interface address")
        {
            ClientReq::Subscribe { key, .. } => key,
            other => panic!("expected Subscribe, got {other:?}"),
        };
        assert_eq!(key.local, "10.1.0.32".parse::<IpAddr>().unwrap());
        assert_eq!(key.remote, "10.0.0.5".parse::<IpAddr>().unwrap());
        assert!(bfd_rx.try_recv().is_err(), "subscribed once");

        bgp.process_rib_msg(RibRx::AddrDel(link_addr_on("10.1.0.32/32", 7)));
        match bfd_rx
            .try_recv()
            .expect("unsubscribe when the address goes")
        {
            ClientReq::Unsubscribe { key: gone, .. } => assert_eq!(gone, key),
            other => panic!("expected Unsubscribe, got {other:?}"),
        }
        assert!(
            bfd_rx.try_recv().is_err(),
            "and no wildcard session in its place"
        );
    }

    /// Group policy/prefix-set references bind to the member's peer-wide
    /// fallback slots. With the per-neighbor `policy {in,out}` CLI retired,
    /// a neighbor-group is the only producer of those slots.
    #[tokio::test]
    async fn group_policy_refs_bind_to_peer_wide_slots() {
        use super::super::neighbor_group::{
            config_neighbor_group_policy_out, config_neighbor_group_prefix_set_in,
        };
        use crate::bgp::InOut;

        let mut bgp = fresh_bgp();
        config_neighbor_group_remote_as(&mut bgp, arg_words(&["G", "65000"]), ConfigOp::Set)
            .unwrap();
        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        config_peer_neighbor_group(&mut bgp, arg_words(&["10.0.0.1", "G"]), ConfigOp::Set).unwrap();

        // The group bindings land in the peer-wide fallback slots, not the
        // per-AFI map.
        let pol_out = |bgp: &Bgp| {
            bgp.peers
                .get(&peer_addr())
                .unwrap()
                .policy_list_legacy
                .get(&InOut::Output)
                .name
                .clone()
        };
        let pfx_in = |bgp: &Bgp| {
            bgp.peers
                .get(&peer_addr())
                .unwrap()
                .prefix_set_legacy
                .get(&InOut::Input)
                .name
                .clone()
        };

        config_neighbor_group_policy_out(&mut bgp, arg_words(&["G", "EGRESS"]), ConfigOp::Set)
            .unwrap();
        config_neighbor_group_prefix_set_in(&mut bgp, arg_words(&["G", "INGRESS"]), ConfigOp::Set)
            .unwrap();
        assert_eq!(pol_out(&bgp).as_deref(), Some("EGRESS"));
        assert_eq!(pfx_in(&bgp).as_deref(), Some("INGRESS"));

        // Dropping the group reference unbinds.
        config_neighbor_group_policy_out(&mut bgp, arg_words(&["G", "EGRESS"]), ConfigOp::Delete)
            .unwrap();
        assert_eq!(pol_out(&bgp), None, "group delete unbinds");
    }

    /// A per-AFI `afi-safi <name> policy/prefix-set` binding wins for its
    /// own family; other families fall back to the peer-wide route-policy
    /// inherited from a neighbor-group (now the only producer of the
    /// peer-wide slot — the per-neighbor `policy {in,out}` CLI was
    /// retired). Deleting the per-AFI binding restores the fallback.
    #[tokio::test]
    async fn afi_safi_policy_overrides_inherited_peer_wide_per_family() {
        use super::super::neighbor_group::config_neighbor_group_policy_in;
        use crate::bgp::InOut;
        use bgp_packet::{Afi, AfiSafi, Safi};

        let mut bgp = fresh_bgp();
        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        config_neighbor_group_remote_as(&mut bgp, arg_words(&["G", "65000"]), ConfigOp::Set)
            .unwrap();
        config_peer_neighbor_group(&mut bgp, arg_words(&["10.0.0.1", "G"]), ConfigOp::Set).unwrap();

        let v4 = AfiSafi::new(Afi::Ip, Safi::Unicast);
        let evpn = AfiSafi::new(Afi::L2vpn, Safi::Evpn);
        let pol_in = |bgp: &Bgp, af: AfiSafi| {
            bgp.peers
                .get(&peer_addr())
                .unwrap()
                .policy_list_at(af, InOut::Input)
                .name
                .clone()
        };
        let pfx_in = |bgp: &Bgp, af: AfiSafi| {
            bgp.peers
                .get(&peer_addr())
                .unwrap()
                .prefix_set_at(af, InOut::Input)
                .name
                .clone()
        };

        // The peer-wide fallback, inherited from the neighbor-group,
        // applies to every family with no per-AFI override.
        config_neighbor_group_policy_in(&mut bgp, arg_words(&["G", "LEGACY"]), ConfigOp::Set)
            .unwrap();
        assert_eq!(pol_in(&bgp, v4).as_deref(), Some("LEGACY"));
        assert_eq!(pol_in(&bgp, evpn).as_deref(), Some("LEGACY"));

        // A per-AFI ipv4 binding overrides the fallback — but only for
        // ipv4; evpn still sees the inherited fallback.
        super::config_afi_safi_policy_in(
            &mut bgp,
            arg_words(&["10.0.0.1", "ipv4", "PERAFI"]),
            ConfigOp::Set,
        )
        .unwrap();
        assert_eq!(pol_in(&bgp, v4).as_deref(), Some("PERAFI"), "per-AFI wins");
        assert_eq!(
            pol_in(&bgp, evpn).as_deref(),
            Some("LEGACY"),
            "other family keeps the inherited fallback",
        );

        // prefix-set has no per-neighbor CLI and the group sets none, so
        // it is per-AFI only here.
        super::config_afi_safi_prefix_in(
            &mut bgp,
            arg_words(&["10.0.0.1", "ipv4", "PFX4"]),
            ConfigOp::Set,
        )
        .unwrap();
        assert_eq!(pfx_in(&bgp, v4).as_deref(), Some("PFX4"));
        assert_eq!(pfx_in(&bgp, evpn), None, "no prefix-set fallback");

        // Deleting the per-AFI policy restores the inherited fallback for ipv4.
        super::config_afi_safi_policy_in(
            &mut bgp,
            arg_words(&["10.0.0.1", "ipv4"]),
            ConfigOp::Delete,
        )
        .unwrap();
        assert_eq!(
            pol_in(&bgp, v4).as_deref(),
            Some("LEGACY"),
            "per-AFI delete falls back to the inherited peer-wide policy",
        );
    }

    /// A deleted neighbor's policy watch can outlive it: the commit
    /// diff deletes the neighbor entry before its `policy in` leaf, and
    /// that leaf delete then finds no peer to unregister from. A reply
    /// the actor sends for that watch must not reach a neighbor
    /// re-added at the same address, which would then filter with the
    /// old policy's contents while bound to a new name.
    #[tokio::test]
    async fn readded_neighbor_ignores_the_deleted_neighbors_policy_reply() {
        use crate::bgp::InOut;
        use crate::policy::{PolicyList, PolicyRx, PolicyType};
        use bgp_packet::{Afi, AfiSafi, Safi};

        let v4 = AfiSafi::new(Afi::Ip, Safi::Unicast);
        let mut bgp = fresh_bgp();
        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        super::config_afi_safi_policy_in(
            &mut bgp,
            arg_words(&["10.0.0.1", "ipv4", "OLD"]),
            ConfigOp::Set,
        )
        .unwrap();
        let old = bgp.peers.get(&peer_addr()).unwrap().ident;

        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Delete).unwrap();
        config_peer(&mut bgp, arg_words(&["10.0.0.1"]), ConfigOp::Set).unwrap();
        super::config_afi_safi_policy_in(
            &mut bgp,
            arg_words(&["10.0.0.1", "ipv4", "NEW"]),
            ConfigOp::Set,
        )
        .unwrap();

        bgp.process_policy_msg(PolicyRx::PolicyList {
            name: "OLD".to_string(),
            ident: super::peer_policy_ident(old, Some(v4)),
            policy_type: PolicyType::PolicyListIn,
            policy_list: Some(PolicyList::default()),
        })
        .await;

        let slot = bgp
            .peers
            .get(&peer_addr())
            .unwrap()
            .policy_list_at(v4, InOut::Input);
        assert_eq!(slot.name.as_deref(), Some("NEW"));
        assert_eq!(slot.policy_list, None, "OLD's contents on NEW's slot");
    }
}

#[cfg(test)]
mod afi_safi_next_hop_self_tests {
    //! `afi-safi <name> next-hop-self` per-neighbor callback wiring
    //! (Inter-AS MPLS/VPN Option C). `yang_load_tests` validates that the
    //! YANG loads, but not that the callback actually records the flag on
    //! the peer — that's asserted here. Independent test module with its
    //! own mock channels, mirroring `bfd_wiring_tests`.

    use std::collections::VecDeque;
    use std::net::{IpAddr, Ipv4Addr};

    use tokio::sync::mpsc;

    use super::*;

    fn arg_words(parts: &[&str]) -> Args {
        Args(
            parts
                .iter()
                .map(|s| (*s).to_string())
                .collect::<VecDeque<_>>(),
        )
    }

    fn fresh_bgp() -> Bgp {
        let (inbound_tx, _inbound_rx) = mpsc::unbounded_channel();
        let (_rib_rx_tx, rib_rx) = mpsc::unbounded_channel();
        let client = crate::rib::client::RibClient::new(
            inbound_tx,
            crate::rib::client::ProtoId::from_raw(0),
        );
        Box::leak(Box::new(_inbound_rx));
        let ctx = crate::context::ProtoContext::default_table(client);

        let (rib_tx, _rib_rx) = mpsc::unbounded_channel();
        let (rib_inbound_tx, _sub_inbound_rx) = mpsc::unbounded_channel();
        Box::leak(Box::new(_rib_rx));
        Box::leak(Box::new(_sub_inbound_rx));
        let next_proto_id = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(1));
        let subscriber =
            crate::config::RibSubscriber::for_test(rib_tx, rib_inbound_tx, next_proto_id);

        let (policy_tx, _policy_rx) = mpsc::unbounded_channel();
        Box::leak(Box::new(_policy_rx));
        Bgp::new(
            ctx,
            rib_rx,
            subscriber,
            policy_tx,
            None,
            None,
            tokio::sync::mpsc::channel(1).0,
        )
    }

    /// `afi-safi label-v4 next-hop-self true` records the flag for that AF
    /// only; `delete` clears it. This is the knob an Inter-AS Option C ASBR
    /// sets on its iBGP labeled-unicast session to the PE so re-advertised
    /// eBGP-LU routes carry the ASBR as next-hop (`route_update_labelv4`),
    /// not the unreachable foreign-AS next-hop.
    #[tokio::test]
    async fn label_v4_next_hop_self_records_per_af() {
        let mut bgp = fresh_bgp();
        config_peer(&mut bgp, arg_words(&["10.0.0.2"]), ConfigOp::Set).unwrap();
        let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

        // Default: off for every AF.
        assert!(
            !bgp.peers
                .get(&addr)
                .unwrap()
                .next_hop_self(Afi::Ip, Safi::MplsLabel),
            "next-hop-self defaults off",
        );

        config_next_hop_self(
            &mut bgp,
            arg_words(&["10.0.0.2", "label-v4", "true"]),
            ConfigOp::Set,
        )
        .unwrap();

        let peer = bgp.peers.get(&addr).unwrap();
        assert!(
            peer.next_hop_self(Afi::Ip, Safi::MplsLabel),
            "label-v4 flag recorded",
        );
        // Scoped to the AF it was set on — label-v6 is untouched.
        assert!(
            !peer.next_hop_self(Afi::Ip6, Safi::MplsLabel),
            "other AF unaffected",
        );

        config_next_hop_self(
            &mut bgp,
            arg_words(&["10.0.0.2", "label-v4"]),
            ConfigOp::Delete,
        )
        .unwrap();
        assert!(
            !bgp.peers
                .get(&addr)
                .unwrap()
                .next_hop_self(Afi::Ip, Safi::MplsLabel),
            "delete clears the flag",
        );
    }
}

#[cfg(test)]
mod neighbor_description_tests {
    //! `neighbor <addr> description <text>` callback wiring.
    //! `yang_load_tests` validates that the restored leaf loads; this
    //! asserts the callback actually records the note on the peer.
    //! Independent test module with its own mock channels, mirroring
    //! `bfd_wiring_tests`.

    use std::collections::VecDeque;
    use std::net::{IpAddr, Ipv4Addr};

    use tokio::sync::mpsc;

    use super::*;

    fn arg_words(parts: &[&str]) -> Args {
        Args(
            parts
                .iter()
                .map(|s| (*s).to_string())
                .collect::<VecDeque<_>>(),
        )
    }

    fn fresh_bgp() -> Bgp {
        let (inbound_tx, _inbound_rx) = mpsc::unbounded_channel();
        let (_rib_rx_tx, rib_rx) = mpsc::unbounded_channel();
        let client = crate::rib::client::RibClient::new(
            inbound_tx,
            crate::rib::client::ProtoId::from_raw(0),
        );
        Box::leak(Box::new(_inbound_rx));
        let ctx = crate::context::ProtoContext::default_table(client);

        let (rib_tx, _rib_rx) = mpsc::unbounded_channel();
        let (rib_inbound_tx, _sub_inbound_rx) = mpsc::unbounded_channel();
        Box::leak(Box::new(_rib_rx));
        Box::leak(Box::new(_sub_inbound_rx));
        let next_proto_id = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(1));
        let subscriber =
            crate::config::RibSubscriber::for_test(rib_tx, rib_inbound_tx, next_proto_id);

        let (policy_tx, _policy_rx) = mpsc::unbounded_channel();
        Box::leak(Box::new(_policy_rx));
        Bgp::new(
            ctx,
            rib_rx,
            subscriber,
            policy_tx,
            None,
            None,
            tokio::sync::mpsc::channel(1).0,
        )
    }

    /// `neighbor X description <text>` records the note on the peer;
    /// a re-set overwrites it and `delete` clears it.
    #[tokio::test]
    async fn description_set_overwrite_delete() {
        let mut bgp = fresh_bgp();
        config_peer(&mut bgp, arg_words(&["10.0.0.2"]), ConfigOp::Set).unwrap();
        let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

        assert!(bgp.peers.get(&addr).unwrap().config.description.is_none());

        config_peer_description(
            &mut bgp,
            arg_words(&["10.0.0.2", "core uplink"]),
            ConfigOp::Set,
        )
        .unwrap();
        assert_eq!(
            bgp.peers.get(&addr).unwrap().config.description.as_deref(),
            Some("core uplink"),
        );

        config_peer_description(
            &mut bgp,
            arg_words(&["10.0.0.2", "lab peer"]),
            ConfigOp::Set,
        )
        .unwrap();
        assert_eq!(
            bgp.peers.get(&addr).unwrap().config.description.as_deref(),
            Some("lab peer"),
            "re-set overwrites",
        );

        config_peer_description(&mut bgp, arg_words(&["10.0.0.2"]), ConfigOp::Delete).unwrap();
        assert!(
            bgp.peers.get(&addr).unwrap().config.description.is_none(),
            "delete clears the note",
        );
    }
}

#[cfg(test)]
mod mup_dual_origination_tests {
    //! VRF-first MUP origination splits into a pure NI→VRF correlation
    //! (`mup_session_targets`) and per-direction NLRI building
    //! (`build_mup_st_route`). `mup_session_targets` fans one PFCP session out
    //! to *every* `afi-safi mup route {st1|st2}` binding matching the
    //! session's Network Instance — a single session under `internet`
    //! targets both the downlink (st1) and uplink (st2) binding, whether
    //! those live on two VRFs (the classic split) or on ONE dual-direction
    //! VRF (single-N6 UPF, issue #1947) — and `build_mup_st_route` builds
    //! the RD-free T1ST / T2ST NLRI.

    use std::collections::BTreeMap;
    use std::str::FromStr;

    use bgp_packet::{MupPrefix, RouteDistinguisher};
    use tokio::sync::mpsc;

    use super::super::inst::Bgp;
    use super::super::route::build_mup_st_route;
    use super::super::vrf::inst::mup_session_targets;
    use super::super::vrf_config::{BgpVrfConfig, MupRouteBinding, MupSrv6Direction};

    fn fresh_bgp() -> Bgp {
        let (inbound_tx, _inbound_rx) = mpsc::unbounded_channel();
        let (_rib_rx_tx, rib_rx) = mpsc::unbounded_channel();
        let client = crate::rib::client::RibClient::new(
            inbound_tx,
            crate::rib::client::ProtoId::from_raw(0),
        );
        Box::leak(Box::new(_inbound_rx));
        let ctx = crate::context::ProtoContext::default_table(client);

        let (rib_tx, _rib_rx) = mpsc::unbounded_channel();
        let (rib_inbound_tx, _sub_inbound_rx) = mpsc::unbounded_channel();
        Box::leak(Box::new(_rib_rx));
        Box::leak(Box::new(_sub_inbound_rx));
        let next_proto_id = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(1));
        let subscriber =
            crate::config::RibSubscriber::for_test(rib_tx, rib_inbound_tx, next_proto_id);

        let (policy_tx, _policy_rx) = mpsc::unbounded_channel();
        Box::leak(Box::new(_policy_rx));
        Bgp::new(
            ctx,
            rib_rx,
            subscriber,
            policy_tx,
            None,
            None,
            tokio::sync::mpsc::channel(1).0,
        )
    }

    /// A handover Session-Modification re-dispatches `MupOriginate` to every
    /// VRF the session targets, so the direction the modification didn't
    /// touch (the ST2 — the core tunnel stays put while the gNB moves)
    /// reaches `mup_export` rebuilt byte-identical. The export boundary must
    /// drop it — peers used to see a spurious ST2 UPDATE on every handover —
    /// while the genuinely-changed ST1 (moved endpoint/TEID, off the NLRI
    /// key) still falls through and replaces in place.
    #[tokio::test]
    async fn mup_export_drops_identical_reexport() {
        use bgp_packet::{BgpAttr, MupSt1Fields};

        let mut bgp = fresh_bgp();
        let rd: RouteDistinguisher = "65501:2".parse().unwrap();
        bgp.vrfs.insert(
            "N3".to_string(),
            BgpVrfConfig {
                rd: Some(rd),
                ..Default::default()
            },
        );

        let st2 = MupPrefix::T2st {
            endpoint: "10.9.0.1".parse().unwrap(),
            teid: 0x9999,
        };
        let attr = BgpAttr::new();
        assert!(
            bgp.mup_export("N3".into(), st2.clone(), None, attr.clone()),
            "first ST2 export lands"
        );
        assert!(
            !bgp.mup_export("N3".into(), st2.clone(), None, attr.clone()),
            "an identical ST2 re-export (handover re-dispatch) is dropped"
        );

        let ue = MupPrefix::T1st {
            prefix: "192.0.2.5/32".parse().unwrap(),
        };
        let mk = |endpoint: &str, teid| {
            Some(MupSt1Fields {
                teid,
                qfi: 9,
                endpoint: endpoint.parse().unwrap(),
                source: None,
            })
        };
        assert!(bgp.mup_export(
            "N3".into(),
            ue.clone(),
            mk("10.0.0.1", 0x1234),
            attr.clone()
        ));
        assert!(
            !bgp.mup_export(
                "N3".into(),
                ue.clone(),
                mk("10.0.0.1", 0x1234),
                attr.clone()
            ),
            "an unchanged ST1 re-export is dropped too"
        );
        assert!(
            bgp.mup_export(
                "N3".into(),
                ue.clone(),
                mk("10.0.0.9", 0x5678),
                attr.clone()
            ),
            "the handover's moved gNB endpoint/TEID (off-key ST1 fields) falls through"
        );
        // The in-place replace kept a single Originated candidate — the gate
        // must not let duplicate rows accumulate across handovers.
        let cands = bgp.local_rib.mup.get(&rd).unwrap().cands.get(&ue).unwrap();
        assert_eq!(cands.len(), 1, "one Originated candidate after handover");
        assert_eq!(
            cands[0].mup_st1.map(|f| (f.teid, f.endpoint)),
            Some((0x5678, "10.0.0.9".parse().unwrap())),
            "the stored ST1 carries the post-handover tunnel"
        );
    }

    fn mup_vrf(rd: &str, direction: MupSrv6Direction, ni: &str, ext: Option<&str>) -> BgpVrfConfig {
        let mut cfg = BgpVrfConfig {
            rd: Some(RouteDistinguisher::from_str(rd).unwrap()),
            ..BgpVrfConfig::default()
        };
        cfg.mobile_uplane.routes.insert(
            direction,
            MupRouteBinding {
                network_instance: Some(ni.to_string()),
                mup_ext_comm: ext.map(|e| RouteDistinguisher::from_str(e).unwrap()),
            },
        );
        cfg
    }

    fn session(ni: &str) -> crate::mup_c::session::MupSession {
        crate::mup_c::session::MupSession {
            seid: 1,
            cp_seid: 0x1111,
            peer: "10.0.0.2:8805".parse().unwrap(),
            ue_ipv4: Some("192.0.2.5".parse().unwrap()),
            ue_ipv6: None,
            teid: 0x1234,
            endpoint: Some("10.0.0.1".parse().unwrap()),
            core_teid: 0,
            core_endpoint: None,
            network_instance: Some(ni.to_string()),
            qfi: Some(9),
        }
    }

    /// One NI bound by both an st1 (N6 / downlink) VRF and an st2 (N3 /
    /// uplink) VRF targets BOTH VRFs from a single session — the dual-ST
    /// fan-out.
    #[test]
    fn one_session_targets_both_st1_and_st2() {
        let mut vrfs = BTreeMap::new();
        vrfs.insert(
            "N6".to_string(),
            mup_vrf("65501:1", MupSrv6Direction::Encapsulation, "internet", None),
        );
        vrfs.insert(
            "N3".to_string(),
            mup_vrf(
                "65501:2",
                MupSrv6Direction::Decapsulation,
                "internet",
                Some("100:1"),
            ),
        );

        let targets = mup_session_targets(&vrfs, &session("internet"));
        assert_eq!(targets.len(), 2, "one session → both st1 and st2 VRFs");
        assert!(
            targets
                .iter()
                .any(|(_, d, _)| matches!(d, MupSrv6Direction::Encapsulation)),
            "downlink st1 (N6) is a target",
        );
        assert!(
            targets
                .iter()
                .any(|(_, d, _)| matches!(d, MupSrv6Direction::Decapsulation)),
            "uplink st2 (N3) is a target",
        );
    }

    /// ONE VRF binding both st1 and st2 to the same NI (single-N6 UPF,
    /// issue #1947) yields two targets under the same VRF name — the
    /// session's T1ST and T2ST both originate from that VRF, under one RD.
    #[test]
    fn one_session_targets_both_directions_of_one_vrf() {
        let mut vrfs = BTreeMap::new();
        let mut cfg = mup_vrf("65000:1", MupSrv6Direction::Encapsulation, "internet", None);
        cfg.mobile_uplane.routes.insert(
            MupSrv6Direction::Decapsulation,
            MupRouteBinding {
                network_instance: Some("internet".to_string()),
                mup_ext_comm: Some(RouteDistinguisher::from_str("100:1").unwrap()),
            },
        );
        vrfs.insert("mobile".to_string(), cfg);

        let mut targets = mup_session_targets(&vrfs, &session("internet"));
        targets.sort_by_key(|(_, d, _)| *d);
        assert_eq!(targets.len(), 2, "one dual-direction VRF → two targets");
        assert!(
            targets.iter().all(|(name, _, _)| name == "mobile"),
            "both targets name the same VRF"
        );
        assert!(matches!(
            targets[0],
            (_, MupSrv6Direction::Decapsulation, Some(_))
        ));
        assert!(matches!(
            targets[1],
            (_, MupSrv6Direction::Encapsulation, None)
        ));
    }

    /// A session whose NI matches no VRF binding targets nothing.
    #[test]
    fn unmatched_ni_targets_nothing() {
        let mut vrfs = BTreeMap::new();
        vrfs.insert(
            "N3".to_string(),
            mup_vrf("65501:2", MupSrv6Direction::Decapsulation, "internet", None),
        );
        assert!(
            mup_session_targets(&vrfs, &session("ims")).is_empty(),
            "no VRF binds NI `ims`",
        );
    }

    /// st1 (Encapsulation) builds a Type-1 ST NLRI; st2 (Decapsulation)
    /// builds a Type-2 ST NLRI carrying the Direct-segment MUP ext-comm. The
    /// RD / export-RTs / next-hop are applied later at the global export
    /// boundary, so the bare attr here carries only the route-specific ecom.
    #[test]
    fn st1_builds_t1st_st2_builds_t2st_with_ext_comm() {
        // ST1's downlink outer source is the UPF anchor (core-side) endpoint,
        // so a session with a core endpoint carries it as the ST1 source.
        let mut s1 = session("internet");
        s1.core_endpoint = Some("10.9.0.1".parse().unwrap());
        let (p1, st1, attr1) =
            build_mup_st_route(&s1, MupSrv6Direction::Encapsulation, None).unwrap();
        assert!(matches!(p1, MupPrefix::T1st { .. }), "st1 → Type-1 ST");
        assert!(attr1.ecom.is_none(), "st1 carries no ext-comm");
        assert_eq!(
            st1.and_then(|f| f.source),
            Some("10.9.0.1".parse().unwrap()),
            "st1 source is the UPF anchor (core) endpoint for the GTP4.E outer src",
        );
        // No core endpoint ⇒ no anchor source ⇒ the GTP encap can't be built.
        let (_p, st1_nosrc, _a) =
            build_mup_st_route(&session("internet"), MupSrv6Direction::Encapsulation, None)
                .unwrap();
        assert_eq!(
            st1_nosrc.and_then(|f| f.source),
            None,
            "st1 source is absent when the session has no core endpoint",
        );

        // ST2 needs a real core tunnel (endpoint + non-zero TEID); it never
        // borrows the access tunnel.
        let seg = RouteDistinguisher::from_str("100:1").unwrap();
        let mut s2 = session("internet");
        s2.core_endpoint = Some("10.9.0.1".parse().unwrap());
        s2.core_teid = 0x9999;
        let (p2, _st1, attr2) =
            build_mup_st_route(&s2, MupSrv6Direction::Decapsulation, Some(seg)).unwrap();
        assert!(matches!(p2, MupPrefix::T2st { .. }), "st2 → Type-2 ST");
        assert!(
            attr2.ecom.is_some(),
            "st2 carries the Direct-segment MUP ext-comm",
        );
        assert!(
            attr2.nexthop.is_none(),
            "next-hop applied at export, not here"
        );
    }
}

#[cfg(test)]
mod es_linkadd_resync_tests {
    //! The Type-2 ESI resync sites (`evpn_resync_macip_esi`) are all config
    //! handlers, but the port→segment binding also depends on link state:
    //! a segment whose `interface` names a link the RIB has not announced
    //! yet cannot resolve, so its MACs originate single-homed. Startup
    //! config replay races the link dump, making that ordering routine —
    //! the `RibRx::LinkAdd` arm must resync once the name resolves.

    use std::collections::VecDeque;
    use std::str::FromStr;

    use bgp_packet::{EvpnPrefix, RouteDistinguisher};
    use tokio::sync::mpsc;

    use super::super::inst::Bgp;
    use super::*;
    use crate::rib::MacAddr;
    use crate::rib::api::FdbEntry;

    const ESI1: [u8; 10] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99];

    fn arg_words(parts: &[&str]) -> Args {
        Args(
            parts
                .iter()
                .map(|s| (*s).to_string())
                .collect::<VecDeque<_>>(),
        )
    }

    fn fresh_bgp() -> Bgp {
        let (inbound_tx, _inbound_rx) = mpsc::unbounded_channel();
        let (_rib_rx_tx, rib_rx) = mpsc::unbounded_channel();
        let client = crate::rib::client::RibClient::new(
            inbound_tx,
            crate::rib::client::ProtoId::from_raw(0),
        );
        Box::leak(Box::new(_inbound_rx));
        let ctx = crate::context::ProtoContext::default_table(client);

        let (rib_tx, _rib_rx) = mpsc::unbounded_channel();
        let (rib_inbound_tx, _sub_inbound_rx) = mpsc::unbounded_channel();
        Box::leak(Box::new(_rib_rx));
        Box::leak(Box::new(_sub_inbound_rx));
        let next_proto_id = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(1));
        let subscriber =
            crate::config::RibSubscriber::for_test(rib_tx, rib_inbound_tx, next_proto_id);

        let (policy_tx, _policy_rx) = mpsc::unbounded_channel();
        Box::leak(Box::new(_policy_rx));
        Bgp::new(
            ctx,
            rib_rx,
            subscriber,
            policy_tx,
            None,
            None,
            tokio::sync::mpsc::channel(1).0,
        )
    }

    /// `vtep-source` is one of the inputs to `LocalRib::evpn_vteps`; setting
    /// and deleting it must keep the set current, or a router-id VTEP would
    /// still be rewritten to the session address (or kept after removal).
    #[tokio::test]
    async fn vtep_source_updates_evpn_vteps() {
        let mut bgp = fresh_bgp();
        let rid = std::net::Ipv4Addr::new(192, 0, 2, 1);
        bgp.router_id = rid;
        config_evpn_vtep_source(&mut bgp, arg_words(&["evpn", "192.0.2.1"]), ConfigOp::Set)
            .expect("set vtep-source");
        assert!(bgp.local_rib.evpn_vteps.contains(&IpAddr::V4(rid)));
        config_evpn_vtep_source(&mut bgp, arg_words(&["evpn"]), ConfigOp::Delete)
            .expect("delete vtep-source");
        assert!(bgp.local_rib.evpn_vteps.is_empty());
    }

    /// The ESI on the originated Type-2's selected Loc-RIB path.
    fn selected_esi(bgp: &Bgp) -> Option<[u8; 10]> {
        let rd = RouteDistinguisher::from_str("10.0.0.1:10").unwrap();
        let prefix = EvpnPrefix::MacIp {
            eth_tag: 0,
            mac: MacAddr::from_str("aa:bb:cc:dd:ee:01").unwrap().octets(),
            ip: None,
        };
        bgp.local_rib
            .evpn
            .get(&rd)
            .and_then(|t| t.selected.get(&prefix))
            .expect("the Type-2 must stay originated across the resync")
            .esi
    }

    /// The ESIs of the Ethernet Segment (Type-4) routes we originate.
    fn originated_es_esis(bgp: &Bgp) -> Vec<[u8; 10]> {
        bgp.local_rib
            .evpn
            .values()
            .flat_map(|t| t.selected.keys())
            .filter_map(|p| match p {
                EvpnPrefix::EthernetSeg { esi, .. } => Some(*esi),
                _ => None,
            })
            .collect()
    }

    /// A reserved or malformed ESI reaches the setter only from a startup
    /// config (a commit refuses it, `config::check`). It leaves the segment
    /// without an ESI: the previous one's routes are withdrawn and nothing
    /// is originated under ESI 0, the key of the E-Tree leaf-label route.
    #[tokio::test]
    async fn a_reserved_esi_leaves_the_segment_without_one() {
        let mut bgp = fresh_bgp();
        bgp.router_id = "10.0.0.1".parse().unwrap();
        let set_esi = |bgp: &mut Bgp, esi: &str| {
            config_ethernet_segment_esi(bgp, arg_words(&["evpn", "es1", esi]), ConfigOp::Set)
        };
        // The control: a segment's own ESI originates its Type-4.
        set_esi(&mut bgp, "00:11:22:33:44:55:66:77:88:99").unwrap();
        assert_eq!(bgp.ethernet_segments["es1"].esi, Some(ESI1));
        assert_eq!(originated_es_esis(&bgp), vec![ESI1]);

        for reserved in [
            "00:00:00:00:00:00:00:00:00:00",
            "ff:ff:ff:ff:ff:ff:ff:ff:ff:ff",
            "00:11:22",
        ] {
            set_esi(&mut bgp, reserved).unwrap();
            assert_eq!(bgp.ethernet_segments["es1"].esi, None, "{reserved}");
            assert_eq!(
                originated_es_esis(&bgp),
                Vec::<[u8; 10]>::new(),
                "{reserved}"
            );
            set_esi(&mut bgp, "00:11:22:33:44:55:66:77:88:99").unwrap();
            assert_eq!(originated_es_esis(&bgp), vec![ESI1]);
        }
    }

    /// Segment fully configured before the RIB announces its access-port
    /// link: the MAC originates single-homed, and the `RibRx::LinkAdd` arm
    /// must re-originate it under the segment ESI once the name resolves.
    #[tokio::test]
    async fn link_add_resolves_a_preconfigured_segment_port() {
        let mut bgp = fresh_bgp();
        bgp.advertise_all_vni = true;
        bgp.router_id = "10.0.0.1".parse().unwrap();
        // Segment fully configured; link `host0` not announced yet.
        config_ethernet_segment_interface(
            &mut bgp,
            arg_words(&["evpn", "es1", "host0"]),
            ConfigOp::Set,
        )
        .unwrap();
        config_ethernet_segment_esi(
            &mut bgp,
            arg_words(&["evpn", "es1", "00:11:22:33:44:55:66:77:88:99"]),
            ConfigOp::Set,
        )
        .unwrap();
        let entry = FdbEntry {
            ip: None,
            vni: 10,
            mac: MacAddr::from_str("aa:bb:cc:dd:ee:01").unwrap(),
            ifindex: 7,
            bridge_ifindex: 3,
            flags: 0,
            vxlan_local: None,
        };
        bgp.local_fdb
            .insert((entry.vni, entry.mac, entry.ip), entry.clone());
        bgp.evpn_originate_macip(&entry);
        assert_eq!(
            selected_esi(&bgp),
            None,
            "the segment's port is unresolvable — single-homed for now"
        );

        let link = crate::rib::Link {
            index: 7,
            name: "host0".to_string(),
            mtu: 1500,
            original_mtu: 1500,
            metric: 1,
            flags: Default::default(),
            link_type: crate::rib::LinkType::Ethernet,
            label: false,
            mac: None,
            addr4: Vec::new(),
            addr6: Vec::new(),
            master: None,
            vni: None,
            vrf_table: None,
            bridge: false,
            has_port: false,
            vxlan_local: None,
            vxlan_metadata: None,
            parent: None,
            vlan_id: None,
            mtu_error: None,
        };
        bgp.process_rib_msg(crate::rib::api::RibRx::LinkAdd(link));
        assert_eq!(
            selected_esi(&bgp),
            Some(ESI1),
            "LinkAdd must re-originate the port's MACs under the segment ESI"
        );
    }
}

#[cfg(test)]
mod transit_label_tests {
    //! `Bgp::transit_needed` / `reconcile_transit_labels`: a VPNv4 or
    //! Labeled-Unicast route reflector (iBGP, next-hop unchanged) must not
    //! mint transit labels or program swap ILMs; an Inter-AS Option B /
    //! Option C ASBR (eBGP, or iBGP with `next-hop-self`) must — including
    //! for the rows that arrived before the knob was set. Independent test
    //! module with its own mock channels, mirroring
    //! `next_hop_self_wiring_tests`.

    use std::collections::VecDeque;
    use std::net::Ipv4Addr;

    use bgp_packet::{
        BgpAttr, BgpNexthop, Ipv4Nlri, Ipv6Nlri, Label, RouteDistinguisher, Vpnv6Nexthop,
    };
    use tokio::sync::mpsc;

    use super::*;
    use crate::bgp::label_chunks::LabelChunks;
    use crate::bgp::route::BgpRibType;
    use crate::bgp::shard::ShardLabelPool;
    use crate::bgp::shard::ShardMsg;
    use crate::bgp::shard::msg::{LuNlri, ShardUpdateLu, ShardUpdateV4, ShardUpdateV6};
    use crate::rib::label_space::SharedLabelSpace;

    const VPNV4: AfiSafi = AfiSafi {
        afi: Afi::Ip,
        safi: Safi::MplsVpn,
    };
    const LU_V4: AfiSafi = AfiSafi {
        afi: Afi::Ip,
        safi: Safi::MplsLabel,
    };

    fn arg_words(parts: &[&str]) -> Args {
        Args(
            parts
                .iter()
                .map(|s| (*s).to_string())
                .collect::<VecDeque<_>>(),
        )
    }

    /// A `Bgp` whose RIB client channel is kept, so the test can observe
    /// the `IlmAdd` / `IlmDel` traffic the transit reconcile emits.
    fn fresh_bgp_observed() -> (Bgp, mpsc::UnboundedReceiver<crate::rib::client::RibInbound>) {
        let (client_tx, client_rx) = mpsc::unbounded_channel();
        let (_rib_rx_tx, rib_rx) = mpsc::unbounded_channel();
        let client =
            crate::rib::client::RibClient::new(client_tx, crate::rib::client::ProtoId::from_raw(0));
        let ctx = crate::context::ProtoContext::default_table(client);

        let (rib_tx, _rib_msg_rx) = mpsc::unbounded_channel();
        let (rib_inbound_tx, _sub_inbound_rx) = mpsc::unbounded_channel();
        Box::leak(Box::new(_rib_msg_rx));
        Box::leak(Box::new(_sub_inbound_rx));
        let next_proto_id = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(1));
        let subscriber =
            crate::config::RibSubscriber::for_test(rib_tx, rib_inbound_tx, next_proto_id);

        let (policy_tx, _policy_rx) = mpsc::unbounded_channel();
        Box::leak(Box::new(_policy_rx));
        let bgp = Bgp::new(
            ctx,
            rib_rx,
            subscriber,
            policy_tx,
            None,
            None,
            tokio::sync::mpsc::channel(1).0,
        );
        (bgp, client_rx)
    }

    /// AS 64512 with one VPNv4 neighbor; `remote_as` picks iBGP or eBGP.
    fn setup_vpnv4_peer(bgp: &mut Bgp, addr: &str, remote_as: &str) {
        config_global_asn(bgp, arg_words(&["64512"]), ConfigOp::Set).unwrap();
        config_peer(bgp, arg_words(&[addr]), ConfigOp::Set).unwrap();
        config_remote_as(bgp, arg_words(&[addr, remote_as]), ConfigOp::Set).unwrap();
        config_afi_safi(bgp, arg_words(&[addr, "vpnv4", "true"]), ConfigOp::Set).unwrap();
    }

    /// A received (iBGP) VPNv4 route for `prefix` under `rd`.
    fn vpnv4_update(rd: RouteDistinguisher, prefix: &str) -> ShardMsg {
        ShardMsg::UpdateV4(ShardUpdateV4 {
            ident: 1,
            rd: Some(rd),
            nlri: Ipv4Nlri {
                id: 0,
                prefix: prefix.parse().unwrap(),
            },
            peer_router_id: Ipv4Addr::new(10, 0, 0, 2),
            typ: BgpRibType::IBGP,
            from_client: false,
            peer_addr: None,
            attr: BgpAttr {
                nexthop: Some(BgpNexthop::Ipv4("10.0.0.2".parse().unwrap())),
                ..Default::default()
            },
            label: Some(Label::new(24, 0, true)),
            nexthop: None,
            enhe_egress: None,
            stale: false,
            nexthop_reachable: true,
            igp_metric: 0,
            vrf_transit_only: false,
            decision: None,
            compute_policy: true,
            aspa: crate::rpki::AspaState::Unverified,
            signalled: None,
        })
    }

    /// Every queued ILM message as `(is_add, label)`; other messages are
    /// ignored.
    fn drain_ilm(
        rx: &mut mpsc::UnboundedReceiver<crate::rib::client::RibInbound>,
    ) -> Vec<(bool, u32)> {
        let mut out = Vec::new();
        while let Ok(inbound) = rx.try_recv() {
            match inbound.msg {
                crate::rib::Message::IlmAdd { label, .. } => out.push((true, label)),
                crate::rib::Message::IlmDel { label, .. } => out.push((false, label)),
                _ => {}
            }
        }
        out.sort();
        out
    }

    fn local_label_of(bgp: &Bgp, rd: RouteDistinguisher, prefix: &str) -> Option<Option<u32>> {
        let prefix: ipnet::Ipv4Net = prefix.parse().unwrap();
        bgp.shard
            .v4vpn
            .get(&rd)
            .and_then(|t| t.0.get(&prefix))
            .and_then(|cands| cands.first())
            .map(|r| r.local_label)
    }

    // ---- VPNv6 twins (review finding #8) ------------------------------------

    const VPNV6: AfiSafi = AfiSafi {
        afi: Afi::Ip6,
        safi: Safi::MplsVpn,
    };

    fn setup_vpnv6_peer(bgp: &mut Bgp, addr: &str, remote_as: &str) {
        config_global_asn(bgp, arg_words(&["64512"]), ConfigOp::Set).unwrap();
        config_peer(bgp, arg_words(&[addr]), ConfigOp::Set).unwrap();
        config_remote_as(bgp, arg_words(&[addr, remote_as]), ConfigOp::Set).unwrap();
        config_afi_safi(bgp, arg_words(&[addr, "vpnv6", "true"]), ConfigOp::Set).unwrap();
    }

    /// A received (iBGP) VPNv6 route for `prefix` carrying the originating
    /// PE's service label 24 and its IPv6 next-hop.
    fn vpnv6_update(rd: RouteDistinguisher, prefix: &str) -> ShardMsg {
        vpnv6_update_from(1, rd, prefix)
    }

    fn vpnv6_update_from(ident: usize, rd: RouteDistinguisher, prefix: &str) -> ShardMsg {
        let nhop = Vpnv6Nexthop {
            rd,
            nhop: "2001:db8::2".parse().unwrap(),
        };
        let attr = BgpAttr {
            nexthop: Some(BgpNexthop::Vpnv6(nhop.clone())),
            ..Default::default()
        };
        ShardMsg::UpdateV6(ShardUpdateV6 {
            ident,
            rd: Some(rd),
            nlri: Ipv6Nlri {
                id: 0,
                prefix: prefix.parse().unwrap(),
            },
            peer_router_id: Ipv4Addr::new(10, 0, 0, 2),
            typ: BgpRibType::IBGP,
            from_client: false,
            peer_addr: None,
            attr: attr.clone(),
            label: Some(Label::new(24, 0, true)),
            nexthop: Some(crate::bgp::route::VpnNexthop::V6(nhop)),
            enhe_egress: None,
            stale: false,
            nexthop_reachable: true,
            igp_metric: 0,
            vrf_transit_only: false,
            // The v6 shard handler takes the inbound decision ready-made
            // (no `compute_policy` switch as on the v4 side).
            decision: Some(crate::bgp::route::PolicyDecision {
                attr,
                weight: 0,
                tag: 0,
            }),
            rpki: crate::rpki::Validity::default(),
        })
    }

    fn local_label_of_v6(bgp: &Bgp, rd: RouteDistinguisher, prefix: &str) -> Option<Option<u32>> {
        let prefix: ipnet::Ipv6Net = prefix.parse().unwrap();
        bgp.shard
            .v6vpn
            .get(&rd)
            .and_then(|t| t.0.get(&prefix))
            .and_then(|cands| cands.first())
            .map(|r| r.local_label)
    }

    /// Review finding #8: the VPNv6 twin of
    /// `reconcile_mints_and_releases_transit_labels_on_flip`. A VPNv6
    /// next-hop-self (Inter-AS Option B) transit must mint a per-(RD,
    /// prefix) local label for the rows it already holds, reconcile a
    /// swap ILM for each, mint at receive time while transit is on, and
    /// release everything when the knob goes — exactly what VPNv4 does.
    /// Pre-fix VPNv6 had no transit flag, no mint and no ILM: the ASBR
    /// re-advertised the received label behind its own next-hop.
    #[tokio::test]
    async fn reconcile_mints_and_releases_vpnv6_transit_labels_on_flip() {
        let (mut bgp, mut rx) = fresh_bgp_observed();
        let addr = "10.0.0.2";
        setup_vpnv6_peer(&mut bgp, addr, "64512");
        bgp.shard.labels = ShardLabelPool::with_test_space(1000);
        bgp.reconcile_transit_labels(false);
        assert!(
            !bgp.transit_needed(VPNV6),
            "a plain reflector is no transit"
        );
        let _ = drain_ilm(&mut rx);

        // Reflected route: no transit label, no ILM traffic.
        let rd = RouteDistinguisher::default();
        bgp.shard.handle(vpnv6_update(rd, "2001:db8:1::/64"));
        assert_eq!(local_label_of_v6(&bgp, rd, "2001:db8:1::/64"), Some(None));
        assert!(
            drain_ilm(&mut rx).is_empty(),
            "reflector must not touch the LFIB"
        );

        // The operator turns the reflector into an Option B transit for
        // VPNv6: the row already in the table is labelled and its ILM
        // reconciled (no transport resolves in this harness, so the
        // reconcile withdraws the ILM at the minted label — the point is
        // that it ran against that label).
        config_next_hop_self(&mut bgp, arg_words(&[addr, "vpnv6", "true"]), ConfigOp::Set).unwrap();
        assert!(bgp.transit_needed(VPNV6));
        bgp.reconcile_transit_labels(false);
        assert_eq!(
            local_label_of_v6(&bgp, rd, "2001:db8:1::/64"),
            Some(Some(1000)),
            "the VPNv6 row held before the flip is labelled"
        );
        assert_eq!(drain_ilm(&mut rx), vec![(false, 1000)]);

        // A route arriving while transit is on mints at receive time.
        bgp.shard.handle(vpnv6_update(rd, "2001:db8:2::/64"));
        assert_eq!(
            local_label_of_v6(&bgp, rd, "2001:db8:2::/64"),
            Some(Some(1001)),
            "a VPNv6 row received under transit is labelled at receive"
        );

        // Back to a plain reflector: both labels released, ILMs torn
        // down, rows cleared.
        config_next_hop_self(&mut bgp, arg_words(&[addr, "vpnv6"]), ConfigOp::Delete).unwrap();
        bgp.reconcile_transit_labels(false);
        assert!(!bgp.transit_needed(VPNV6));
        assert_eq!(local_label_of_v6(&bgp, rd, "2001:db8:1::/64"), Some(None));
        assert_eq!(local_label_of_v6(&bgp, rd, "2001:db8:2::/64"), Some(None));
        assert_eq!(drain_ilm(&mut rx), vec![(false, 1000), (false, 1001)]);

        // Steady state: a re-run with nothing flipped is a no-op.
        bgp.reconcile_transit_labels(false);
        assert!(drain_ilm(&mut rx).is_empty());
    }

    /// Drain a peer's writer channel: every `(next-hop, label)` of every
    /// VPNv6 MP_REACH NLRI sent (`addpath`: the NLRIs carry path-ids).
    fn sent_vpnv6(
        rx: &mut mpsc::UnboundedReceiver<bytes::BytesMut>,
        addpath: bool,
    ) -> Vec<(std::net::Ipv6Addr, u32)> {
        let mut opt = ParseOption::default();
        opt.add_path.entry(VPNV6).or_default().recv = addpath;
        let mut out = Vec::new();
        while let Ok(bytes) = rx.try_recv() {
            let (_, packet) = BgpPacket::parse_packet(&bytes, false, Some(opt.clone()))
                .expect("a well-formed UPDATE");
            let BgpPacket::Update(update) = packet else {
                continue;
            };
            if let Some(MpReachAttr::Vpnv6(reach)) = update.mp_update {
                for nlri in &reach.updates {
                    out.push((reach.nhop.nhop, nlri.label.label));
                }
            }
        }
        out
    }

    /// Review follow-up 2: the transit reconcile must refresh AddPath
    /// members too. The plain fan-out it used visits plain members only,
    /// so removing `next-hop-self` freed the labels and deleted the ILMs
    /// while AddPath members kept advertisements carrying them.
    #[tokio::test]
    async fn reconcile_refreshes_addpath_members_too() {
        use crate::bgp::peer::State;
        let (mut bgp, _rx) = fresh_bgp_observed();
        let addr = "10.0.0.2";
        setup_vpnv6_peer(&mut bgp, addr, "64512");
        let ident = bgp.peers.get(&addr.parse().unwrap()).unwrap().ident;
        let (ptx, mut prx) = mpsc::unbounded_channel();
        {
            let peer = bgp.peers.get_mut_by_idx(ident).unwrap();
            peer.state = State::Established;
            peer.reflector_client = true;
            peer.param.local_addr = Some("[2001:db8::1]:179".parse().unwrap());
            let key = CapMultiProtocol::new(&Afi::Ip6, &Safi::MplsVpn);
            let entry = peer.cap_map.entries.get_mut(&key).expect("pre-seeded");
            entry.send = true;
            entry.recv = true;
            peer.opt.add_path.insert(
                VPNV6,
                Direct {
                    send: true,
                    recv: false,
                },
            );
            peer.packet_tx = Some(ptx);
        }
        bgp.peers.membership_enroll(ident);
        assert_eq!(
            bgp.peers
                .established_addpath_idents(Afi::Ip6, Safi::MplsVpn),
            vec![ident]
        );
        bgp.shard.labels = ShardLabelPool::with_test_space(1000);

        // A row from another PE (slot 9), held while the reflector is plain.
        let rd = RouteDistinguisher::default();
        bgp.shard
            .handle(vpnv6_update_from(9, rd, "2001:db8:1::/64"));

        // Transit on: the AddPath member is refreshed with our label behind
        // our next-hop ...
        config_next_hop_self(&mut bgp, arg_words(&[addr, "vpnv6", "true"]), ConfigOp::Set).unwrap();
        bgp.reconcile_transit_labels(false);
        // VPNv6 sends are batched behind the advertisement-interval timer;
        // flush synchronously to read them.
        bgp.peers.get_mut_by_idx(ident).unwrap().flush_vpnv6();
        assert_eq!(
            sent_vpnv6(&mut prx, true),
            vec![("2001:db8::1".parse().unwrap(), 1000)],
            "the AddPath member is re-advertised our transit label"
        );

        // ... and transit off: refreshed back to PE1's label and next-hop,
        // so it never keeps an advertisement whose label we just freed.
        config_next_hop_self(&mut bgp, arg_words(&[addr, "vpnv6"]), ConfigOp::Delete).unwrap();
        bgp.reconcile_transit_labels(false);
        bgp.peers.get_mut_by_idx(ident).unwrap().flush_vpnv6();
        assert_eq!(
            sent_vpnv6(&mut prx, true),
            vec![("2001:db8::2".parse().unwrap(), 24)],
            "the AddPath member is re-advertised the received label"
        );
    }

    /// Add a second iBGP VPNv6 neighbor (the global ASN is already set).
    fn add_vpnv6_peer(bgp: &mut Bgp, addr: &str) {
        config_peer(bgp, arg_words(&[addr]), ConfigOp::Set).unwrap();
        config_remote_as(bgp, arg_words(&[addr, "64512"]), ConfigOp::Set).unwrap();
        config_afi_safi(bgp, arg_words(&[addr, "vpnv6", "true"]), ConfigOp::Set).unwrap();
    }

    /// Make a configured VPNv6 neighbor Established (a reflector client
    /// over an IPv6 session, VPNv6 negotiated, enrolled) with a writer
    /// channel to read what it is sent.
    fn establish_vpnv6_peer(
        bgp: &mut Bgp,
        addr: &str,
        addpath: bool,
    ) -> (usize, mpsc::UnboundedReceiver<bytes::BytesMut>) {
        use crate::bgp::peer::State;
        let ident = bgp.peers.get(&addr.parse().unwrap()).unwrap().ident;
        let (ptx, prx) = mpsc::unbounded_channel();
        {
            let peer = bgp.peers.get_mut_by_idx(ident).unwrap();
            peer.state = State::Established;
            peer.reflector_client = true;
            peer.param.local_addr = Some("[2001:db8::1]:179".parse().unwrap());
            let key = CapMultiProtocol::new(&Afi::Ip6, &Safi::MplsVpn);
            let entry = peer.cap_map.entries.get_mut(&key).expect("pre-seeded");
            entry.send = true;
            entry.recv = true;
            if addpath {
                peer.opt.add_path.insert(
                    VPNV6,
                    Direct {
                        send: true,
                        recv: false,
                    },
                );
            }
            peer.packet_tx = Some(ptx);
        }
        bgp.peers.membership_enroll(ident);
        (ident, prx)
    }

    /// Review follow-up 4: a neighbor-group `vpnv6 next-hop-self` change
    /// reaches its members through the inheritance sweep, which — like the
    /// direct handler — must queue the members whose effective value
    /// changed for the commit-end re-sync, since no transit flag flips
    /// while another peer keeps transit enabled.
    #[tokio::test]
    async fn group_next_hop_self_change_refreshes_the_members_vpnv6_rows() {
        use crate::bgp::neighbor_group::{
            config_neighbor_group_afi_safi_next_hop_self, config_neighbor_group_remote_as,
        };
        let (mut bgp, _rx) = fresh_bgp_observed();
        let a = "10.0.0.2";
        let b = "10.0.0.3";
        setup_vpnv6_peer(&mut bgp, a, "64512");
        // B is a member of group G (remote-as from the group), VPNv6 enabled.
        config_neighbor_group_remote_as(&mut bgp, arg_words(&["G", "64512"]), ConfigOp::Set)
            .unwrap();
        config_peer(&mut bgp, arg_words(&[b]), ConfigOp::Set).unwrap();
        config_peer_neighbor_group(&mut bgp, arg_words(&[b, "G"]), ConfigOp::Set).unwrap();
        config_afi_safi(&mut bgp, arg_words(&[b, "vpnv6", "true"]), ConfigOp::Set).unwrap();
        let (_a_ident, mut a_rx) = establish_vpnv6_peer(&mut bgp, a, false);
        let (b_ident, mut b_rx) = establish_vpnv6_peer(&mut bgp, b, false);

        // A is a transit from the start; the row is labelled at receive.
        config_next_hop_self(&mut bgp, arg_words(&[a, "vpnv6", "true"]), ConfigOp::Set).unwrap();
        bgp.shard.labels = ShardLabelPool::with_test_space(1000);
        bgp.reconcile_transit_labels(false);
        let rd = RouteDistinguisher::default();
        bgp.shard
            .handle(vpnv6_update_from(9, rd, "2001:db8:1::/64"));
        for ident in bgp.peers.idents() {
            bgp.peers.get_mut_by_idx(ident).unwrap().flush_vpnv6();
        }
        let _ = sent_vpnv6(&mut a_rx, false);
        let _ = sent_vpnv6(&mut b_rx, false);

        // The group turns next-hop-self on for vpnv6: B's effective value
        // changes, no transit flag flips (A keeps it on) — B must be
        // refreshed at commit end.
        config_neighbor_group_afi_safi_next_hop_self(
            &mut bgp,
            arg_words(&["G", "vpnv6", "true"]),
            ConfigOp::Set,
        )
        .unwrap();
        assert!(
            bgp.peers
                .get_by_idx(b_ident)
                .unwrap()
                .next_hop_self(Afi::Ip6, Safi::MplsVpn),
            "the group knob reached B"
        );
        bgp.reconcile_transit_labels(false);
        finish_commit_regroup(&mut bgp);
        for ident in bgp.peers.idents() {
            bgp.peers.get_mut_by_idx(ident).unwrap().flush_vpnv6();
        }
        assert_eq!(
            sent_vpnv6(&mut b_rx, false),
            vec![("2001:db8::1".parse().unwrap(), 1000)],
            "B is refreshed with our label behind our next-hop"
        );

        // And back off at the group.
        config_neighbor_group_afi_safi_next_hop_self(
            &mut bgp,
            arg_words(&["G", "vpnv6"]),
            ConfigOp::Delete,
        )
        .unwrap();
        bgp.reconcile_transit_labels(false);
        finish_commit_regroup(&mut bgp);
        for ident in bgp.peers.idents() {
            bgp.peers.get_mut_by_idx(ident).unwrap().flush_vpnv6();
        }
        assert_eq!(
            sent_vpnv6(&mut b_rx, false),
            vec![("2001:db8::2".parse().unwrap(), 24)],
            "B is refreshed with the received label behind the received next-hop"
        );
    }

    /// Review follow-up 7: joining (or leaving) a neighbor group whose
    /// `vpnv6 next-hop-self` opinion differs from the peer's current
    /// effective value changes that value through the inheritance in
    /// `config_peer_neighbor_group`, which — like the group and direct
    /// handlers — must queue the peer for the commit-end re-sync: with
    /// another peer keeping transit enabled no transit flag flips and the
    /// reconcile alone refreshes nothing.
    #[tokio::test]
    async fn joining_or_leaving_a_neighbor_group_refreshes_the_peers_vpnv6_rows() {
        use crate::bgp::neighbor_group::{
            config_neighbor_group_afi_safi_next_hop_self, config_neighbor_group_remote_as,
        };
        let (mut bgp, _rx) = fresh_bgp_observed();
        let a = "10.0.0.2";
        let b = "10.0.0.3";
        setup_vpnv6_peer(&mut bgp, a, "64512");
        add_vpnv6_peer(&mut bgp, b);
        // B's reflector-client role is CONFIGURED (not just stamped on the
        // peer): joining a group re-resolves every inherited knob, and an
        // unconfigured role would resolve to `false` and bounce the session.
        config_route_reflector(&mut bgp, arg_words(&[b, "true"]), ConfigOp::Set).unwrap();
        // Group G says next-hop-self for vpnv6; B is not a member yet.
        config_neighbor_group_remote_as(&mut bgp, arg_words(&["G", "64512"]), ConfigOp::Set)
            .unwrap();
        config_neighbor_group_afi_safi_next_hop_self(
            &mut bgp,
            arg_words(&["G", "vpnv6", "true"]),
            ConfigOp::Set,
        )
        .unwrap();
        let (_a_ident, mut a_rx) = establish_vpnv6_peer(&mut bgp, a, false);
        let (b_ident, mut b_rx) = establish_vpnv6_peer(&mut bgp, b, false);

        // A is a transit from the start; the row is labelled at receive.
        config_next_hop_self(&mut bgp, arg_words(&[a, "vpnv6", "true"]), ConfigOp::Set).unwrap();
        bgp.shard.labels = ShardLabelPool::with_test_space(1000);
        bgp.reconcile_transit_labels(false);
        let rd = RouteDistinguisher::default();
        bgp.shard
            .handle(vpnv6_update_from(9, rd, "2001:db8:1::/64"));
        for ident in bgp.peers.idents() {
            bgp.peers.get_mut_by_idx(ident).unwrap().flush_vpnv6();
        }
        let _ = sent_vpnv6(&mut a_rx, false);
        let _ = sent_vpnv6(&mut b_rx, false);

        // B joins G: its effective vpnv6 next-hop-self flips on, no transit
        // flag flips (A keeps it on) — B must be refreshed at commit end.
        config_peer_neighbor_group(&mut bgp, arg_words(&[b, "G"]), ConfigOp::Set).unwrap();
        assert!(
            bgp.peers
                .get_by_idx(b_ident)
                .unwrap()
                .next_hop_self(Afi::Ip6, Safi::MplsVpn),
            "joining the group flipped B's effective value"
        );
        assert!(
            bgp.peers
                .get_by_idx(b_ident)
                .unwrap()
                .state
                .is_established(),
            "B keeps its explicit remote-as and stays up"
        );
        bgp.reconcile_transit_labels(false);
        finish_commit_regroup(&mut bgp);
        for ident in bgp.peers.idents() {
            bgp.peers.get_mut_by_idx(ident).unwrap().flush_vpnv6();
        }
        assert_eq!(
            sent_vpnv6(&mut b_rx, false),
            vec![("2001:db8::1".parse().unwrap(), 1000)],
            "B is refreshed with our label behind our next-hop"
        );

        // B leaves G: back to the received pair.
        config_peer_neighbor_group(&mut bgp, arg_words(&[b]), ConfigOp::Delete).unwrap();
        assert!(
            !bgp.peers
                .get_by_idx(b_ident)
                .unwrap()
                .next_hop_self(Afi::Ip6, Safi::MplsVpn)
        );
        bgp.reconcile_transit_labels(false);
        finish_commit_regroup(&mut bgp);
        for ident in bgp.peers.idents() {
            bgp.peers.get_mut_by_idx(ident).unwrap().flush_vpnv6();
        }
        assert_eq!(
            sent_vpnv6(&mut b_rx, false),
            vec![("2001:db8::2".parse().unwrap(), 24)],
            "B is refreshed with the received label behind the received next-hop"
        );
    }

    /// Review follow-up 3: a `vpnv6 next-hop-self` change on one peer
    /// while ANOTHER peer keeps transit enabled flips no transit flag, so
    /// the reconcile re-advertises nothing — the changed peer must still be
    /// refreshed (our label behind our next-hop, or back to the received
    /// pair) at commit end. VPNv6 has no update groups and had no soft-out,
    /// so nothing refreshed it.
    #[tokio::test]
    async fn next_hop_self_change_on_a_second_peer_refreshes_its_vpnv6_rows() {
        let (mut bgp, _rx) = fresh_bgp_observed();
        let a = "10.0.0.2";
        let b = "10.0.0.3";
        setup_vpnv6_peer(&mut bgp, a, "64512");
        add_vpnv6_peer(&mut bgp, b);
        let (_a_ident, mut a_rx) = establish_vpnv6_peer(&mut bgp, a, false);
        let (b_ident, mut b_rx) = establish_vpnv6_peer(&mut bgp, b, false);

        // B is a transit from the start; the row is labelled at receive.
        config_next_hop_self(&mut bgp, arg_words(&[b, "vpnv6", "true"]), ConfigOp::Set).unwrap();
        bgp.shard.labels = ShardLabelPool::with_test_space(1000);
        bgp.reconcile_transit_labels(false);
        assert!(bgp.shard.vpn_v6_transit);
        let rd = RouteDistinguisher::default();
        bgp.shard
            .handle(vpnv6_update_from(9, rd, "2001:db8:1::/64"));
        assert_eq!(
            local_label_of_v6(&bgp, rd, "2001:db8:1::/64"),
            Some(Some(1000))
        );
        bgp.peers.get_mut_by_idx(b_ident).unwrap().flush_vpnv6();
        let _ = sent_vpnv6(&mut a_rx, false);
        let _ = sent_vpnv6(&mut b_rx, false);

        // A turns next-hop-self on: no flag flips (B keeps transit on), so
        // the reconcile is a no-op — the commit-end re-sync must refresh A.
        config_next_hop_self(&mut bgp, arg_words(&[a, "vpnv6", "true"]), ConfigOp::Set).unwrap();
        bgp.reconcile_transit_labels(false);
        finish_commit_regroup(&mut bgp);
        for ident in bgp.peers.idents() {
            bgp.peers.get_mut_by_idx(ident).unwrap().flush_vpnv6();
        }
        assert_eq!(
            sent_vpnv6(&mut a_rx, false),
            vec![("2001:db8::1".parse().unwrap(), 1000)],
            "A is refreshed with our label behind our next-hop"
        );

        // A turns it off again: refreshed back to the received pair.
        config_next_hop_self(&mut bgp, arg_words(&[a, "vpnv6"]), ConfigOp::Delete).unwrap();
        bgp.reconcile_transit_labels(false);
        finish_commit_regroup(&mut bgp);
        for ident in bgp.peers.idents() {
            bgp.peers.get_mut_by_idx(ident).unwrap().flush_vpnv6();
        }
        assert_eq!(
            sent_vpnv6(&mut a_rx, false),
            vec![("2001:db8::2".parse().unwrap(), 24)],
            "A is refreshed with the received label behind the received next-hop"
        );
    }

    /// Review follow-up 3: when the winner's next-hop becomes unreachable
    /// the selection is empty, and the swap ILM keyed on our transit label
    /// must be torn down — traffic arriving with that label has nowhere to
    /// go. `reconcile_swap_ilm(None)` used to leave it installed.
    #[tokio::test]
    async fn nht_loss_removes_the_vpnv6_swap_ilm() {
        let (mut bgp, mut rx) = fresh_bgp_observed();
        let addr = "10.0.0.2";
        setup_vpnv6_peer(&mut bgp, addr, "64512");
        config_next_hop_self(&mut bgp, arg_words(&[addr, "vpnv6", "true"]), ConfigOp::Set).unwrap();
        bgp.shard.labels = ShardLabelPool::with_test_space(1000);
        bgp.reconcile_transit_labels(false);
        let rd = RouteDistinguisher::default();
        bgp.shard.handle(vpnv6_update(rd, "2001:db8:1::/64"));
        assert_eq!(
            local_label_of_v6(&bgp, rd, "2001:db8:1::/64"),
            Some(Some(1000))
        );
        let _ = drain_ilm(&mut rx);

        // The winner's next-hop goes away.
        bgp.nht_reeval_dep(
            0,
            "2001:db8::2".parse().unwrap(),
            crate::bgp::nht::NexthopState::default(),
            crate::bgp::nht::NhtDep::V6vpn(rd, "2001:db8:1::/64".parse().unwrap()),
        );
        assert_eq!(
            drain_ilm(&mut rx),
            vec![(false, 1000)],
            "an empty selection tears the swap ILM down"
        );
    }

    /// Give the shard a label space whose dynamic range, 128 labels from
    /// 2000, another holder has taken whole: no chunk can be had until it
    /// lets go.
    fn full_label_space(bgp: &mut Bgp) -> SharedLabelSpace {
        let space = SharedLabelSpace::default();
        space.lock().set_dynamic(2000, 2127);
        space.lock().alloc("isis", 128).expect("the whole range");
        bgp.shard.labels = ShardLabelPool::new(LabelChunks::new(
            space.clone(),
            "bgp",
            bgp.ctx.rib.proto_id(),
        ));
        space
    }

    /// The VPNv6 twin of
    /// `forced_reconcile_labels_transit_rows_a_full_range_left_unlabelled`.
    #[tokio::test]
    async fn forced_reconcile_labels_vpnv6_transit_rows_a_full_range_left_unlabelled() {
        let (mut bgp, mut rx) = fresh_bgp_observed();
        let space = full_label_space(&mut bgp);
        let addr = "10.0.0.2";
        setup_vpnv6_peer(&mut bgp, addr, "64512");
        config_next_hop_self(&mut bgp, arg_words(&[addr, "vpnv6", "true"]), ConfigOp::Set).unwrap();
        bgp.reconcile_transit_labels(false);
        assert!(bgp.shard.vpn_v6_transit);

        // Transit on, but the range is full: the receive path cannot mint.
        let rd = RouteDistinguisher::default();
        bgp.shard.handle(vpnv6_update(rd, "2001:db8:1::/64"));
        assert_eq!(local_label_of_v6(&bgp, rd, "2001:db8:1::/64"), Some(None));
        let _ = drain_ilm(&mut rx);

        // Room again: a plain reconcile leaves the row (no flag flipped),
        // the forced one labels it.
        space.lock().release("isis", 2000, 128);
        bgp.reconcile_transit_labels(false);
        assert_eq!(local_label_of_v6(&bgp, rd, "2001:db8:1::/64"), Some(None));
        bgp.reconcile_transit_labels(true);
        assert_eq!(
            local_label_of_v6(&bgp, rd, "2001:db8:1::/64"),
            Some(Some(2000))
        );
        assert_eq!(drain_ilm(&mut rx), vec![(false, 2000)]);
    }

    /// The VPNv6 arm must be independent of the VPNv4 one: a VPNv4 transit
    /// labels no VPNv6 row and vice versa.
    #[tokio::test]
    async fn vpnv6_transit_is_armed_per_family() {
        let (mut bgp, mut rx) = fresh_bgp_observed();
        let addr = "10.0.0.2";
        setup_vpnv6_peer(&mut bgp, addr, "64512");
        config_afi_safi(&mut bgp, arg_words(&[addr, "vpnv4", "true"]), ConfigOp::Set).unwrap();
        bgp.shard.labels = ShardLabelPool::with_test_space(1000);
        let rd = RouteDistinguisher::default();
        bgp.shard.handle(vpnv4_update(rd, "10.1.0.0/30"));
        bgp.shard.handle(vpnv6_update(rd, "2001:db8:1::/64"));
        let _ = drain_ilm(&mut rx);

        // Only the VPNv6 knob: the VPNv6 row is labelled, the VPNv4 row is not.
        config_next_hop_self(&mut bgp, arg_words(&[addr, "vpnv6", "true"]), ConfigOp::Set).unwrap();
        bgp.reconcile_transit_labels(false);
        assert!(!bgp.transit_needed(VPNV4));
        assert!(bgp.transit_needed(VPNV6));
        assert_eq!(local_label_of(&bgp, rd, "10.1.0.0/30"), Some(None));
        assert_eq!(
            local_label_of_v6(&bgp, rd, "2001:db8:1::/64"),
            Some(Some(1000))
        );
        let _ = drain_ilm(&mut rx);

        // Add the VPNv4 knob: the VPNv4 row is labelled from the same pool.
        config_next_hop_self(&mut bgp, arg_words(&[addr, "vpnv4", "true"]), ConfigOp::Set).unwrap();
        bgp.reconcile_transit_labels(false);
        assert_eq!(local_label_of(&bgp, rd, "10.1.0.0/30"), Some(Some(1001)));
        assert_eq!(
            local_label_of_v6(&bgp, rd, "2001:db8:1::/64"),
            Some(Some(1000)),
            "the VPNv6 label is untouched by the VPNv4 flip"
        );
    }

    /// The transit need follows exactly the per-peer rule the advertise
    /// path (`vpnv4_service_label`) applies: rewritten next-hop ⇒ our
    /// label goes on the wire ⇒ we need the ILM behind it.
    #[tokio::test]
    async fn transit_needed_follows_peer_type_and_next_hop_knobs() {
        let (mut bgp, _rx) = fresh_bgp_observed();
        let addr = "10.0.0.2";
        setup_vpnv4_peer(&mut bgp, addr, "64512");
        assert!(
            !bgp.transit_needed(VPNV4),
            "iBGP reflector keeps the next-hop: no transit",
        );

        config_next_hop_self(&mut bgp, arg_words(&[addr, "vpnv4", "true"]), ConfigOp::Set).unwrap();
        assert!(bgp.transit_needed(VPNV4), "iBGP + next-hop-self = Option B");
        config_next_hop_self(&mut bgp, arg_words(&[addr, "vpnv4"]), ConfigOp::Delete).unwrap();
        assert!(!bgp.transit_needed(VPNV4));

        config_remote_as(&mut bgp, arg_words(&[addr, "65001"]), ConfigOp::Set).unwrap();
        assert!(
            bgp.transit_needed(VPNV4),
            "eBGP rewrites the next-hop by default"
        );
        config_next_hop_unchanged(&mut bgp, arg_words(&[addr, "vpnv4", "true"]), ConfigOp::Set)
            .unwrap();
        assert!(
            !bgp.transit_needed(VPNV4),
            "eBGP + next-hop-unchanged passes label and next-hop through",
        );
        config_next_hop_unchanged(&mut bgp, arg_words(&[addr, "vpnv4"]), ConfigOp::Delete).unwrap();
        assert!(bgp.transit_needed(VPNV4));

        config_afi_safi(
            &mut bgp,
            arg_words(&[addr, "vpnv4", "false"]),
            ConfigOp::Set,
        )
        .unwrap();
        assert!(
            !bgp.transit_needed(VPNV4),
            "family off: nothing is advertised"
        );
    }

    /// Flipping the reflector into a transit labels the rows it already
    /// holds (and reconciles their ILMs); flipping back releases them.
    #[tokio::test]
    async fn reconcile_mints_and_releases_transit_labels_on_flip() {
        let (mut bgp, mut rx) = fresh_bgp_observed();
        let addr = "10.0.0.2";
        setup_vpnv4_peer(&mut bgp, addr, "64512");
        bgp.shard.labels = ShardLabelPool::with_test_space(1000);
        bgp.reconcile_transit_labels(false);
        assert!(!bgp.shard.vpn_v4_transit);
        let _ = drain_ilm(&mut rx);

        // Reflected route: no transit label, no ILM traffic.
        let rd = RouteDistinguisher::default();
        bgp.shard.handle(vpnv4_update(rd, "10.1.0.0/30"));
        assert_eq!(local_label_of(&bgp, rd, "10.1.0.0/30"), Some(None));
        assert!(
            drain_ilm(&mut rx).is_empty(),
            "reflector must not touch the LFIB"
        );

        // The operator turns the reflector into an Option B transit: the
        // row already in the table is labelled and its ILM reconciled.
        // (No transport has resolved in this harness, so the reconcile
        // withdraws the ILM at the minted label rather than installing
        // it — the point is that it ran against that label.)
        config_next_hop_self(&mut bgp, arg_words(&[addr, "vpnv4", "true"]), ConfigOp::Set).unwrap();
        bgp.reconcile_transit_labels(false);
        assert!(bgp.shard.vpn_v4_transit);
        assert_eq!(local_label_of(&bgp, rd, "10.1.0.0/30"), Some(Some(1000)));
        assert_eq!(drain_ilm(&mut rx), vec![(false, 1000)]);

        // A route arriving while transit is on mints at receive time.
        bgp.shard.handle(vpnv4_update(rd, "10.2.0.0/30"));
        assert_eq!(local_label_of(&bgp, rd, "10.2.0.0/30"), Some(Some(1001)));

        // Back to a plain reflector: both labels released, ILMs torn
        // down, rows cleared.
        config_next_hop_self(&mut bgp, arg_words(&[addr, "vpnv4"]), ConfigOp::Delete).unwrap();
        bgp.reconcile_transit_labels(false);
        assert!(!bgp.shard.vpn_v4_transit);
        assert_eq!(local_label_of(&bgp, rd, "10.1.0.0/30"), Some(None));
        assert_eq!(local_label_of(&bgp, rd, "10.2.0.0/30"), Some(None));
        assert_eq!(drain_ilm(&mut rx), vec![(false, 1000), (false, 1001)]);

        // Steady state: a re-run with nothing flipped is a no-op.
        bgp.reconcile_transit_labels(false);
        assert!(drain_ilm(&mut rx).is_empty());
    }

    /// The ILM deletions and label-chunk releases sent to the RIB, in
    /// the order sent.
    fn drain_label_msgs(
        rx: &mut mpsc::UnboundedReceiver<crate::rib::client::RibInbound>,
    ) -> Vec<String> {
        let mut out = Vec::new();
        while let Ok(inbound) = rx.try_recv() {
            match inbound.msg {
                crate::rib::Message::IlmDel { label, .. } => out.push(format!("del {label}")),
                crate::rib::Message::LabelBlockRelease { proto, start, size } => {
                    out.push(format!("release {proto} {start}+{size}"))
                }
                _ => {}
            }
        }
        out
    }

    /// The shard's transit labels come from a chunk of the RIB's label
    /// space (`Bgp::new` wires it); once every label in the chunk is
    /// free, it goes back on the RIB client channel behind the ILM
    /// deletions for those labels, and not while one is in use.
    #[tokio::test]
    async fn a_drained_transit_chunk_goes_back_behind_its_ilm_deletions() {
        let (mut bgp, mut rx) = fresh_bgp_observed();
        let addr = "10.0.0.2";
        setup_vpnv4_peer(&mut bgp, addr, "64512");
        config_next_hop_self(&mut bgp, arg_words(&[addr, "vpnv4", "true"]), ConfigOp::Set).unwrap();
        bgp.reconcile_transit_labels(false);
        assert!(bgp.shard.vpn_v4_transit);

        let rd = RouteDistinguisher::default();
        bgp.shard.handle(vpnv4_update(rd, "10.1.0.0/30"));
        assert_eq!(local_label_of(&bgp, rd, "10.1.0.0/30"), Some(Some(24000)));
        assert_eq!(
            bgp.rib_subscriber.label_space().lock().held_blocks(),
            vec![(
                crate::spf::label_block::LabelBlock::new(24000, 128),
                "bgp".to_string()
            )],
            "a 128-label chunk of the RIB's label space"
        );
        let _ = drain_label_msgs(&mut rx);
        bgp.label_chunk_upkeep();
        assert!(drain_label_msgs(&mut rx).is_empty(), "label 24000 in use");

        config_next_hop_self(&mut bgp, arg_words(&[addr, "vpnv4"]), ConfigOp::Delete).unwrap();
        bgp.reconcile_transit_labels(false);
        bgp.label_chunk_upkeep();
        assert_eq!(
            drain_label_msgs(&mut rx),
            vec!["del 24000", "release bgp 24000+128"],
            "the chunk goes back after its ILM deletion"
        );
    }

    /// Transit rows received while the dynamic range was full carry no
    /// label (the mint returned `None`); a forced reconcile labels them
    /// once there is room.
    #[tokio::test]
    async fn forced_reconcile_labels_transit_rows_a_full_range_left_unlabelled() {
        let (mut bgp, mut rx) = fresh_bgp_observed();
        let space = full_label_space(&mut bgp);
        let addr = "10.0.0.2";
        setup_vpnv4_peer(&mut bgp, addr, "64512");
        config_next_hop_self(&mut bgp, arg_words(&[addr, "vpnv4", "true"]), ConfigOp::Set).unwrap();
        bgp.reconcile_transit_labels(false);
        assert!(bgp.shard.vpn_v4_transit);

        // Transit on, but the range is full: the receive path cannot mint.
        let rd = RouteDistinguisher::default();
        bgp.shard.handle(vpnv4_update(rd, "10.1.0.0/30"));
        assert_eq!(local_label_of(&bgp, rd, "10.1.0.0/30"), Some(None));
        let _ = drain_ilm(&mut rx);

        space.lock().release("isis", 2000, 128);
        bgp.reconcile_transit_labels(false);
        assert_eq!(local_label_of(&bgp, rd, "10.1.0.0/30"), Some(None));
        bgp.reconcile_transit_labels(true);
        assert_eq!(local_label_of(&bgp, rd, "10.1.0.0/30"), Some(Some(2000)));
        assert_eq!(drain_ilm(&mut rx), vec![(false, 2000)]);
    }

    /// A transit mint that found the range full leaves BGP starved in the
    /// label space; when the RIB says room returned
    /// (`RibRx::LocalLabelsFreed`), the rows that went without are
    /// labelled. Nothing else would label them: BGP already holds its
    /// block, so no grant comes, and the transit flags have not changed.
    #[tokio::test]
    async fn room_returning_labels_transit_rows_a_full_range_left_unlabelled() {
        let (mut bgp, mut rx) = fresh_bgp_observed();
        let space = full_label_space(&mut bgp);
        let addr = "10.0.0.2";
        setup_vpnv4_peer(&mut bgp, addr, "64512");
        config_next_hop_self(&mut bgp, arg_words(&[addr, "vpnv4", "true"]), ConfigOp::Set).unwrap();
        bgp.reconcile_transit_labels(false);

        let rd = RouteDistinguisher::default();
        bgp.shard.handle(vpnv4_update(rd, "10.1.0.0/30"));
        assert_eq!(local_label_of(&bgp, rd, "10.1.0.0/30"), Some(None));
        assert_eq!(
            space.lock().take_starved(),
            [bgp.ctx.rib.proto_id()].into(),
            "the RIB is to tell BGP when room returns"
        );
        let _ = drain_ilm(&mut rx);

        space.lock().release("isis", 2000, 128);
        bgp.process_rib_msg(crate::rib::api::RibRx::LocalLabelsFreed);
        assert_eq!(local_label_of(&bgp, rd, "10.1.0.0/30"), Some(Some(2000)));
        assert_eq!(drain_ilm(&mut rx), vec![(false, 2000)]);

        // Not starved: being told again changes nothing.
        bgp.process_rib_msg(crate::rib::api::RibRx::LocalLabelsFreed);
        assert!(drain_ilm(&mut rx).is_empty());
    }

    /// AS 64512 with one `label-v4` neighbor; `remote_as` picks iBGP/eBGP.
    fn setup_lu_peer(bgp: &mut Bgp, addr: &str, remote_as: &str) {
        config_global_asn(bgp, arg_words(&["64512"]), ConfigOp::Set).unwrap();
        config_peer(bgp, arg_words(&[addr]), ConfigOp::Set).unwrap();
        config_remote_as(bgp, arg_words(&[addr, remote_as]), ConfigOp::Set).unwrap();
        config_afi_safi(bgp, arg_words(&[addr, "label-v4", "true"]), ConfigOp::Set).unwrap();
    }

    /// A received (iBGP) IPv4 Labeled-Unicast route for `prefix`.
    fn lu_update(prefix: &str) -> ShardMsg {
        ShardMsg::UpdateLu(ShardUpdateLu {
            ident: 1,
            nlri: LuNlri::V4(Ipv4Nlri {
                id: 0,
                prefix: prefix.parse().unwrap(),
            }),
            peer_router_id: Ipv4Addr::new(10, 0, 0, 2),
            typ: BgpRibType::IBGP,
            from_client: false,
            peer_addr: None,
            attr: BgpAttr {
                nexthop: Some(BgpNexthop::Ipv4("10.0.0.2".parse().unwrap())),
                ..Default::default()
            },
            received_label: Label::new(24, 0, true),
            stale: false,
            nexthop_reachable: true,
            igp_metric: 0,
        })
    }

    fn lu_local_label_of(bgp: &Bgp, prefix: &str) -> Option<Option<u32>> {
        let prefix: ipnet::Ipv4Net = prefix.parse().unwrap();
        bgp.shard
            .v4lu
            .0
            .get(&prefix)
            .and_then(|cands| cands.first())
            .map(|r| r.local_label)
    }

    /// A transit label freed while another row went without — the range
    /// holding the one chunk, full — goes to that row at the event's label
    /// upkeep. The chunk stays held, so the RIB sends no word that room
    /// returned; and the freed label's `IlmDel` went out first.
    #[tokio::test]
    async fn a_freed_transit_label_goes_to_a_row_that_went_without() {
        let (mut bgp, mut rx) = fresh_bgp_observed();
        let space = SharedLabelSpace::default();
        space.lock().set_dynamic(2000, 2127);
        bgp.shard.labels = ShardLabelPool::new(LabelChunks::new(
            space.clone(),
            "bgp",
            bgp.ctx.rib.proto_id(),
        ));
        let addr = "10.0.0.2";
        setup_lu_peer(&mut bgp, addr, "64512");
        config_next_hop_self(
            &mut bgp,
            arg_words(&[addr, "label-v4", "true"]),
            ConfigOp::Set,
        )
        .unwrap();
        bgp.reconcile_transit_labels(false);
        assert!(bgp.shard.lu_v4_transit);

        for i in 0..128 {
            bgp.shard.handle(lu_update(&format!("10.1.{i}.0/24")));
        }
        assert_eq!(lu_local_label_of(&bgp, "10.1.5.0/24"), Some(Some(2005)));
        bgp.shard.handle(lu_update("10.2.0.0/24"));
        assert_eq!(
            lu_local_label_of(&bgp, "10.2.0.0/24"),
            Some(None),
            "the chunk is full"
        );
        bgp.label_chunk_upkeep();
        assert_eq!(lu_local_label_of(&bgp, "10.2.0.0/24"), Some(None));
        let _ = drain_label_msgs(&mut rx);

        // 10.1.5.0/24 goes: its label is free, its chunk still held.
        let nlri = Ipv4Nlri {
            id: 0,
            prefix: "10.1.5.0/24".parse().unwrap(),
        };
        {
            let (mut top, peers) = crate::bgp::peer::advertise_top(&mut bgp);
            crate::bgp::route::route_labelv4_withdraw(1, &nlri, &mut top, peers, false);
        }
        assert_eq!(lu_local_label_of(&bgp, "10.1.5.0/24"), None);
        assert_eq!(drain_label_msgs(&mut rx), vec!["del 2005"]);
        bgp.label_chunk_upkeep();
        assert_eq!(lu_local_label_of(&bgp, "10.2.0.0/24"), Some(Some(2005)));
        assert_eq!(space.lock().held_blocks().len(), 1, "the chunk stays");
    }

    /// Labeled-Unicast follows `route_update_labelv4`'s rule: eBGP always
    /// rewrites the next-hop (no `next-hop-unchanged` exemption), iBGP
    /// only with `next-hop-self`.
    #[tokio::test]
    async fn lu_transit_needed_follows_peer_type_and_next_hop_self() {
        let (mut bgp, _rx) = fresh_bgp_observed();
        let addr = "10.0.0.2";
        setup_lu_peer(&mut bgp, addr, "64512");
        assert!(!bgp.transit_needed(LU_V4), "iBGP LU reflector: no transit");
        assert!(!bgp.transit_needed(VPNV4), "vpnv4 not even enabled");

        config_next_hop_self(
            &mut bgp,
            arg_words(&[addr, "label-v4", "true"]),
            ConfigOp::Set,
        )
        .unwrap();
        assert!(
            bgp.transit_needed(LU_V4),
            "iBGP + next-hop-self = Option C ASBR→PE"
        );
        config_next_hop_self(&mut bgp, arg_words(&[addr, "label-v4"]), ConfigOp::Delete).unwrap();
        assert!(!bgp.transit_needed(LU_V4));

        config_remote_as(&mut bgp, arg_words(&[addr, "65001"]), ConfigOp::Set).unwrap();
        assert!(bgp.transit_needed(LU_V4), "eBGP LU always rewrites");
        config_next_hop_unchanged(
            &mut bgp,
            arg_words(&[addr, "label-v4", "true"]),
            ConfigOp::Set,
        )
        .unwrap();
        assert!(
            bgp.transit_needed(LU_V4),
            "next-hop-unchanged does not apply to the LU advertise rule",
        );

        config_afi_safi(
            &mut bgp,
            arg_words(&[addr, "label-v4", "false"]),
            ConfigOp::Set,
        )
        .unwrap();
        assert!(
            !bgp.transit_needed(LU_V4),
            "family off: nothing is advertised"
        );
    }

    /// The LU flip walks `v4lu`: rows already held get a label and an ILM
    /// reconcile when the reflector becomes a transit, and lose both when
    /// it stops being one.
    #[tokio::test]
    async fn lu_reconcile_mints_and_releases_transit_labels_on_flip() {
        let (mut bgp, mut rx) = fresh_bgp_observed();
        let addr = "10.0.0.2";
        setup_lu_peer(&mut bgp, addr, "64512");
        bgp.shard.labels = ShardLabelPool::with_test_space(3000);
        bgp.reconcile_transit_labels(false);
        assert!(!bgp.shard.lu_v4_transit);
        let _ = drain_ilm(&mut rx);

        bgp.shard.handle(lu_update("10.1.0.0/24"));
        assert_eq!(lu_local_label_of(&bgp, "10.1.0.0/24"), Some(None));
        assert!(
            drain_ilm(&mut rx).is_empty(),
            "LU reflector must not touch the LFIB"
        );

        config_next_hop_self(
            &mut bgp,
            arg_words(&[addr, "label-v4", "true"]),
            ConfigOp::Set,
        )
        .unwrap();
        bgp.reconcile_transit_labels(false);
        assert!(bgp.shard.lu_v4_transit);
        assert!(!bgp.shard.vpn_v4_transit, "other families untouched");
        assert_eq!(lu_local_label_of(&bgp, "10.1.0.0/24"), Some(Some(3000)));
        assert_eq!(drain_ilm(&mut rx), vec![(false, 3000)]);

        bgp.shard.handle(lu_update("10.2.0.0/24"));
        assert_eq!(lu_local_label_of(&bgp, "10.2.0.0/24"), Some(Some(3001)));

        config_next_hop_self(&mut bgp, arg_words(&[addr, "label-v4"]), ConfigOp::Delete).unwrap();
        bgp.reconcile_transit_labels(false);
        assert!(!bgp.shard.lu_v4_transit);
        assert_eq!(lu_local_label_of(&bgp, "10.1.0.0/24"), Some(None));
        assert_eq!(lu_local_label_of(&bgp, "10.2.0.0/24"), Some(None));
        assert_eq!(drain_ilm(&mut rx), vec![(false, 3000), (false, 3001)]);
    }
}

#[cfg(test)]
mod service_label_tests {
    //! Per-object MPLS labels (VRF, EVI, ESI, VPWS) from BGP's service-label
    //! chunks (docs/design/mpls-label-allocation.md §5.2, phase 5b): taken
    //! at configuration, waiting with the range full until room returns,
    //! and given back behind the ILM deletions for them. Driven through
    //! the EVI config handlers: an EVI under `encapsulation mpls` takes a
    //! label and installs its decap ILM.

    use tokio::sync::mpsc;

    use super::*;
    use crate::bgp::label_chunks::LabelChunks;
    use crate::rib::label_space::SharedLabelSpace;
    use crate::spf::label_block::LabelBlock;

    fn arg_words(parts: &[&str]) -> Args {
        Args(parts.iter().map(|s| s.to_string()).collect())
    }

    /// A fresh instance, and the RIB channel its service ILMs and service
    /// chunk releases go out on (`rib_subscriber`).
    fn fresh_bgp() -> (Bgp, mpsc::UnboundedReceiver<crate::rib::Message>) {
        let (client_tx, client_rx) = mpsc::unbounded_channel();
        Box::leak(Box::new(client_rx));
        let (_rib_rx_tx, rib_rx) = mpsc::unbounded_channel();
        let client =
            crate::rib::client::RibClient::new(client_tx, crate::rib::client::ProtoId::from_raw(0));
        let ctx = crate::context::ProtoContext::default_table(client);
        let (rib_tx, rib_msg_rx) = mpsc::unbounded_channel();
        let (rib_inbound_tx, inbound_rx) = mpsc::unbounded_channel();
        Box::leak(Box::new(inbound_rx));
        let next_proto_id = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(1));
        let subscriber =
            crate::config::RibSubscriber::for_test(rib_tx, rib_inbound_tx, next_proto_id);
        let (policy_tx, policy_rx) = mpsc::unbounded_channel();
        Box::leak(Box::new(policy_rx));
        let mut bgp = Bgp::new(
            ctx,
            rib_rx,
            subscriber,
            policy_tx,
            None,
            None,
            tokio::sync::mpsc::channel(1).0,
        );
        config_evpn_encapsulation(&mut bgp, arg_words(&["evpn", "mpls"]), ConfigOp::Set).unwrap();
        (bgp, rib_msg_rx)
    }

    fn add_evi(bgp: &mut Bgp, evi: u32) {
        config_evi(bgp, arg_words(&["evpn", &evi.to_string()]), ConfigOp::Set).unwrap();
    }

    fn del_evi(bgp: &mut Bgp, evi: u32) {
        config_evi(
            bgp,
            arg_words(&["evpn", &evi.to_string()]),
            ConfigOp::Delete,
        )
        .unwrap();
    }

    fn evi_label(bgp: &Bgp, evi: u32) -> Option<u32> {
        bgp.evpn_evis.get(&evi).and_then(|cfg| cfg.label)
    }

    /// The ILM messages and label-chunk releases sent to the RIB, in the
    /// order sent.
    fn label_msgs(rx: &mut mpsc::UnboundedReceiver<crate::rib::Message>) -> Vec<String> {
        let mut out = Vec::new();
        while let Ok(msg) = rx.try_recv() {
            match msg {
                crate::rib::Message::IlmAdd { label, .. } => out.push(format!("add {label}")),
                crate::rib::Message::IlmDel { label, .. } => out.push(format!("del {label}")),
                crate::rib::Message::LabelBlockRelease { proto, start, size } => {
                    out.push(format!("release {proto} {start}+{size}"))
                }
                _ => {}
            }
        }
        out
    }

    /// Give the service labels a label space of their own, its dynamic
    /// range 128 labels from 2000.
    fn small_space(bgp: &mut Bgp) -> SharedLabelSpace {
        let space = SharedLabelSpace::default();
        space.lock().set_dynamic(2000, 2127);
        bgp.service_labels = LabelChunks::new(space.clone(), "bgp", bgp.ctx.rib.proto_id());
        space
    }

    /// An object has its label the moment it is configured — no block
    /// request, no label-0 stand-in — from a 128-label chunk of the RIB's
    /// label space.
    #[tokio::test]
    async fn an_evi_has_its_label_at_once_from_a_chunk() {
        let (mut bgp, mut rx) = fresh_bgp();
        add_evi(&mut bgp, 100);
        add_evi(&mut bgp, 200);
        assert_eq!(evi_label(&bgp, 100), Some(24000));
        assert_eq!(evi_label(&bgp, 200), Some(24001));
        assert_eq!(label_msgs(&mut rx), vec!["add 24000", "add 24001"]);
        assert_eq!(
            bgp.rib_subscriber.label_space().lock().held_blocks(),
            vec![(LabelBlock::new(24000, 128), "bgp".to_string())]
        );
    }

    /// A chunk whose labels are all free goes back at the event's label
    /// upkeep, on the channel the ILM deletions went out on, after them;
    /// not while a label in it is in use.
    #[tokio::test]
    async fn a_drained_service_chunk_goes_back_behind_its_ilm_deletions() {
        let (mut bgp, mut rx) = fresh_bgp();
        add_evi(&mut bgp, 100);
        add_evi(&mut bgp, 200);
        let _ = label_msgs(&mut rx);
        del_evi(&mut bgp, 100);
        bgp.label_chunk_upkeep();
        assert_eq!(label_msgs(&mut rx), vec!["del 24000"], "24001 in use");
        del_evi(&mut bgp, 200);
        bgp.label_chunk_upkeep();
        assert_eq!(
            label_msgs(&mut rx),
            vec!["del 24001", "release bgp 24000+128"]
        );
    }

    /// With the range full an object goes without, and BGP is left starved
    /// in the label space; when the RIB says room returned, it has its
    /// label.
    #[tokio::test]
    async fn with_the_range_full_a_service_label_waits_until_room_returns() {
        let (mut bgp, mut rx) = fresh_bgp();
        let space = small_space(&mut bgp);
        space.lock().alloc("isis", 128).expect("the whole range");
        add_evi(&mut bgp, 100);
        assert_eq!(evi_label(&bgp, 100), None);
        assert_eq!(space.lock().take_starved(), [bgp.ctx.rib.proto_id()].into());
        let _ = label_msgs(&mut rx);

        space.lock().release("isis", 2000, 128);
        bgp.process_rib_msg(crate::rib::api::RibRx::LocalLabelsFreed);
        assert_eq!(evi_label(&bgp, 100), Some(2000));
        assert_eq!(label_msgs(&mut rx), vec!["add 2000"]);
    }

    /// A service label freed while another object went without — the
    /// range holding the one chunk, full — goes to that object at the
    /// event's label upkeep: the chunk stays held, so the RIB sends no
    /// word. The freed label's ILM deletion goes first.
    #[tokio::test]
    async fn a_freed_service_label_goes_to_an_object_that_went_without() {
        let (mut bgp, mut rx) = fresh_bgp();
        let space = small_space(&mut bgp);
        for evi in 1..=128 {
            add_evi(&mut bgp, evi);
        }
        assert_eq!(evi_label(&bgp, 5), Some(2004));
        add_evi(&mut bgp, 999);
        assert_eq!(evi_label(&bgp, 999), None, "the chunk is full");
        bgp.label_chunk_upkeep();
        assert_eq!(evi_label(&bgp, 999), None);
        let _ = label_msgs(&mut rx);

        del_evi(&mut bgp, 5);
        bgp.label_chunk_upkeep();
        assert_eq!(evi_label(&bgp, 999), Some(2004));
        assert_eq!(label_msgs(&mut rx), vec!["del 2004", "add 2004"]);
        assert_eq!(space.lock().held_blocks().len(), 1, "the chunk stays");
    }
}
