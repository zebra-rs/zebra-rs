//! BGP interface-keyed neighbor runtime (IPv6 unnumbered).
//!
//! Stores the operator-typed `interface-neighbor` config and the
//! ifindex-resolution machinery. Peer materialization on RA arrival
//! is driven by [`super::inst::Bgp`]'s NdEvent subscription arm.

use std::collections::BTreeMap;
use std::net::Ipv6Addr;
use std::time::Instant;

use super::Bgp;
use super::peer::{Peer, PeerType};
use super::peer_key::{PeerKey, PeerOrigin};
use crate::config::{Args, ConfigOp};

/// `remote-as` may be a numeric AS or one of the FRR-style
/// shortcuts `external` / `internal`. `internal` resolves to the local
/// ASN at materialization time. `external` materializes with the
/// placeholder `remote_as = 0` and sets
/// [`super::peer::PeerConfig::remote_as_external`]: the peer still dials,
/// and each OPEN is accepted from any AS but ours, which then becomes
/// `remote_as` (`process_open`).
#[derive(Debug, Default, Clone, PartialEq, Eq, Copy)]
pub enum RemoteAsSpec {
    #[default]
    Unset,
    Asn(u32),
    External,
    Internal,
}

impl RemoteAsSpec {
    /// Materialize the spec against the local ASN. Returns `None` if
    /// the spec is `Unset` — the caller defers peer creation until
    /// the operator types `remote-as` (or a referenced
    /// `neighbor-group` carries one).
    pub fn materialize(&self, local_as: u32) -> Option<u32> {
        match self {
            Self::Unset => None,
            Self::Asn(a) => Some(*a),
            Self::Internal => Some(local_as),
            // External: actual remote AS is learned from OPEN. Use 0
            // as the placeholder; fsm_bgp_open backfills.
            Self::External => Some(0),
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct InterfaceNeighborCfg {
    pub neighbor_group: Option<String>,
    pub remote_as: RemoteAsSpec,
    /// Session timers typed on the interface-neighbor. Held here — not
    /// only on the peer — because an interface-neighbor is configurable
    /// before its peer exists: materialization waits for the link and a
    /// resolvable remote-as. [`materialize`] copies this onto the peer
    /// it creates; the callbacks below additionally write through to an
    /// already-materialized peer.
    pub timer: super::timer::Config,
}

/// Resolved remote-as for an interface-neighbor plus a hint about
/// where the value came from. The provenance bit lets
/// [`materialize_peer`] stamp the inheritance flag on the synthesized
/// peer so the reactive sweep in
/// [`super::neighbor_group::config_neighbor_group_remote_as`] picks
/// it up later.
struct ResolvedRemoteAs {
    asn: u32,
    inherited_from_group: bool,
}

/// Resolve the interface-neighbor's remote-as with provenance. Returns
/// `None` when neither the per-cfg spec nor the referenced group
/// supplies one.
fn resolve_remote_as_with_source(
    bgp: &Bgp,
    cfg: &InterfaceNeighborCfg,
) -> Option<ResolvedRemoteAs> {
    if let Some(asn) = cfg.remote_as.materialize(bgp.asn) {
        return Some(ResolvedRemoteAs {
            asn,
            inherited_from_group: false,
        });
    }
    let asn = super::neighbor_group::group_remote_as(bgp, cfg.neighbor_group.as_ref()?)?;
    Some(ResolvedRemoteAs {
        asn,
        inherited_from_group: true,
    })
}

/// Materialize a Peer for `interface-neighbor IFNAME` once an RA has
/// surfaced its link-local. Returns the index assigned by PeerMap
/// (or `None` if config gates aren't satisfied — silent so the caller
/// can simply retry on the next RA).
pub fn materialize_peer(
    bgp: &mut Bgp,
    name: &str,
    ifindex: u32,
    link_local: Ipv6Addr,
) -> Option<usize> {
    materialize(bgp, name, ifindex, Some(link_local))
}

/// Materialize a dormant Peer for `interface-neighbor IFNAME` before
/// any RA has surfaced the remote link-local. The address stays
/// unspecified and the FSM is left alone (`peer.start()` gates on a
/// dialable address), so the peer is operator-visible state only:
/// `show bgp summary` / `show bgp neighbor` list the configured
/// neighbor as Idle even when the remote node has never been up,
/// matching FRR. The RA path ([`materialize_peer`]) upgrades it in
/// place. `None` when no link of that name exists (not announced by
/// RIB yet, or deleted since) or the config gates (resolvable
/// remote-as) aren't satisfied — callers simply retry on the next
/// config/link event.
pub fn materialize_dormant(bgp: &mut Bgp, name: &str) -> Option<usize> {
    let ifindex = bgp.live_link_index(name)?;
    materialize(bgp, name, ifindex, None)
}

/// Whether the interface peer on `ifindex` is the one materialized for
/// `name`. An ifindex can change hands: `link_index_by_name` keeps a
/// deleted or renamed link's last ifindex, which another link may now
/// hold.
fn is_peer_of(bgp: &Bgp, ifindex: u32, name: &str) -> bool {
    bgp.peers
        .get_by_key(&PeerKey::Interface(ifindex))
        .is_some_and(|p| p.ifname.as_deref() == Some(name))
}

/// The ifindex of the peer materialized for `name`, if it exists. The
/// name resolves through `link_index_by_name`, so a peer kept on a
/// deleted link is still reached, but not one another name has since
/// materialized on that ifindex.
fn own_peer_ifindex(bgp: &Bgp, name: &str) -> Option<u32> {
    let ifindex = *bgp.link_index_by_name.get(name)?;
    is_peer_of(bgp, ifindex, name).then_some(ifindex)
}

/// Give a neighbor that has just been given its address, or another one,
/// the key of its `tcp-ao`: a key is resolved for, and put on the
/// listener under, an address. Until then the neighbor waits
/// (`Peer::ao_key_pending`).
fn resolve_ao_key(bgp: &mut Bgp, ident: usize) {
    let has_ao = |peer: &Peer| peer.config.transport.ao_config.is_some();
    if bgp.peers.get_by_idx(ident).is_some_and(has_ao) {
        super::config::apply_ao_refresh_all(bgp);
    }
}

fn materialize(
    bgp: &mut Bgp,
    name: &str,
    ifindex: u32,
    link_local: Option<Ipv6Addr>,
) -> Option<usize> {
    let cfg = bgp.interface_neighbors.get(name)?.clone();
    let resolved = resolve_remote_as_with_source(bgp, &cfg)?;

    // Already materialized? Possibly refresh the address, but leave
    // the FSM alone — except a dormant peer (materialized at config
    // time, address still unspecified), which gets its first kick here.
    let listen_fd_v6 = bgp.listen_fd_v6;
    if let Some(existing) = bgp.peers.get_mut_by_key(&PeerKey::Interface(ifindex)) {
        let ident = existing.ident;
        if let Some(link_local) = link_local {
            let incoming: std::net::IpAddr = link_local.into();
            let unspecified =
                matches!(existing.address, std::net::IpAddr::V6(a) if a.is_unspecified());
            // RA stickiness: adopt the RA's source address only when
            // the peer has no address yet (dormant) or no session is
            // riding the current one. A peer holding several
            // link-locals can alternate its RA source between them —
            // rewriting a live session's identity on every RA
            // desynchronizes it from the TCP session underneath and
            // from show/clear lookups. If the peer genuinely
            // renumbered, the dead session clears via hold-timer /
            // TCP reset and the next RA re-points us then.
            if unspecified
                || (existing.address != incoming
                    && existing.state != super::peer::State::Established)
            {
                // The listener has the TCP-AO key under the old address.
                if existing.address != incoming
                    && let Some(fd) = listen_fd_v6
                {
                    super::auth::sync_listener_ao(
                        fd,
                        existing.address,
                        &mut existing.last_ao_installed,
                        None,
                    );
                }
                existing.address = incoming;
            }
            nd_mark_refreshed(existing, Instant::now());
            // No-op on a running peer (`start()` gates on `!active`);
            // a dormant one leaves Idle now that it can dial.
            existing.start();
        }
        // The `existing` borrow ends above; reconcile BFD now that the
        // address may have been upgraded from `::` to the RA-learned
        // link-local. `bfd_apply_ident` reads the remote and egress
        // ifindex straight off the peer, so this is what finally
        // subscribes (or re-keys) the session. The ND-materialize path
        // is otherwise the one BFD reconcile trigger that never fires —
        // config / `RibRx::AddrAdd` / `LinkDel` all route through
        // `bfd_reconcile_all` — which left unnumbered peers with either
        // no session or a stale `::` one that transmits nothing. Only on
        // an RA upgrade (a dormant→dormant refresh changes nothing).
        if link_local.is_some() {
            let _ = super::config::bfd_apply_ident(bgp, ident);
            resolve_ao_key(bgp, ident);
        }
        return Some(ident);
    }

    let address: std::net::IpAddr = match link_local {
        Some(link_local) => link_local.into(),
        None => Ipv6Addr::UNSPECIFIED.into(),
    };
    let mut peer = Peer::new(
        0,
        bgp.asn,
        bgp.router_id,
        resolved.asn,
        address,
        bgp.hostname(),
        bgp.tx.clone(),
        bgp.ctx.clone(),
    );
    peer.tracing_instance = bgp.tracing.clone();
    peer.ptx = bgp.ptx.clone();
    // `Peer::new` defaults to IBGP; derive the session type from the
    // resolved remote-as like the addressed-neighbor and group-sweep
    // paths do — it drives admin distance (20 vs 200), the eBGP
    // AS_PATH egress rules, and the TTL convention. An `external`
    // placeholder (asn 0 until the OPEN supplies it) is eBGP by
    // definition.
    peer.peer_type = session_type(cfg.remote_as, resolved.asn, bgp.asn);
    peer.origin = PeerOrigin::Interface { ifindex };
    // The operator-facing identity for show/clear output and lookups
    // (`show bgp summary`, `show bgp neighbor i1`, …) — the
    // link-local in `address` is not something the operator can name.
    peer.ifname = Some(name.to_string());
    // Required for the kernel connect(2) to a fe80:: target —
    // SocketAddrV6 without a scope_id returns EINVAL. The connect
    // path in `peer_start_connection` reads this back out and
    // builds the SocketAddrV6 accordingly.
    peer.scope_id = Some(ifindex);
    // Record the ND discovery timestamp only when an RA-learned
    // link-local is being set (not for dormant pre-RA peers).
    if link_local.is_some() {
        nd_mark_discovered(&mut peer, Instant::now());
    }
    // Stamp the group back-reference whenever the cfg carries one —
    // it drives every inheritable attribute (afi-safi today), not just
    // remote-as, so the reactive sweeps on group changes can find this
    // peer. `remote_as_inherited` still records which side supplied
    // the ASN: the remote-as sweep must leave a per-cfg spec alone
    // (it additionally consults the interface-neighbor cfg for the
    // `external`-placeholder case — see `sweep_peers_for_group`).
    peer.config.neighbor_group = cfg.neighbor_group.clone();
    // Session timers typed on the interface-neighbor. Must land before
    // `peer.start()` below: the idle-hold timer it arms reads
    // `config.timer.idle_hold_time`.
    peer.config.timer = cfg.timer.clone();
    if resolved.inherited_from_group {
        peer.config.remote_as_inherited = true;
    }
    peer.config.remote_as_external = cfg.remote_as == RemoteAsSpec::External;
    bgp.peers.insert_with_key(PeerKey::Interface(ifindex), peer);

    // Resolve everything the group supplies (the MP family set for
    // the first OPEN — e.g. `afi-safi ipv6 enabled true` for an
    // unnumbered IPv6 session — plus the whole-session knobs). Runs
    // AFTER insert because the apply ritual may arm timers that
    // capture `peer.ident`; the bounce flag is irrelevant for a
    // freshly materialized Idle peer.
    let peer = bgp.peers.get_mut_by_key(&PeerKey::Interface(ifindex))?;
    let _ = super::neighbor_group::apply_inherited(&bgp.neighbor_groups, &bgp.policy_tx, peer);

    // Kick the FSM. `peer.start()` arms the idle-hold timer which
    // fires Event::Start → fsm_start → peer_start_connection. The
    // timer captures `peer.ident`, so it must run AFTER insert (which
    // assigns the real ident). The gates inside start()
    // (`Peer::is_dialable`) also require a specified address, so a peer
    // materialized without a link-local (no RA yet) stays dormant in
    // Idle here; the RA path upgrades it in place. A `remote-as
    // external` peer dials with the AS still unknown.
    peer.start();
    let ident = peer.ident;
    // Reconcile BFD for the freshly materialized peer (the `peer` borrow
    // ends above). `bfd_apply_ident` no-ops while the address is still
    // unspecified (dormant create) and subscribes the real single-hop
    // session — pinned to this interface's ifindex — when the peer was
    // created straight from an RA (`materialize_peer`).
    let _ = super::config::bfd_apply_ident(bgp, ident);
    resolve_ao_key(bgp, ident);
    Some(ident)
}

/// Stamp the initial ND discovery fields on a freshly created
/// interface-keyed peer. Called exactly once — on the create path
/// when a link-local is available (`link_local.is_some()`).
///
/// Extracted so unit tests can exercise the field-update semantics
/// on a plain `Peer` without constructing a full `Bgp`.
fn nd_mark_discovered(peer: &mut super::peer::Peer, now: Instant) {
    peer.nd_discovered_at = Some(now);
    peer.nd_refreshed_at = Some(now);
    peer.nd_event_count = 1;
}

/// Update the ND refresh timestamp on an already-materialized
/// interface-keyed peer when a subsequent RA arrives with a
/// (possibly new) link-local.
///
/// `nd_discovered_at` is intentionally left unchanged — it records
/// the first event only.
fn nd_mark_refreshed(peer: &mut super::peer::Peer, now: Instant) {
    // If the peer was created dormant (no RA yet), treat this first
    // RA as the discovery event so both timestamps are set.
    if peer.nd_discovered_at.is_none() {
        peer.nd_discovered_at = Some(now);
    }
    peer.nd_refreshed_at = Some(now);
    peer.nd_event_count = peer.nd_event_count.saturating_add(1);
}

/// `set router bgp interface-neighbor <name>` — list-key callback.
pub fn config_interface_neighbor(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let name = args.string()?;
    match op {
        ConfigOp::Set => {
            bgp.interface_neighbors.entry(name.clone()).or_default();
            // Become operator-visible right away when the interface
            // already exists and a remote-as resolves (via a group
            // bound before this key arrived) — no RA required for the
            // neighbor to appear in `show bgp summary`.
            materialize_dormant(bgp, &name);
        }
        ConfigOp::Delete => {
            // Take the cfg out first so we can tear the peer (if any)
            // down without holding a borrow.
            bgp.interface_neighbors.remove(&name);
            if let Some(ifindex) = own_peer_ifindex(bgp, &name) {
                teardown_peer(bgp, ifindex);
            }
        }
        _ => {}
    }
    Some(())
}

/// Drop the interface-keyed peer on `ifindex`, if any. Withdraw
/// everything the peer contributed (Loc-RIB, main RIB / kernel FIB,
/// MP_UNREACH fan-out to other peers) before dropping it — mirrors the
/// addressed `neighbor <addr>` delete path in `config.rs`. Without this
/// the peer's ENHE-installed v4 routes outlive the neighbor in the
/// kernel.
fn teardown_peer(bgp: &mut Bgp, ifindex: u32) {
    let peer_idx = bgp
        .peers
        .get_by_key(&PeerKey::Interface(ifindex))
        .map(|p| p.ident);
    if let Some(peer_idx) = peer_idx {
        let mut bgp_ref = super::peer::BgpTop {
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
        super::route::route_clean(peer_idx, &mut bgp_ref, &mut bgp.peers, bgp.shards.as_ref());
        // Update-groups live outside `PeerMap`: the removal below
        // purges the membership index by construction, but the group
        // member sets need an explicit detach or the dead ident
        // lingers there.
        super::update_group::detach(&mut bgp.update_groups, &mut bgp.peers, peer_idx);
        // Release the peer's BFD session and the policy watches the
        // neighbor-group inheritance registered before it leaves the map.
        super::config::bfd_release_ident(bgp, peer_idx);
        super::config::policy_release_ident(bgp, peer_idx);
        bgp.bmp_peer_removed(peer_idx);
    }
    bgp.peers.remove_by_key(&PeerKey::Interface(ifindex));
    if bgp.networks.any_waits() && !bgp.commit_open {
        bgp.networks_reconcile();
    }
}

/// `RibRx::LinkAdd` moved `name` off ifindex `old`: the link was deleted
/// and re-created under the same name. Peers are keyed by the ifindex
/// they materialized on, so the peer on `old` would otherwise linger,
/// re-dialing a link that is gone, and the config delete (which
/// resolves `name` through the current map) could no longer reach it.
/// Tear it down so the new ifindex holds the only peer. Only a peer
/// materialized for `name` is touched.
pub fn remove_old_ifindex_peer(bgp: &mut Bgp, name: &str, old: u32) {
    if is_peer_of(bgp, old, name) {
        teardown_peer(bgp, old);
    }
}

/// `RibRx::LinkAdd` gave `ifindex` to `name`, but the peer on it was
/// materialized for another name: the link was renamed, or a deleted
/// link's ifindex was reused. `name` would otherwise adopt that peer,
/// with the other name's remote-as, group and timers. Tear it down;
/// the other name materializes again once a link of that name exists.
pub fn remove_other_name_peer(bgp: &mut Bgp, ifindex: u32, name: &str) {
    let other = bgp
        .peers
        .get_by_key(&PeerKey::Interface(ifindex))
        .is_some_and(|p| p.ifname.as_deref() != Some(name));
    if other {
        teardown_peer(bgp, ifindex);
    }
}

/// `set router bgp interface-neighbor <name> neighbor-group <group>`.
pub fn config_interface_neighbor_neighbor_group(
    bgp: &mut Bgp,
    mut args: Args,
    op: ConfigOp,
) -> Option<()> {
    let name = args.string()?;
    let new_ref = match op {
        ConfigOp::Set => Some(args.string()?),
        ConfigOp::Delete => None,
        _ => return Some(()),
    };
    bgp.interface_neighbors
        .entry(name.clone())
        .or_default()
        .neighbor_group = new_ref.clone();

    // Propagate the (re)binding to an already-materialized peer so the
    // group-driven attributes re-resolve against the new reference.
    // Scope: the inheritable attribute set only — the peer's remote-as
    // keeps its materialization-time value, matching how a per-cfg
    // `remote-as` change is also picked up only on the next
    // materialization.
    let mut stop: Option<usize> = None;
    if let Some(ifindex) = own_peer_ifindex(bgp, &name)
        && let Some(peer) = bgp.peers.get_mut_by_key(&PeerKey::Interface(ifindex))
    {
        peer.config.neighbor_group = new_ref;
        let outcome =
            super::neighbor_group::apply_inherited(&bgp.neighbor_groups, &bgp.policy_tx, peer);
        if outcome.bounce {
            stop = Some(peer.ident);
        }
    }
    if let Some(ident) = stop {
        bgp.stop_peer(ident);
    }
    // The (re)bound group may supply the remote-as this neighbor was
    // missing — an unmaterialized cfg becomes a dormant peer now. A
    // no-op when the peer above already exists or the gates still
    // aren't satisfied.
    materialize_dormant(bgp, &name);
    Some(())
}

/// `set router bgp interface-neighbor <name> remote-as <ASN|external|internal>`.
pub fn config_interface_neighbor_remote_as(
    bgp: &mut Bgp,
    mut args: Args,
    op: ConfigOp,
) -> Option<()> {
    let name = args.string()?;
    let entry = bgp.interface_neighbors.entry(name.clone()).or_default();
    match op {
        ConfigOp::Set => {
            let raw = args.string()?;
            let spec = match raw.as_str() {
                "external" => RemoteAsSpec::External,
                "internal" => RemoteAsSpec::Internal,
                numeric => RemoteAsSpec::Asn(numeric.parse().ok()?),
            };
            let changed = entry.remote_as != spec;
            entry.remote_as = spec;
            if changed {
                apply_remote_as(bgp, &name, spec);
            }
            // remote-as usually completes the config (it arrives after
            // the list-key callback in a commit) — surface the dormant
            // peer so the neighbor shows up before any RA.
            materialize_dormant(bgp, &name);
        }
        ConfigOp::Delete => entry.remote_as = RemoteAsSpec::Unset,
        _ => {}
    }
    Some(())
}

/// The session type for a resolved remote-as. `external` is eBGP by
/// definition, whatever the placeholder AS compares equal to.
fn session_type(spec: RemoteAsSpec, asn: u32, local_as: u32) -> PeerType {
    if spec != RemoteAsSpec::External && asn == local_as {
        PeerType::IBGP
    } else {
        PeerType::EBGP
    }
}

/// A changed `remote-as` on an interface-neighbor that already has a
/// peer, applied as the addressed `neighbor <addr> remote-as` callback
/// applies it: the new AS (or `external`'s placeholder) and session type,
/// and a dial if the peer can now be dialed. A running session keeps
/// going; its next OPEN is judged by the new spec. Without this the
/// peer kept the spec it was created with.
fn apply_remote_as(bgp: &mut Bgp, name: &str, spec: RemoteAsSpec) {
    let local_as = bgp.asn;
    let Some(asn) = spec.materialize(local_as) else {
        return;
    };
    let Some(peer) = interface_peer_mut(bgp, name) else {
        return;
    };
    // A session past its OPEN keeps the AS that OPEN carried when the
    // spec turns `external`: it is the neighbor's real AS, and the
    // placeholder would leave the live session showing (and comparing
    // against) AS 0. A peer without one takes the placeholder.
    let validated = matches!(
        peer.state,
        super::peer::State::OpenConfirm | super::peer::State::Established
    );
    if !(spec == RemoteAsSpec::External && validated) {
        peer.remote_as = asn;
    }
    peer.config.remote_as_external = spec == RemoteAsSpec::External;
    peer.config.remote_as_inherited = false;
    peer.peer_type = session_type(spec, asn, local_as);
    peer.start();
    let ident = peer.ident;
    // BFD infers its hop mode from the session type.
    let _ = super::config::bfd_apply_ident(bgp, ident);
}

/// The peer an `interface-neighbor <name>` materialized into, if it
/// exists yet. The timers callbacks below stage onto the
/// interface-neighbor config unconditionally and write through here, so
/// a live edit behaves like the addressed `neighbor <addr> timers …`
/// path; before the link or the first RA there is simply no peer, and
/// [`materialize`] picks the staged value up when it builds one.
///
/// A plain accessor shared by the four callbacks, in the shape of the
/// `vrf_entry` / `neighbor_entry` helpers the per-VRF timers callbacks
/// share.
fn interface_peer_mut<'a>(bgp: &'a mut Bgp, name: &str) -> Option<&'a mut Peer> {
    let ifindex = own_peer_ifindex(bgp, name)?;
    bgp.peers.get_mut_by_key(&PeerKey::Interface(ifindex))
}

/// `set router bgp interface-neighbor <name> timers hold-time <SECS>`.
///
/// Argument consumption mirrors the addressed `timers` callbacks: the
/// value is parsed on Delete too, because a leaf delete carries it.
pub fn config_interface_neighbor_hold_time(
    bgp: &mut Bgp,
    mut args: Args,
    op: ConfigOp,
) -> Option<()> {
    let name = args.string()?;
    let hold_time: u16 = args.u16()?;
    let value = if op.is_set() { Some(hold_time) } else { None };

    bgp.interface_neighbors
        .entry(name.clone())
        .or_default()
        .timer
        .hold_time = value;
    if let Some(peer) = interface_peer_mut(bgp, &name) {
        peer.config.timer.hold_time = value;
    }
    Some(())
}

/// `set router bgp interface-neighbor <name> timers idle-hold-time <SECS>`.
///
/// The one leaf whose current value is already captured in a running
/// timer, so — like the addressed callback — it drops and re-arms it.
pub fn config_interface_neighbor_idle_hold_time(
    bgp: &mut Bgp,
    mut args: Args,
    op: ConfigOp,
) -> Option<()> {
    let name = args.string()?;
    let idle_hold_time: u16 = args.u16()?;
    let value = if op.is_set() {
        Some(idle_hold_time)
    } else {
        None
    };

    bgp.interface_neighbors
        .entry(name.clone())
        .or_default()
        .timer
        .idle_hold_time = value;
    if let Some(peer) = interface_peer_mut(bgp, &name) {
        peer.config.timer.idle_hold_time = value;
        // Gate the re-arm on the same dialability condition
        // `Peer::start()` uses: an interface-neighbor peer materialized
        // before its first RA sits at `address == ::`, and
        // `update_timers` does not re-check that, so an ungated re-arm
        // would drive such a peer into `fsm_start` and dial the
        // unspecified address.
        if peer.is_dialable() {
            peer.timer.idle_hold_timer = None;
            super::timer::update_timers(peer);
        }
    }
    Some(())
}

/// `set router bgp interface-neighbor <name> timers connect-retry-time <SECS>`.
pub fn config_interface_neighbor_connect_retry_time(
    bgp: &mut Bgp,
    mut args: Args,
    op: ConfigOp,
) -> Option<()> {
    let name = args.string()?;
    let connect_retry_time: u16 = args.u16()?;
    let value = if op.is_set() {
        Some(connect_retry_time)
    } else {
        None
    };

    bgp.interface_neighbors
        .entry(name.clone())
        .or_default()
        .timer
        .connect_retry_time = value;
    if let Some(peer) = interface_peer_mut(bgp, &name) {
        peer.config.timer.connect_retry_time = value;
    }
    Some(())
}

/// `set router bgp interface-neighbor <name> timers advertisement-interval <SECS>`.
pub fn config_interface_neighbor_advertisement_interval(
    bgp: &mut Bgp,
    mut args: Args,
    op: ConfigOp,
) -> Option<()> {
    let name = args.string()?;
    let adv_interval: u16 = args.u16()?;
    let value = if op.is_set() {
        Some(adv_interval)
    } else {
        None
    };

    bgp.interface_neighbors
        .entry(name.clone())
        .or_default()
        .timer
        .min_adv_interval = value;
    if let Some(peer) = interface_peer_mut(bgp, &name) {
        peer.config.timer.min_adv_interval = value;
    }
    Some(())
}

/// Empty initialiser for the per-Bgp interface-neighbor map.
pub fn empty_map() -> BTreeMap<String, InterfaceNeighborCfg> {
    BTreeMap::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn materialize_asn_returns_numeric() {
        assert_eq!(RemoteAsSpec::Asn(65001).materialize(64512), Some(65001));
    }

    #[test]
    fn materialize_internal_returns_local_as() {
        assert_eq!(RemoteAsSpec::Internal.materialize(64512), Some(64512));
    }

    #[test]
    fn materialize_external_returns_zero_placeholder() {
        // OPEN backfills the real value; 0 keeps the peer at
        // `remote_as = 0` until then.
        assert_eq!(RemoteAsSpec::External.materialize(64512), Some(0));
    }

    #[test]
    fn materialize_unset_returns_none() {
        assert_eq!(RemoteAsSpec::Unset.materialize(64512), None);
    }

    /// Build a minimal Peer suitable for testing nd_mark_* helpers.
    /// Uses a parked channel and a no-RIB context — no sockets are
    /// opened and no timers fire during these synchronous tests.
    fn make_peer() -> super::super::peer::Peer {
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        Box::leak(Box::new(rx));
        super::super::peer::Peer::new(
            0,
            65001,
            "1.1.1.1".parse().unwrap(),
            65002,
            "fe80::1".parse::<std::net::IpAddr>().unwrap(),
            None,
            tx,
            crate::context::ProtoContext::default_table_no_rib(),
        )
    }

    /// After `nd_mark_discovered`: count == 1, both timestamps set
    /// and equal.
    #[test]
    fn nd_mark_discovered_sets_all_three_fields() {
        let mut peer = make_peer();
        assert!(peer.nd_discovered_at.is_none());
        assert_eq!(peer.nd_event_count, 0);

        let t0 = Instant::now();
        nd_mark_discovered(&mut peer, t0);

        assert_eq!(peer.nd_event_count, 1);
        assert_eq!(peer.nd_discovered_at, Some(t0));
        assert_eq!(peer.nd_refreshed_at, Some(t0));
    }

    /// After a subsequent `nd_mark_refreshed`: count increments,
    /// `nd_refreshed_at` advances, `nd_discovered_at` stays.
    #[test]
    fn nd_mark_refreshed_increments_count_and_updates_refresh_only() {
        let mut peer = make_peer();
        let t0 = Instant::now();
        nd_mark_discovered(&mut peer, t0);

        // Simulate a later RA arriving.
        let t1 = t0 + std::time::Duration::from_secs(60);
        nd_mark_refreshed(&mut peer, t1);

        assert_eq!(peer.nd_event_count, 2);
        // Discovery timestamp must not change.
        assert_eq!(peer.nd_discovered_at, Some(t0));
        // Refresh timestamp must advance.
        assert_eq!(peer.nd_refreshed_at, Some(t1));
    }

    /// A dormant peer (created at config time, no RA yet) has all
    /// three fields at their zero values. When its first RA arrives
    /// via `nd_mark_refreshed`, both timestamps are set (treating
    /// the first refresh as discovery).
    #[test]
    fn nd_mark_refreshed_on_dormant_peer_sets_discovered_at() {
        let mut peer = make_peer();
        // Dormant: no RA yet.
        assert!(peer.nd_discovered_at.is_none());
        assert_eq!(peer.nd_event_count, 0);

        let t0 = Instant::now();
        nd_mark_refreshed(&mut peer, t0);

        assert_eq!(peer.nd_event_count, 1);
        assert_eq!(peer.nd_discovered_at, Some(t0));
        assert_eq!(peer.nd_refreshed_at, Some(t0));
    }
}
