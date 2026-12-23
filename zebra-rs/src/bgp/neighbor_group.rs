//! IOS-XR-style BGP `neighbor-group` (zebra-bgp-neighbor-group.yang).
//!
//! Storage + the resolver shared by every peer-materialization path
//! that may inherit from a group: static peers (`config_peer_neighbor_group`),
//! IPv6 unnumbered (`interface_neighbor::materialize_peer`), and dynamic
//! peers (`peer::try_dynamic_accept`). The surface inherits `remote-as`
//! and per-family `afi-safi <name> enabled` toggles; per-peer overrides
//! win — via the [`super::peer::PeerConfig::remote_as_inherited`] flag
//! for `remote-as`, and via the explicit-statement record
//! [`super::peer::PeerConfig::mp_explicit`] for `afi-safi`.
//!
//! Group mutations are reactive, but the two attributes propagate
//! differently:
//! - `remote-as` changes sweep every peer with a matching
//!   `config.neighbor_group` reference and bounce affected sessions
//!   (the FSM must renegotiate with the new ASN) — see
//!   [`config_neighbor_group_remote_as`].
//! - `afi-safi` changes recompute the peers' effective MP set
//!   ([`effective_mp`]) and bounce any Established member — an AFI/SAFI is
//!   a Multiprotocol capability fixed at OPEN time, so the FSM must
//!   renegotiate (the same `Event::Stop` `clear bgp … hard` uses). Like
//!   the per-neighbor `afi-safi <name> enabled` knob; a member still
//!   coming up carries the change in its first OPEN.
//!
//! Naming-wise this sits alongside the existing
//! `peer-groups/peer-group` schema, not on top of it: a peer can
//! reference exactly one of (neighbor-group, peer-group) — for now
//! the runtime ignores `peer-group` here, and a future mutual-exclusion
//! pass will pick one.

use std::collections::BTreeMap;

use bgp_packet::{AddPathSendReceive, AddPathValue, Afi, AfiSafi, AfiSafis, Safi};

use super::Bgp;
use super::peer::{
    ALLOWAS_IN_DEFAULT_COUNT, AllowAsIn, EvpnDefaultEncap, Peer, PeerConfig, PeerType,
    RemovePrivateAs, State,
};
use super::peer_key::PeerOrigin;
use super::update_source::UpdateSource;
use crate::config::{Args, ConfigOp};

/// The per-neighbor knobs a `neighbor-group` can supply. One struct
/// serves both sides of the inheritance:
///
/// - [`NeighborGroup::knobs`] — the group's opinions,
/// - [`super::peer::PeerConfig::knobs_explicit`] — the verbatim
///   statements made on the neighbor itself.
///
/// Every field is `Option`: `None` means "no statement" (group: no
/// opinion / peer: not explicitly configured). Resolution is
/// field-wise `explicit.or(group)` via [`resolve_knob`]; when both are
/// `None` the per-knob default applies. Presence-style knobs
/// (`ttl-security`, `as-override`, `remove-private-as`,
/// `enforce-first-as`, `disable-connected-check`, `ip-transparent`,
/// `allowas-in`) can only be stated "on" — exactly the expressiveness
/// the per-neighbor YANG has.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct InheritableKnobs {
    pub passive: Option<bool>,
    /// `update-source`, as written: an address or an interface name.
    pub update_source: Option<UpdateSource>,
    pub port: Option<u16>,
    pub ttl_security: Option<bool>,
    pub ebgp_multihop: Option<u8>,
    pub tcp_mss: Option<u16>,
    pub password: Option<String>,
    /// TCP-AO (RFC 5925) key-chain reference inherited by members —
    /// and, when the group is bound to a `dynamic-neighbors`
    /// listen-range, installed on the listener as a prefix-scoped MKT
    /// for the whole range.
    pub ao_config: Option<super::auth::AoConfig>,
    pub disable_connected_check: Option<bool>,
    pub ip_transparent: Option<bool>,
    pub policy_in: Option<String>,
    pub policy_out: Option<String>,
    pub prefix_set_in: Option<String>,
    pub prefix_set_out: Option<String>,
    pub allowas_in: Option<AllowAsIn>,
    pub as_override: Option<bool>,
    pub remove_private_as: Option<RemovePrivateAs>,
    pub enforce_first_as: Option<bool>,
    /// RFC 9234 `otc-local-role <role> [strict]` (zebra-bgp-otc.yang).
    /// Single-instance list: the staging helpers below refuse a second
    /// role, mirroring `local-as`.
    pub otc_local_role: Option<super::peer::OtcLocalRole>,
    /// RFC 7947 `route-server-client` presence container.
    pub route_server_client: Option<bool>,
    pub route_reflector_client: Option<bool>,
    /// `rpki accept-state-community` (RFC 8097 §2) presence leaf.
    pub rpki_accept_state_community: Option<bool>,
    /// `rpki send-state-community` (RFC 8097 §2) presence leaf.
    pub rpki_send_state_community: Option<bool>,
    /// RFC 9572 §6.1 region identifier — the 8-octet, EC-formatted Region ID
    /// (`region_id_from_asn`). A peer-group carrying this *is* a region; a
    /// Regional Border Router uses it to aggregate the region's IMET into a
    /// Per-Region I-PMSI (Type-9) route and to suppress per-PE IMET across
    /// the boundary. Read at route-processing time via `resolve_knob`, not
    /// applied to per-peer session state.
    pub region_id: Option<[u8; 8]>,
}

impl InheritableKnobs {
    /// `otc-local-role <role>` list node, Set: seed the entry (strict
    /// off) or keep the existing one. Returns `false` — and leaves the
    /// record untouched — when a *different* role is already staged:
    /// the list is single-instance (YANG `max-elements 1` is not
    /// engine-enforced), so the caller warns and refuses, like
    /// `local-as`. Delete the current role before setting another.
    pub fn stage_otc_local_role(&mut self, role: bgp_packet::BgpRole) -> bool {
        match self.otc_local_role {
            Some(existing) if existing.role != role => false,
            Some(_) => true,
            None => {
                self.otc_local_role = Some(super::peer::OtcLocalRole {
                    role,
                    strict: false,
                });
                true
            }
        }
    }

    /// `otc-local-role [<role>]` Delete: a keyed delete only removes the
    /// matching entry, an unkeyed one clears the lot (there is at most
    /// one).
    pub fn unstage_otc_local_role(&mut self, role: Option<bgp_packet::BgpRole>) {
        if let Some(existing) = self.otc_local_role
            && role.is_none_or(|r| r == existing.role)
        {
            self.otc_local_role = None;
        }
    }

    /// `otc-local-role <role> strict` leaf. A Set seeds the entry when
    /// the leaf lands before the list node within a commit (same
    /// single-instance refusal as [`Self::stage_otc_local_role`]); a
    /// Delete reverts to loose without seeding, so a flag delete never
    /// resurrects an entry the same commit already removed.
    pub fn stage_otc_local_role_strict(&mut self, role: bgp_packet::BgpRole, strict: bool) -> bool {
        if strict && !self.stage_otc_local_role(role) {
            return false;
        }
        if let Some(entry) = self.otc_local_role.as_mut()
            && entry.role == role
        {
            entry.strict = strict;
        }
        true
    }

    /// Staging state machines for the two structured knobs, factored so
    /// the per-neighbor callbacks (`config.rs`) and the per-VRF-neighbor
    /// callbacks (`vrf_config.rs`) share one definition rather than each
    /// re-deriving the get-or-insert / revert-to-default dance. They
    /// mutate only the *verbatim* record; resolving the effective value
    /// (explicit-wins over the group) and applying it stays with each
    /// caller, which differ in whether a live peer exists.
    ///
    /// `allowas-in` presence: the bare container enables the default
    /// count budget; a modifier that landed first is preserved.
    pub fn stage_allowas_in_presence(&mut self, set: bool) {
        if set {
            self.allowas_in
                .get_or_insert(AllowAsIn::Count(ALLOWAS_IN_DEFAULT_COUNT));
        } else {
            self.allowas_in = None;
        }
    }

    /// `allowas-in count`: `Some(n)` sets the budget; `None` (leaf
    /// delete) reverts to the default budget only if a count is what is
    /// currently held, leaving an `origin` selection untouched.
    pub fn stage_allowas_in_count(&mut self, count: Option<u8>) {
        match count {
            Some(n) => self.allowas_in = Some(AllowAsIn::Count(n)),
            None if matches!(self.allowas_in, Some(AllowAsIn::Count(_))) => {
                self.allowas_in = Some(AllowAsIn::Count(ALLOWAS_IN_DEFAULT_COUNT));
            }
            None => {}
        }
    }

    /// `allowas-in origin`: select origin-only; a leaf delete reverts to
    /// the default count budget only if origin is what is held.
    pub fn stage_allowas_in_origin(&mut self, set: bool) {
        if set {
            self.allowas_in = Some(AllowAsIn::Origin);
        } else if matches!(self.allowas_in, Some(AllowAsIn::Origin)) {
            self.allowas_in = Some(AllowAsIn::Count(ALLOWAS_IN_DEFAULT_COUNT));
        }
    }

    /// `remove-private-as` presence: enable with the conditional
    /// (all-private-only) default, preserving a modifier that arrived
    /// first.
    pub fn stage_remove_private_as_presence(&mut self, set: bool) {
        if set {
            self.remove_private_as
                .get_or_insert_with(RemovePrivateAs::default);
        } else {
            self.remove_private_as = None;
        }
    }

    /// `remove-private-as all`: act on a mixed path. A leaf delete clears
    /// the flag while the container stays enabled.
    pub fn stage_remove_private_as_all(&mut self, set: bool) {
        if set {
            self.remove_private_as
                .get_or_insert_with(RemovePrivateAs::default)
                .all = true;
        } else if let Some(rpa) = self.remove_private_as.as_mut() {
            rpa.all = false;
        }
    }

    /// `remove-private-as replace-as`: rewrite stripped ASNs to the local
    /// AS. A leaf delete clears the flag while the container stays
    /// enabled.
    pub fn stage_remove_private_as_replace_as(&mut self, set: bool) {
        if set {
            self.remove_private_as
                .get_or_insert_with(RemovePrivateAs::default)
                .replace_as = true;
        } else if let Some(rpa) = self.remove_private_as.as_mut() {
            rpa.replace_as = false;
        }
    }
}

/// One group `afi-safi <family>` entry: the mandatory `enabled`
/// toggle plus optional per-family opinions.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct GroupAfiSafi {
    pub enabled: bool,
    pub next_hop_self: Option<bool>,
    /// Per-family `add-path` opinion inherited by members. `None` means
    /// no opinion — the member's own statement (or none at all) stands.
    ///
    /// Load-bearing for a listen-range group: its members are
    /// materialized on accept, so there is no per-neighbor statement to
    /// carry an ADD-PATH capability. Without the group opinion the
    /// capability cannot be requested for dynamic peers at all.
    pub add_path: Option<AddPathSendReceive>,
}

#[derive(Debug, Default, Clone)]
pub struct NeighborGroup {
    pub remote_as: Option<u32>,
    /// Per-family `afi-safi <name>` opinions. Tri-state per family:
    /// an entry with `enabled true` forces the family on for
    /// inheriting peers, `enabled false` forces it off (overriding
    /// the implicit IPv4-unicast default), absent means "no opinion"
    /// (the peer's own default / explicit setting stands). The entry
    /// also carries the optional per-family `next-hop-self` opinion.
    pub afi_safi: BTreeMap<AfiSafi, GroupAfiSafi>,
    /// Per-family `maximum-prefix` blocks inherited by members. A member's
    /// own block replaces one whole. Kept out of [`Self::afi_safi`]: a changed
    /// `enabled` is applied as a Delete then a Set, and the Delete removes
    /// that entry while the block's lines stay out of the diff.
    pub max_prefix: BTreeMap<AfiSafi, super::max_prefix::MaxPrefixConfig>,
    /// `afi-safi evpn default-encapsulation` inherited by members. Kept out
    /// of [`Self::afi_safi`] for the same reason.
    pub evpn_default_encap: Option<EvpnDefaultEncap>,
    /// Whole-session knobs inheritable by members.
    pub knobs: InheritableKnobs,
}

/// `set router bgp neighbor-group <name>` — list-key callback.
/// Creates the entry on `Set`; on `Delete` cascades through the sweep
/// helpers (so any peers that inherited from the group are torn down /
/// reset even when libyang's commit path skips the per-leaf delete
/// callbacks) and then removes the entry.
pub fn config_neighbor_group(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let name = args.string()?;
    match op {
        ConfigOp::Set => {
            bgp.neighbor_groups.entry(name).or_default();
        }
        ConfigOp::Delete => {
            // Same shape as a remote-as Delete: any inherited peer
            // resets to `remote_as = 0` and is sent `Event::Stop`.
            // Idempotent if the per-leaf delete already ran — the
            // second pass finds peers with `remote_as_inherited =
            // false` and returns `SweepAction::Ignore`.
            sweep_peers_for_group(bgp, &name, None);
            // Drop the group's key-chain watch with the group itself —
            // the per-leaf delete may never fire on a whole-group
            // delete, and a leaked watch keeps the policy actor pushing
            // updates for a binding that no longer exists.
            if let Some(chain) = bgp
                .neighbor_groups
                .get(&name)
                .and_then(|g| g.knobs.ao_config.as_ref())
                .map(|ao| ao.key_chain.clone())
                .filter(|s| !s.is_empty())
            {
                let ident = group_keychain_ident(bgp, &name);
                super::config::policy_attach_msgs(
                    &bgp.policy_tx,
                    ident,
                    crate::policy::PolicyType::KeyChain(
                        crate::policy::KeyChainScope::BgpNeighborGroup,
                    ),
                    Some(chain),
                    None,
                );
            }
            bgp.neighbor_groups.remove(&name);
            // With the group gone every opinion it carried is gone
            // too: members fall back to defaults + their own explicit
            // statements (the reference leaf on the peer still stands
            // and re-resolves if the group is re-created).
            sweep_members_inherit(bgp, &name);
        }
        _ => {}
    }
    // The group's password / tcp-ao are the source of any listen-range
    // prefix key bound to it — creating or deleting the group changes
    // what the listener should be authenticating.
    super::dynamic_neighbors::reconcile_listener_md5(bgp);
    super::dynamic_neighbors::reconcile_listener_ao(bgp);
    Some(())
}

/// `set router bgp neighbor-group <name> remote-as <asn>`.
///
/// Mutates the stored value and then reactively sweeps every peer that
/// references the group with an inherited (or absent) `remote-as`:
/// - On `Set` the new value is propagated; dormant peers start, and
///   peers whose remote-as actually changed bounce so the FSM
///   renegotiates with the new value.
/// - On `Delete` inherited peers are reset to `remote_as = 0` and
///   sent `Event::Stop`. Peers with an explicit per-peer remote-as
///   are left alone.
pub fn config_neighbor_group_remote_as(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let name = args.string()?;
    let new_asn = match op {
        ConfigOp::Set => Some(args.u32()?),
        ConfigOp::Delete => None,
        _ => return Some(()),
    };

    bgp.neighbor_groups
        .entry(name.clone())
        .or_default()
        .remote_as = new_asn;

    sweep_peers_for_group(bgp, &name, new_asn);

    // The group's remote-as can be the missing gate for an
    // interface-neighbor that references this group but has no peer
    // yet (interface known, no RA, no per-cfg remote-as) — the sweep
    // above only reaches already-materialized peers. Surface those
    // members as dormant peers so `show bgp summary` lists them.
    if new_asn.is_some() {
        let members: Vec<String> = bgp
            .interface_neighbors
            .iter()
            .filter(|(_, cfg)| cfg.neighbor_group.as_deref() == Some(name.as_str()))
            .map(|(ifname, _)| ifname.clone())
            .collect();
        for ifname in members {
            super::interface_neighbor::materialize_dormant(bgp, &ifname);
        }
    }
    Some(())
}

/// `set router bgp neighbor-group <name> afi-safi <family>` — list-key
/// callback. `Set` just materializes the group entry (the meaningful
/// state arrives with the mandatory `enabled` leaf); `Delete` drops the
/// family opinion and re-resolves members — needed because a
/// whole-entry delete skips the per-leaf delete callbacks (same
/// libyang-commit behavior the group-level Delete works around).
pub fn config_neighbor_group_afi_safi(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let name = args.string()?;
    let family: AfiSafi = args.afi_safi()?;
    match op {
        ConfigOp::Set => {
            bgp.neighbor_groups.entry(name).or_default();
        }
        ConfigOp::Delete => {
            if let Some(group) = bgp.neighbor_groups.get_mut(&name) {
                group.afi_safi.remove(&family);
                group.max_prefix.remove(&family);
                if family == EVPN {
                    group.evpn_default_encap = None;
                }
            }
            sweep_group_afi_safi(bgp, &name);
        }
        _ => {}
    }
    Some(())
}

/// `set router bgp neighbor-group <name> afi-safi <family> enabled <bool>`.
///
/// Stores the opinion and recomputes the effective MP set of every
/// member peer. Deliberately no FSM bounce: exactly like the
/// per-neighbor `afi-safi <name> enabled` knob, the new family set is
/// advertised when capabilities are next negotiated — the operator
/// issues `clear bgp …` to apply it to an established session.
pub fn config_neighbor_group_afi_safi_enabled(
    bgp: &mut Bgp,
    mut args: Args,
    op: ConfigOp,
) -> Option<()> {
    let name = args.string()?;
    let family: AfiSafi = args.afi_safi()?;
    let group = bgp.neighbor_groups.entry(name.clone()).or_default();
    match op {
        ConfigOp::Set => {
            let enabled = args.boolean()?;
            // `mup` toggles both MUP families at once (draft-ietf-bess-mup-safi).
            for fam in mp_family_expand(family) {
                group.afi_safi.entry(fam).or_default().enabled = enabled;
            }
        }
        ConfigOp::Delete => {
            // `enabled` is the entry's mandatory core: dropping it
            // drops the family opinion. A surviving `next-hop-self`
            // opinion would be unreachable config (the schema requires
            // `enabled` on the entry), so remove the whole entry.
            for fam in mp_family_expand(family) {
                group.afi_safi.remove(&fam);
            }
        }
        _ => return Some(()),
    }
    sweep_group_afi_safi(bgp, &name);
    Some(())
}

/// `set router bgp neighbor-group <name> afi-safi <family> next-hop-self <bool>`.
///
/// Stores the per-family opinion and re-resolves every member's
/// effective `next-hop-self` for that family. Like the per-neighbor
/// leaf, no session bounce and no replay: the new value applies to
/// routes advertised after the change.
pub fn config_neighbor_group_afi_safi_next_hop_self(
    bgp: &mut Bgp,
    mut args: Args,
    op: ConfigOp,
) -> Option<()> {
    let name = args.string()?;
    let family: AfiSafi = args.afi_safi()?;
    let group = bgp.neighbor_groups.entry(name.clone()).or_default();
    match op {
        ConfigOp::Set => {
            let value = args.boolean()?;
            group.afi_safi.entry(family).or_default().next_hop_self = Some(value);
        }
        ConfigOp::Delete => {
            if let Some(entry) = group.afi_safi.get_mut(&family) {
                entry.next_hop_self = None;
            }
        }
        _ => return Some(()),
    }
    let mut vpnv6_changed: Vec<usize> = Vec::new();
    sweep_members(bgp, &name, |groups, peer| {
        let value = resolve_next_hop_self(groups, &peer.config, family);
        let resync = vpnv6_needs_resync(peer, family);
        let ident = peer.ident;
        let slot = peer.config.sub.entry(family).or_default();
        if slot.next_hop_self != value && resync {
            vpnv6_changed.push(ident);
        }
        slot.next_hop_self = value;
        false
    });
    bgp.regroup_resync.extend(vpnv6_changed);
    Some(())
}

/// Whether a changed effective `next-hop-self` on `peer` for `family`
/// must be queued for the commit-end re-sync directly: VPNv6 has no
/// update groups, so — unlike every tracked family, which
/// `regroup_stale_peers` moves and re-syncs — nothing else would refresh
/// an Established member's VPNv6 advertisements (review follow-up on #8:
/// with another peer keeping transit enabled no transit flag flips, and
/// the transit reconcile alone re-advertises nothing).
fn vpnv6_needs_resync(peer: &Peer, family: AfiSafi) -> bool {
    family == AfiSafi::new(Afi::Ip6, Safi::MplsVpn) && peer.state.is_established()
}

/// Resolve a member's effective per-family `next-hop-self`: the
/// explicit per-neighbor statement wins, else the group's opinion,
/// else the default (`false`).
pub fn resolve_next_hop_self(
    groups: &BTreeMap<String, NeighborGroup>,
    config: &PeerConfig,
    family: AfiSafi,
) -> bool {
    config
        .nhs_explicit
        .get(&family)
        .copied()
        .or_else(|| {
            config
                .neighbor_group
                .as_deref()
                .and_then(|name| groups.get(name))
                .and_then(|group| group.afi_safi.get(&family))
                .and_then(|entry| entry.next_hop_self)
        })
        .unwrap_or(false)
}

/// `set router bgp neighbor-group <name> afi-safi <family> add-path
/// <send|receive|send-receive>`.
///
/// Stores the per-family opinion and re-resolves every member. Unlike
/// `next-hop-self`, ADD-PATH is a capability carried in the OPEN
/// (RFC 7911 §4), so a member whose effective mode actually changed
/// cannot adopt it without renegotiating — `sweep_members` is told to
/// bounce those, and only those.
pub fn config_neighbor_group_afi_safi_add_path(
    bgp: &mut Bgp,
    mut args: Args,
    op: ConfigOp,
) -> Option<()> {
    let name = args.string()?;
    let family: AfiSafi = args.afi_safi()?;
    let group = bgp.neighbor_groups.entry(name.clone()).or_default();
    // `mup` fans out to both MUP AFIs, exactly as the `enabled` knob
    // above does — storing under the raw key alone left the opinion on
    // IPv4-MUP only, so a group's `add-path` never reached the
    // IPv6-MUP capability.
    let families = mp_family_expand(family);
    match op {
        ConfigOp::Set => {
            let mode: AddPathSendReceive = args.string()?.parse().ok()?;
            for fam in &families {
                group.afi_safi.entry(*fam).or_default().add_path = Some(mode);
            }
        }
        ConfigOp::Delete => {
            for fam in &families {
                if let Some(entry) = group.afi_safi.get_mut(fam) {
                    entry.add_path = None;
                }
            }
        }
        _ => return Some(()),
    }
    sweep_members(bgp, &name, |groups, peer| {
        let mut changed = false;
        for fam in &families {
            let before = peer.config.addpath.get(fam).map(|v| v.send_receive);
            apply_resolved_add_path(groups, &mut peer.config, *fam);
            let after = peer.config.addpath.get(fam).map(|v| v.send_receive);
            changed |= before != after;
        }
        changed && peer.open_sent()
    });
    Some(())
}

const EVPN: AfiSafi = AfiSafi {
    afi: Afi::L2vpn,
    safi: Safi::Evpn,
};

/// `set router bgp neighbor-group <name> afi-safi evpn default-encapsulation
/// <vxlan|mpls>`. No effect in another family, as on a neighbor. A member
/// whose effective value changed is reset.
pub fn config_neighbor_group_afi_safi_default_encapsulation(
    bgp: &mut Bgp,
    mut args: Args,
    op: ConfigOp,
) -> Option<()> {
    let name = args.string()?;
    if args.afi_safi()? != EVPN {
        return Some(());
    }
    // A delete must not make again a group that was removed before it.
    if op.is_set() {
        let encap = EvpnDefaultEncap::parse(&args.string()?)?;
        let group = bgp.neighbor_groups.entry(name.clone()).or_default();
        group.evpn_default_encap = Some(encap);
    } else {
        bgp.neighbor_groups.get_mut(&name)?.evpn_default_encap = None;
    }
    sweep_members(bgp, &name, refresh_evpn_default_encap);
    Some(())
}

/// Resolve a peer's effective EVPN `default-encapsulation`: its own
/// statement, else its group's. Returns whether the session has to be reset
/// for it: the reader takes the value when the session starts.
pub fn refresh_evpn_default_encap(
    groups: &BTreeMap<String, NeighborGroup>,
    peer: &mut Peer,
) -> bool {
    let vxlan = |peer: &Peer| peer.config.evpn_default_encap == Some(EvpnDefaultEncap::Vxlan);
    let before = vxlan(peer);
    peer.config.evpn_default_encap = peer.config.evpn_default_encap_explicit().or_else(|| {
        let name = peer.config.neighbor_group.as_deref()?;
        groups.get(name)?.evpn_default_encap
    });
    before != vxlan(peer) && peer.open_sent()
}

/// A group's `afi-safi <name> maximum-prefix` leaf. No bounce: a member whose
/// effective block changed only has its session checked again.
fn config_neighbor_group_maximum_prefix(
    bgp: &mut Bgp,
    mut args: Args,
    op: ConfigOp,
    set: super::max_prefix::LeafSetter,
) -> Option<()> {
    let name = args.string()?;
    let family: AfiSafi = args.afi_safi()?;
    if !super::max_prefix::family_supported(family) {
        super::max_prefix::warn_unsupported(family);
        return None;
    }
    // A delete must not make again a group that was removed before it.
    let group = if op.is_set() {
        bgp.neighbor_groups.entry(name.clone()).or_default()
    } else {
        bgp.neighbor_groups.get_mut(&name)?
    };
    let mut block = group.max_prefix.get(&family).copied().unwrap_or_default();
    set(&mut block, op, &mut args)?;
    if block == Default::default() {
        group.max_prefix.remove(&family);
    } else {
        group.max_prefix.insert(family, block);
    }
    sweep_members(bgp, &name, |groups, peer| {
        super::max_prefix::refresh(groups, peer);
        false
    });
    Some(())
}

super::max_prefix::max_prefix_callbacks! { config_neighbor_group_maximum_prefix:
    config_neighbor_group_maximum_prefix_limit => set_limit,
    config_neighbor_group_maximum_prefix_warning_threshold => set_warning_threshold,
    config_neighbor_group_maximum_prefix_warning_only => set_warning_only,
    config_neighbor_group_maximum_prefix_force => set_force,
    config_neighbor_group_maximum_prefix_restart => set_restart,
}

/// A member's effective `maximum-prefix` for one family: its own block if that
/// has a `limit`, else the group's. A block without `limit` is ignored whole,
/// which only a startup config can leave behind: a commit refuses one.
pub fn resolve_max_prefix(
    groups: &BTreeMap<String, NeighborGroup>,
    config: &PeerConfig,
    family: AfiSafi,
) -> Option<super::max_prefix::MaxPrefixConfig> {
    config
        .max_prefix_explicit
        .get(&family)
        .copied()
        .filter(|block| block.limit.is_some())
        .or_else(|| {
            config
                .neighbor_group
                .as_deref()
                .and_then(|name| groups.get(name))
                .and_then(|group| group.max_prefix.get(&family).copied())
                .filter(|block| block.limit.is_some())
        })
}

/// Write the resolved block into [`PeerConfig::max_prefix`].
pub fn apply_resolved_max_prefix(
    groups: &BTreeMap<String, NeighborGroup>,
    config: &mut PeerConfig,
    family: AfiSafi,
) {
    match resolve_max_prefix(groups, config, family) {
        Some(block) => {
            config.max_prefix.insert(family, block);
        }
        None => {
            config.max_prefix.remove(&family);
        }
    }
}

/// Re-resolve every family either side mentions.
pub fn recompute_peer_max_prefix(
    groups: &BTreeMap<String, NeighborGroup>,
    config: &mut PeerConfig,
) {
    let mut families: Vec<AfiSafi> = config.max_prefix.keys().copied().collect();
    families.extend(config.max_prefix_explicit.keys().copied());
    if let Some(group) = config
        .neighbor_group
        .as_deref()
        .and_then(|name| groups.get(name))
    {
        families.extend(group.max_prefix.keys().copied());
    }
    families.sort_unstable();
    families.dedup();
    for family in families {
        apply_resolved_max_prefix(groups, config, family);
    }
}

/// Resolve a member's effective per-family `add-path`: the explicit
/// per-neighbor statement wins, else the group's opinion, else none
/// (the capability is not requested).
pub fn resolve_add_path(
    groups: &BTreeMap<String, NeighborGroup>,
    config: &PeerConfig,
    family: AfiSafi,
) -> Option<AddPathSendReceive> {
    config.addpath_explicit.get(&family).copied().or_else(|| {
        config
            .neighbor_group
            .as_deref()
            .and_then(|name| groups.get(name))
            .and_then(|group| group.afi_safi.get(&family))
            .and_then(|entry| entry.add_path)
    })
}

/// Write the resolved per-family `add-path` into the peer's effective
/// [`PeerConfig::addpath`], removing the entry when neither side has an
/// opinion — that removal is what makes a deleted group opinion stop
/// requesting the capability.
pub fn apply_resolved_add_path(
    groups: &BTreeMap<String, NeighborGroup>,
    config: &mut PeerConfig,
    family: AfiSafi,
) {
    match resolve_add_path(groups, config, family) {
        Some(send_receive) => {
            config.addpath.insert(
                family,
                AddPathValue {
                    afi: family.afi,
                    safi: family.safi,
                    send_receive,
                },
            );
        }
        None => {
            config.addpath.remove(&family);
        }
    }
}

/// Re-resolve the effective per-family `add-path` of one peer for every
/// family either side mentions. The union sweep is what clears a removed
/// opinion, exactly as [`recompute_peer_nhs`] does for next-hop-self.
fn recompute_peer_addpath(groups: &BTreeMap<String, NeighborGroup>, config: &mut PeerConfig) {
    let mut families: Vec<AfiSafi> = config.addpath.keys().copied().collect();
    families.extend(config.addpath_explicit.keys().copied());
    if let Some(group) = config
        .neighbor_group
        .as_deref()
        .and_then(|name| groups.get(name))
    {
        families.extend(group.afi_safi.keys().copied());
    }
    families.sort_unstable();
    families.dedup();
    for family in families {
        apply_resolved_add_path(groups, config, family);
    }
}

/// `set router bgp neighbor-group <name> ttl-security` (presence container).
///
/// Stores the opinion and re-resolves every member through the same
/// apply ritual as the per-neighbor callback (mutual-exclusion guard,
/// diff-gate, start, bounce-if-live).
pub fn config_neighbor_group_ttl_security(
    bgp: &mut Bgp,
    mut args: Args,
    op: ConfigOp,
) -> Option<()> {
    let name = args.string()?;
    bgp.neighbor_groups
        .entry(name.clone())
        .or_default()
        .knobs
        .ttl_security = op.is_set().then_some(true);
    sweep_members(bgp, &name, |groups, peer| {
        let want = resolve_knob(groups, &peer.config, |k| k.ttl_security).unwrap_or(false);
        super::config::apply_ttl_security(peer, want)
    });
    Some(())
}

/// `set router bgp neighbor-group <name> port <1-65535>`.
///
/// Stores the opinion and re-resolves every member through the same
/// apply ritual as the per-neighbor callback (diff-gate, start,
/// bounce-if-live).
pub fn config_neighbor_group_port(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let name = args.string()?;
    let value = match op {
        ConfigOp::Set => Some(args.u16()?),
        ConfigOp::Delete => None,
        _ => return Some(()),
    };
    bgp.neighbor_groups
        .entry(name.clone())
        .or_default()
        .knobs
        .port = value;
    sweep_members(bgp, &name, |groups, peer| {
        let want = resolve_knob(groups, &peer.config, |k| k.port);
        super::config::apply_port(peer, want)
    });
    Some(())
}

/// `set router bgp neighbor-group <name> ebgp-multihop <1-255>`.
///
/// Stores the opinion and re-resolves every member through the same
/// apply ritual as the per-neighbor callback (mutual-exclusion guard
/// vs ttl-security, diff-gate, start, bounce-if-live).
pub fn config_neighbor_group_ebgp_multihop(
    bgp: &mut Bgp,
    mut args: Args,
    op: ConfigOp,
) -> Option<()> {
    let name = args.string()?;
    let value = match op {
        ConfigOp::Set => Some(args.u8()?),
        ConfigOp::Delete => None,
        _ => return Some(()),
    };
    bgp.neighbor_groups
        .entry(name.clone())
        .or_default()
        .knobs
        .ebgp_multihop = value;
    sweep_members(bgp, &name, |groups, peer| {
        let want = resolve_knob(groups, &peer.config, |k| k.ebgp_multihop);
        super::config::apply_ebgp_multihop(peer, want)
    });
    Some(())
}

/// `set router bgp neighbor-group <name> disable-connected-check`
/// (presence container).
///
/// Stores the opinion and re-resolves every member through the same
/// apply ritual as the per-neighbor callback (diff-gate, start,
/// bounce-if-live).
pub fn config_neighbor_group_disable_connected_check(
    bgp: &mut Bgp,
    mut args: Args,
    op: ConfigOp,
) -> Option<()> {
    let name = args.string()?;
    bgp.neighbor_groups
        .entry(name.clone())
        .or_default()
        .knobs
        .disable_connected_check = op.is_set().then_some(true);
    sweep_members(bgp, &name, |groups, peer| {
        let want =
            resolve_knob(groups, &peer.config, |k| k.disable_connected_check).unwrap_or(false);
        super::config::apply_disable_connected_check(peer, want)
    });
    Some(())
}

/// `set router bgp neighbor-group <name> ip-transparent`
/// (presence container).
///
/// Stores the opinion and re-resolves every member through the same
/// apply ritual as the per-neighbor callback (diff-gate, start,
/// bounce-if-live), then reconciles the listener flag — the group
/// opinion alone counts toward the per-AF union so a dynamic
/// (listen-range) member finds IP_TRANSPARENT on the listener before
/// it materializes.
pub fn config_neighbor_group_ip_transparent(
    bgp: &mut Bgp,
    mut args: Args,
    op: ConfigOp,
) -> Option<()> {
    let name = args.string()?;
    bgp.neighbor_groups
        .entry(name.clone())
        .or_default()
        .knobs
        .ip_transparent = op.is_set().then_some(true);
    sweep_members(bgp, &name, |groups, peer| {
        let want = resolve_knob(groups, &peer.config, |k| k.ip_transparent).unwrap_or(false);
        super::config::apply_ip_transparent(peer, want)
    });
    super::config::apply_ip_transparent_refresh_all(bgp);
    Some(())
}

/// `set router bgp neighbor-group <name> passive <bool>` — the flat
/// boolean spelling of the per-neighbor `transport passive-mode` leaf.
///
/// Stores the opinion and re-resolves every member through the same
/// apply ritual as the per-neighbor callback (no bounce; dynamic
/// members stay forced-passive inside the apply fn).
pub fn config_neighbor_group_passive(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let name = args.string()?;
    let value = match op {
        ConfigOp::Set => Some(args.boolean()?),
        ConfigOp::Delete => None,
        _ => return Some(()),
    };
    bgp.neighbor_groups
        .entry(name.clone())
        .or_default()
        .knobs
        .passive = value;
    sweep_members(bgp, &name, |groups, peer| {
        let want = resolve_knob(groups, &peer.config, |k| k.passive).unwrap_or(false);
        super::config::apply_passive(peer, want)
    });
    Some(())
}

/// `set router bgp neighbor-group <name> allowas-in` — the presence
/// container. Mirrors the per-neighbor `config_allowas_in`
/// `get_or_insert` logic onto the group's opinion, then re-resolves
/// every member.
pub fn config_neighbor_group_allowas_in(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let name = args.string()?;
    let knobs = &mut bgp.neighbor_groups.entry(name.clone()).or_default().knobs;
    if op.is_set() {
        knobs
            .allowas_in
            .get_or_insert(AllowAsIn::Count(ALLOWAS_IN_DEFAULT_COUNT));
    } else {
        knobs.allowas_in = None;
    }
    sweep_members(bgp, &name, |groups, peer| {
        let want = resolve_knob(groups, &peer.config, |k| k.allowas_in);
        super::config::apply_allowas_in(peer, want)
    });
    Some(())
}

/// `set router bgp neighbor-group <name> allowas-in count <1-10>`.
/// Mirrors the per-neighbor `config_allowas_in_count` logic onto the
/// group's opinion.
pub fn config_neighbor_group_allowas_in_count(
    bgp: &mut Bgp,
    mut args: Args,
    op: ConfigOp,
) -> Option<()> {
    let name = args.string()?;
    if op.is_set() {
        let count = args.u8()?;
        let knobs = &mut bgp.neighbor_groups.entry(name.clone()).or_default().knobs;
        knobs.allowas_in = Some(AllowAsIn::Count(count));
    } else {
        let knobs = &mut bgp.neighbor_groups.entry(name.clone()).or_default().knobs;
        if matches!(knobs.allowas_in, Some(AllowAsIn::Count(_))) {
            knobs.allowas_in = Some(AllowAsIn::Count(ALLOWAS_IN_DEFAULT_COUNT));
        }
    }
    sweep_members(bgp, &name, |groups, peer| {
        let want = resolve_knob(groups, &peer.config, |k| k.allowas_in);
        super::config::apply_allowas_in(peer, want)
    });
    Some(())
}

/// `set router bgp neighbor-group <name> allowas-in origin`. Mirrors
/// the per-neighbor `config_allowas_in_origin` logic onto the group's
/// opinion.
pub fn config_neighbor_group_allowas_in_origin(
    bgp: &mut Bgp,
    mut args: Args,
    op: ConfigOp,
) -> Option<()> {
    let name = args.string()?;
    let knobs = &mut bgp.neighbor_groups.entry(name.clone()).or_default().knobs;
    if op.is_set() {
        knobs.allowas_in = Some(AllowAsIn::Origin);
    } else if matches!(knobs.allowas_in, Some(AllowAsIn::Origin)) {
        knobs.allowas_in = Some(AllowAsIn::Count(ALLOWAS_IN_DEFAULT_COUNT));
    }
    sweep_members(bgp, &name, |groups, peer| {
        let want = resolve_knob(groups, &peer.config, |k| k.allowas_in);
        super::config::apply_allowas_in(peer, want)
    });
    Some(())
}

/// `set router bgp neighbor-group <name> as-override` — presence
/// container. Stores the opinion and re-resolves every member.
pub fn config_neighbor_group_as_override(
    bgp: &mut Bgp,
    mut args: Args,
    op: ConfigOp,
) -> Option<()> {
    let name = args.string()?;
    bgp.neighbor_groups
        .entry(name.clone())
        .or_default()
        .knobs
        .as_override = op.is_set().then_some(true);
    sweep_members(bgp, &name, |groups, peer| {
        let want = resolve_knob(groups, &peer.config, |k| k.as_override).unwrap_or(false);
        super::config::apply_as_override(peer, want)
    });
    Some(())
}

/// `set router bgp neighbor-group <name> remove-private-as` — presence
/// container. Mirrors the per-neighbor `config_remove_private_as`
/// `get_or_insert_with` logic onto the group's opinion, then
/// re-resolves every member.
pub fn config_neighbor_group_remove_private_as(
    bgp: &mut Bgp,
    mut args: Args,
    op: ConfigOp,
) -> Option<()> {
    let name = args.string()?;
    let knobs = &mut bgp.neighbor_groups.entry(name.clone()).or_default().knobs;
    if op.is_set() {
        knobs
            .remove_private_as
            .get_or_insert_with(RemovePrivateAs::default);
    } else {
        knobs.remove_private_as = None;
    }
    sweep_members(bgp, &name, |groups, peer| {
        let want = resolve_knob(groups, &peer.config, |k| k.remove_private_as);
        super::config::apply_remove_private_as(peer, want)
    });
    Some(())
}

/// `set router bgp neighbor-group <name> remove-private-as all`.
/// Mirrors the per-neighbor `config_remove_private_as_all` logic onto
/// the group's opinion.
pub fn config_neighbor_group_remove_private_as_all(
    bgp: &mut Bgp,
    mut args: Args,
    op: ConfigOp,
) -> Option<()> {
    let name = args.string()?;
    let knobs = &mut bgp.neighbor_groups.entry(name.clone()).or_default().knobs;
    if op.is_set() {
        knobs
            .remove_private_as
            .get_or_insert_with(RemovePrivateAs::default)
            .all = true;
    } else if let Some(rpa) = knobs.remove_private_as.as_mut() {
        rpa.all = false;
    }
    sweep_members(bgp, &name, |groups, peer| {
        let want = resolve_knob(groups, &peer.config, |k| k.remove_private_as);
        super::config::apply_remove_private_as(peer, want)
    });
    Some(())
}

/// `set router bgp neighbor-group <name> remove-private-as replace-as`.
/// Mirrors the per-neighbor `config_remove_private_as_replace_as` logic
/// onto the group's opinion.
pub fn config_neighbor_group_remove_private_as_replace_as(
    bgp: &mut Bgp,
    mut args: Args,
    op: ConfigOp,
) -> Option<()> {
    let name = args.string()?;
    let knobs = &mut bgp.neighbor_groups.entry(name.clone()).or_default().knobs;
    if op.is_set() {
        knobs
            .remove_private_as
            .get_or_insert_with(RemovePrivateAs::default)
            .replace_as = true;
    } else if let Some(rpa) = knobs.remove_private_as.as_mut() {
        rpa.replace_as = false;
    }
    sweep_members(bgp, &name, |groups, peer| {
        let want = resolve_knob(groups, &peer.config, |k| k.remove_private_as);
        super::config::apply_remove_private_as(peer, want)
    });
    Some(())
}

/// `set router bgp neighbor-group <name> enforce-first-as` — presence
/// container. Stores the opinion and re-resolves every member.
pub fn config_neighbor_group_enforce_first_as(
    bgp: &mut Bgp,
    mut args: Args,
    op: ConfigOp,
) -> Option<()> {
    let name = args.string()?;
    bgp.neighbor_groups
        .entry(name.clone())
        .or_default()
        .knobs
        .enforce_first_as = op.is_set().then_some(true);
    sweep_members(bgp, &name, |groups, peer| {
        let want = resolve_knob(groups, &peer.config, |k| k.enforce_first_as).unwrap_or(false);
        super::config::apply_enforce_first_as(peer, want)
    });
    Some(())
}

/// `set router bgp neighbor-group <name> route-server-client` — presence
/// container (zebra-bgp-route-server.yang). Stores the opinion and
/// re-resolves every member; a live member whose effective value changed
/// is bounced so the client re-receives its routes transparently.
pub fn config_neighbor_group_route_server_client(
    bgp: &mut Bgp,
    mut args: Args,
    op: ConfigOp,
) -> Option<()> {
    let name = args.string()?;
    bgp.neighbor_groups
        .entry(name.clone())
        .or_default()
        .knobs
        .route_server_client = op.is_set().then_some(true);
    sweep_members(bgp, &name, |groups, peer| {
        let want = resolve_knob(groups, &peer.config, |k| k.route_server_client).unwrap_or(false);
        super::config::apply_route_server_client(peer, want)
    });
    Some(())
}

/// `set router bgp neighbor-group <NAME> rpki accept-state-community`:
/// the group's opinion, resolved onto every member that has no statement
/// of its own.
pub fn config_neighbor_group_rpki_accept_state_community(
    bgp: &mut Bgp,
    mut args: Args,
    op: ConfigOp,
) -> Option<()> {
    let name = args.string()?;
    bgp.neighbor_groups
        .entry(name.clone())
        .or_default()
        .knobs
        .rpki_accept_state_community = op.is_set().then_some(true);
    sweep_members(bgp, &name, |groups, peer| {
        let want =
            resolve_knob(groups, &peer.config, |k| k.rpki_accept_state_community).unwrap_or(false);
        super::config::apply_rpki_accept_state_community(peer, want)
    });
    Some(())
}

/// `set router bgp neighbor-group <NAME> rpki send-state-community`: the
/// group's opinion, resolved onto every member that has no statement of
/// its own. The members' update groups are re-formed, and their routes
/// sent again, at `CommitEnd`.
pub fn config_neighbor_group_rpki_send_state_community(
    bgp: &mut Bgp,
    mut args: Args,
    op: ConfigOp,
) -> Option<()> {
    let name = args.string()?;
    bgp.neighbor_groups
        .entry(name.clone())
        .or_default()
        .knobs
        .rpki_send_state_community = op.is_set().then_some(true);
    sweep_members(bgp, &name, |groups, peer| {
        let want =
            resolve_knob(groups, &peer.config, |k| k.rpki_send_state_community).unwrap_or(false);
        super::config::apply_rpki_send_state_community(peer, want)
    });
    Some(())
}

/// Decode an `otc-local-role` list key (IOS XR token) or warn.
pub(super) fn parse_otc_role(token: &str) -> Option<bgp_packet::BgpRole> {
    match token.parse::<bgp_packet::BgpRole>() {
        Ok(role) => Some(role),
        Err(e) => {
            tracing::warn!("bgp: {e}; ignoring");
            None
        }
    }
}

/// `set router bgp neighbor-group <name> otc-local-role <role>` — the
/// RFC 9234 list node (zebra-bgp-otc.yang). Stores the opinion and
/// re-resolves every member; a live member whose effective role changed
/// is bounced (roles are exchanged only in OPEN).
pub fn config_neighbor_group_otc_local_role(
    bgp: &mut Bgp,
    mut args: Args,
    op: ConfigOp,
) -> Option<()> {
    let name = args.string()?;
    let key = args.string();
    let knobs = &mut bgp.neighbor_groups.entry(name.clone()).or_default().knobs;
    if op.is_set() {
        let role = parse_otc_role(&key?)?;
        if !knobs.stage_otc_local_role(role) {
            tracing::warn!(
                "bgp: neighbor-group {name}: otc-local-role is single-instance (already {}); delete it before setting {}",
                knobs
                    .otc_local_role
                    .map(|r| r.role.cli_name())
                    .unwrap_or("?"),
                role.cli_name(),
            );
            return None;
        }
    } else {
        knobs.unstage_otc_local_role(key.as_deref().and_then(parse_otc_role));
    }
    sweep_members(bgp, &name, |groups, peer| {
        let want = resolve_knob(groups, &peer.config, |k| k.otc_local_role);
        super::config::apply_otc_local_role(peer, want)
    });
    Some(())
}

/// `set router bgp neighbor-group <name> otc-local-role <role> strict`.
pub fn config_neighbor_group_otc_local_role_strict(
    bgp: &mut Bgp,
    mut args: Args,
    op: ConfigOp,
) -> Option<()> {
    let name = args.string()?;
    let role = parse_otc_role(&args.string()?)?;
    let knobs = &mut bgp.neighbor_groups.entry(name.clone()).or_default().knobs;
    if !knobs.stage_otc_local_role_strict(role, op.is_set()) {
        tracing::warn!(
            "bgp: neighbor-group {name}: otc-local-role is single-instance; delete the current role before setting {} strict",
            role.cli_name(),
        );
        return None;
    }
    sweep_members(bgp, &name, |groups, peer| {
        let want = resolve_knob(groups, &peer.config, |k| k.otc_local_role);
        super::config::apply_otc_local_role(peer, want)
    });
    Some(())
}

/// `set router bgp neighbor-group <name> route-reflector client <bool>`.
///
/// Stores the opinion and re-resolves every member. The effective
/// value lands on `peer.reflector_client` (a `Peer` field, not
/// `PeerConfig`); no session bounce.
pub fn config_neighbor_group_route_reflector_client(
    bgp: &mut Bgp,
    mut args: Args,
    op: ConfigOp,
) -> Option<()> {
    let name = args.string()?;
    let value = match op {
        ConfigOp::Set => Some(args.boolean()?),
        ConfigOp::Delete => None,
        _ => return Some(()),
    };
    bgp.neighbor_groups
        .entry(name.clone())
        .or_default()
        .knobs
        .route_reflector_client = value;
    sweep_members(bgp, &name, |groups, peer| {
        let want =
            resolve_knob(groups, &peer.config, |k| k.route_reflector_client).unwrap_or(false);
        super::config::apply_route_reflector_client(peer, want)
    });
    Some(())
}

/// `set router bgp neighbor-group <name> region-id <asn>` (RFC 9572 §6.1).
///
/// Marks the group as a *region*: stores the 8-octet, EC-formatted Region ID
/// (Source-AS form via [`bgp_packet::region_id_from_asn`]) so a Regional
/// Border Router can aggregate the region's IMET into a Per-Region I-PMSI
/// (Type-9) route and suppress per-PE IMET across the boundary. The value is
/// read at advertise/receive time via [`resolve_knob`]; there is no session
/// bounce and no per-peer apply (region membership is not a session
/// parameter).
pub fn config_neighbor_group_region_id(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let name = args.string()?;
    let value = match op {
        ConfigOp::Set => Some(bgp_packet::region_id_from_asn(args.u32()? as u16)),
        ConfigOp::Delete => None,
        _ => return Some(()),
    };
    bgp.neighbor_groups
        .entry(name.clone())
        .or_default()
        .knobs
        .region_id = value;
    // Re-resolve members already bound to this group so the region-id
    // (RFC 9572 §6.1 RBR gate) reaches an existing neighbor regardless of
    // config order. Without this, a neighbor bound before the region-id
    // leaf is applied keeps `region_id = None` and never re-originates the
    // Type-9 Per-Region I-PMSI — every other neighbor-group knob sweeps.
    sweep_members_inherit(bgp, &name);
    Some(())
}

/// `set router bgp neighbor-group <name> update-source <addr|ifname>`.
///
/// Like the per-neighbor knob: no bounce (the source is read at dial
/// time). An address has a per-member address-family guard — a v4
/// source applies only to v4 members, a v6 source only to v6 members
/// (the apply fn skips mismatches with a warning). An interface name
/// has none to need: each member takes the interface's address of its
/// own family, so one statement serves both. Changed members get their
/// source resolved and their BFD session re-keyed, mirroring the
/// per-neighbor callback.
pub fn config_neighbor_group_update_source(
    bgp: &mut Bgp,
    mut args: Args,
    op: ConfigOp,
) -> Option<()> {
    let name = args.string()?;
    let value = match op {
        ConfigOp::Set => Some(UpdateSource::parse(&args.string()?)),
        ConfigOp::Delete => None,
        _ => return Some(()),
    };
    bgp.neighbor_groups
        .entry(name.clone())
        .or_default()
        .knobs
        .update_source = value;
    sweep_members_inherit(bgp, &name);
    Some(())
}

/// `set router bgp neighbor-group <name> tcp-mss <1-65535>`.
///
/// Like the per-neighbor knob: no bounce (the clamp is read at
/// connect time; `clear bgp` for immediate effect), and one listener
/// reconcile after the sweep so the shared socket re-derives its
/// per-AF minimum.
pub fn config_neighbor_group_tcp_mss(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let name = args.string()?;
    let value = match op {
        ConfigOp::Set => Some(args.u16()?),
        ConfigOp::Delete => None,
        _ => return Some(()),
    };
    bgp.neighbor_groups
        .entry(name.clone())
        .or_default()
        .knobs
        .tcp_mss = value;
    sweep_members_inherit(bgp, &name);
    Some(())
}

/// `set router bgp neighbor-group <name> tcp-ao key-chain <name>`.
///
/// Deleting the leaf clears the whole `tcp-ao` opinion: `key-chain` is
/// mandatory inside the presence container, so a group with no chain
/// has no AO to inherit.
pub fn config_neighbor_group_tcp_ao_key_chain(
    bgp: &mut Bgp,
    mut args: Args,
    op: ConfigOp,
) -> Option<()> {
    let name = args.string()?;
    let knobs = &mut bgp.neighbor_groups.entry(name.clone()).or_default().knobs;
    let prior = knobs
        .ao_config
        .as_ref()
        .map(|ao| ao.key_chain.clone())
        .filter(|s| !s.is_empty());
    let new = match op {
        ConfigOp::Set => {
            let key_chain = args.string()?;
            // Preserve an `include-tcp-options` that arrived first —
            // leaf callback order within one commit is not guaranteed.
            let include_tcp_options = knobs
                .ao_config
                .as_ref()
                .map(|ao| ao.include_tcp_options)
                .unwrap_or(true);
            knobs.ao_config = Some(super::auth::AoConfig {
                key_chain: key_chain.clone(),
                include_tcp_options,
            });
            Some(key_chain)
        }
        ConfigOp::Delete => {
            knobs.ao_config = None;
            None
        }
        _ => return Some(()),
    };
    // Subscribe the group's interest in the chain. Without this the
    // policy actor never pushes the chain's content to BGP, so
    // `resolve()` finds nothing and the listener's prefix MKT is never
    // installed — the kernel then drops every AO-signed SYN from the
    // range with TCPAOKeyNotFound. A group is not a peer, so it needs a
    // watch ident of its own (see `group_keychain_watch`).
    let ident = group_keychain_ident(bgp, &name);
    super::config::policy_attach_msgs(
        &bgp.policy_tx,
        ident,
        crate::policy::PolicyType::KeyChain(crate::policy::KeyChainScope::BgpNeighborGroup),
        prior,
        new,
    );
    sweep_members_inherit(bgp, &name);
    super::dynamic_neighbors::reconcile_listener_ao(bgp);
    Some(())
}

/// Stable per-group watch ident for key-chain subscriptions, minted on
/// first use and kept for the lifetime of the process. Deliberately
/// never recycled: a recycled ident could unregister a watch belonging
/// to a since-deleted group that shared the chain.
fn group_keychain_ident(bgp: &mut Bgp, name: &str) -> usize {
    if let Some(ident) = bgp.group_keychain_watch.get(name) {
        return *ident;
    }
    let ident = bgp.group_keychain_watch_next;
    bgp.group_keychain_watch_next += 1;
    bgp.group_keychain_watch.insert(name.to_string(), ident);
    ident
}

/// `set router bgp neighbor-group <name> tcp-ao include-tcp-options <bool>`.
///
/// A no-op when the group has no `key-chain` yet: without one there is
/// no MKT to qualify, and the value is re-derived (defaulting to true)
/// when the chain does arrive.
pub fn config_neighbor_group_tcp_ao_include_tcp_options(
    bgp: &mut Bgp,
    mut args: Args,
    op: ConfigOp,
) -> Option<()> {
    let name = args.string()?;
    let want = match op {
        ConfigOp::Set => args.boolean()?,
        // RFC 5925 §3.1 default, matching the YANG `default "true"`.
        ConfigOp::Delete => true,
        _ => return Some(()),
    };
    let knobs = &mut bgp.neighbor_groups.entry(name.clone()).or_default().knobs;
    if let Some(ao) = knobs.ao_config.as_mut() {
        ao.include_tcp_options = want;
    } else {
        // Chain not configured yet: stash the opinion so a later
        // `key-chain` in the same commit adopts it.
        knobs.ao_config = Some(super::auth::AoConfig {
            key_chain: String::new(),
            include_tcp_options: want,
        });
    }
    sweep_members_inherit(bgp, &name);
    super::dynamic_neighbors::reconcile_listener_ao(bgp);
    Some(())
}

/// `set router bgp neighbor-group <name> password <string>`.
///
/// Like the per-neighbor knob: no bounce (a live session keeps its
/// key until it resets); every changed member's listener key is
/// re-installed so passively-accepted reconnects authenticate under
/// the inherited password.
pub fn config_neighbor_group_password(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    let name = args.string()?;
    let value = match op {
        ConfigOp::Set => Some(args.string()?),
        ConfigOp::Delete => None,
        _ => return Some(()),
    };
    bgp.neighbor_groups
        .entry(name.clone())
        .or_default()
        .knobs
        .password = value;
    sweep_members_inherit(bgp, &name);
    // A listen-range bound to this group authenticates its whole
    // prefix with the group password, so the listener's prefix key
    // has to follow the knob.
    super::dynamic_neighbors::reconcile_listener_md5(bgp);
    Some(())
}

/// `set router bgp neighbor-group <name> policy {in|out} <name>` and
/// `… prefix-set {in|out} <name>` — four callbacks sharing one shape.
///
/// Like the per-neighbor knobs: the member's direction slot is
/// re-bound and the policy actor (un)registered; the actor's reply
/// resolves the name and soft-replays the direction. No bounce.
pub fn config_neighbor_group_policy_in(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    config_neighbor_group_policy_ref(bgp, args.string()?, args, op, |knobs| &mut knobs.policy_in)
}

pub fn config_neighbor_group_policy_out(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
    config_neighbor_group_policy_ref(bgp, args.string()?, args, op, |knobs| &mut knobs.policy_out)
}

pub fn config_neighbor_group_prefix_set_in(
    bgp: &mut Bgp,
    mut args: Args,
    op: ConfigOp,
) -> Option<()> {
    config_neighbor_group_policy_ref(bgp, args.string()?, args, op, |knobs| {
        &mut knobs.prefix_set_in
    })
}

pub fn config_neighbor_group_prefix_set_out(
    bgp: &mut Bgp,
    mut args: Args,
    op: ConfigOp,
) -> Option<()> {
    config_neighbor_group_policy_ref(bgp, args.string()?, args, op, |knobs| {
        &mut knobs.prefix_set_out
    })
}

fn config_neighbor_group_policy_ref(
    bgp: &mut Bgp,
    name: String,
    mut args: Args,
    op: ConfigOp,
    slot: impl Fn(&mut InheritableKnobs) -> &mut Option<String>,
) -> Option<()> {
    let value = match op {
        ConfigOp::Set => Some(args.string()?),
        ConfigOp::Delete => None,
        _ => return Some(()),
    };
    *slot(&mut bgp.neighbor_groups.entry(name.clone()).or_default().knobs) = value;
    sweep_members_inherit(bgp, &name);
    Some(())
}

/// Resolve one whole-session inheritable knob for a peer: the explicit
/// per-peer statement wins, else the referenced group's opinion, else
/// `None` (the per-knob default applies). `pick` selects the field
/// from either [`InheritableKnobs`] record.
pub fn resolve_knob<T>(
    groups: &BTreeMap<String, NeighborGroup>,
    config: &PeerConfig,
    pick: impl Fn(&InheritableKnobs) -> Option<T>,
) -> Option<T> {
    pick(&config.knobs_explicit).or_else(|| {
        config
            .neighbor_group
            .as_deref()
            .and_then(|name| groups.get(name))
            .and_then(|group| pick(&group.knobs))
    })
}

/// Run `apply` for every member of group `name`, then queue an FSM
/// stop for each member whose apply asked for one (a knob whose new
/// value needs a reconnect on a live session — the same `Event::Stop`
/// ritual the per-neighbor callbacks use). `iter_mut_all` so
/// interface-keyed (IPv6 unnumbered) and dynamic members are swept
/// too.
pub(super) fn sweep_members(
    bgp: &mut Bgp,
    name: &str,
    mut apply: impl FnMut(&BTreeMap<String, NeighborGroup>, &mut Peer) -> bool,
) {
    let mut stops: Vec<usize> = Vec::new();
    for (_, peer) in bgp.peers.iter_mut_all() {
        if peer.config.neighbor_group.as_deref() != Some(name) {
            continue;
        }
        if apply(&bgp.neighbor_groups, peer) && !matches!(peer.state, State::Idle) {
            stops.push(peer.ident);
        }
    }
    for ident in stops {
        bgp.stop_peer(ident);
    }
}

/// MUP (draft-ietf-bess-mup-safi) is exposed through a single `mup` config
/// name that enables *both* the IPv4 (AFI 1) and IPv6 (AFI 2) MUP
/// families at once. Every other family is one config name → one
/// `(AFI, SAFI)`. Expand a parsed family into the concrete set of
/// `(AFI, SAFI)` tuples it toggles, so the `enabled` handlers, the MP
/// capability set, and the resolver all see ordinary per-family entries.
pub fn mp_family_expand(key: AfiSafi) -> Vec<AfiSafi> {
    if key.safi == Safi::Mup {
        vec![
            AfiSafi::new(Afi::Ip, Safi::Mup),
            AfiSafi::new(Afi::Ip6, Safi::Mup),
        ]
    } else {
        vec![key]
    }
}

/// Compute a peer's effective MP (multiprotocol) family set from the
/// three layers, lowest precedence first:
///
/// 1. the built-in default (IPv4 unicast on — every peer is born with
///    it, see `Peer::new`),
/// 2. the referenced neighbor-group's `afi-safi` opinions,
/// 3. the per-peer explicit `afi-safi <name> enabled` statements
///    ([`super::peer::PeerConfig::mp_explicit`]) — "any field set
///    explicitly on the neighbor wins".
///
/// Presence in the returned set means enabled — the same invariant
/// `PeerConfig::mp` always had.
pub fn effective_mp(
    group: Option<&BTreeMap<AfiSafi, GroupAfiSafi>>,
    explicit: &BTreeMap<AfiSafi, bool>,
) -> AfiSafis<bool> {
    let mut mp = AfiSafis::new();
    mp.insert(AfiSafi::new(Afi::Ip, Safi::Unicast), true);
    for (family, entry) in group.into_iter().flatten() {
        if entry.enabled {
            mp.insert(*family, true);
        } else {
            mp.remove(family);
        }
    }
    for (family, enabled) in explicit.iter() {
        if *enabled {
            mp.insert(*family, true);
        } else {
            mp.remove(family);
        }
    }
    mp
}

/// Re-resolve one peer's `config.mp` from its group reference and
/// explicit statements. Takes the group map (not `&Bgp`) so callers
/// holding a `&mut` borrow into `bgp.peers` can still pass
/// `&bgp.neighbor_groups` alongside.
pub fn recompute_peer_mp(groups: &BTreeMap<String, NeighborGroup>, config: &mut PeerConfig) {
    let opinions = config
        .neighbor_group
        .as_ref()
        .and_then(|name| groups.get(name))
        .map(|group| &group.afi_safi);
    config.mp = effective_mp(opinions, &config.mp_explicit);
}

/// Recompute the per-family inherited state (MP set + next-hop-self)
/// of every peer referencing `name`. Called after any change to the
/// group's `afi-safi` opinions (and after group deletion, where the
/// lookup misses and members fall back to default + explicit).
fn sweep_group_afi_safi(bgp: &mut Bgp, name: &str) {
    sweep_members(bgp, name, |groups, peer| {
        // An AFI/SAFI is a Multiprotocol capability fixed at OPEN time, so a
        // change to a member's effective family set only takes effect on a
        // session that renegotiates. Bounce a member whose set actually
        // changed once its OPEN is out (mirrors the per-peer
        // `config_afi_safi`); a member that has not sent one yet builds it
        // from the new set, and an unchanged set never bounces.
        let before: std::collections::BTreeSet<AfiSafi> =
            peer.config.mp.0.keys().copied().collect();
        // ADD-PATH is negotiated in the same OPEN, so fold it into the
        // same bounce decision rather than adding a second one.
        let addpath_before = peer.config.effective_add_path();
        recompute_peer_mp(groups, &mut peer.config);
        recompute_peer_nhs(groups, peer);
        recompute_peer_addpath(groups, &mut peer.config);
        super::max_prefix::refresh(groups, peer);
        let encap_bounce = refresh_evpn_default_encap(groups, peer);
        let after: std::collections::BTreeSet<AfiSafi> = peer.config.mp.0.keys().copied().collect();
        let open_changed = before != after || addpath_before != peer.config.effective_add_path();
        encap_bounce || open_changed && peer.open_sent()
    });
}

/// Re-resolve the effective per-family `next-hop-self` of one peer for
/// every family either side mentions. Families with no statement left
/// on either side fall back to the off default — the union sweep is
/// what clears a removed opinion.
fn recompute_peer_nhs(groups: &BTreeMap<String, NeighborGroup>, peer: &mut Peer) {
    let mut families: Vec<AfiSafi> = peer.config.sub.keys().copied().collect();
    families.extend(peer.config.nhs_explicit.keys().copied());
    if let Some(group) = peer
        .config
        .neighbor_group
        .as_deref()
        .and_then(|name| groups.get(name))
    {
        families.extend(group.afi_safi.keys().copied());
    }
    families.sort_unstable();
    families.dedup();
    for family in families {
        let value = resolve_next_hop_self(groups, &peer.config, family);
        peer.config.sub.entry(family).or_default().next_hop_self = value;
    }
}

/// Re-resolve EVERYTHING a neighbor-group can supply for one peer: the
/// MP family set, per-family next-hop-self, and the whole-session
/// knobs — each through the same diff-gated apply ritual its
/// per-neighbor callback uses. Returns `true` when a live session must
/// bounce for some knob to take effect (the caller owns the
/// `Event::Stop` send).
///
/// Used by every path where the peer↔group binding itself changes:
/// peer materialization (static attach, interface RA, dynamic accept),
/// `interface-neighbor … neighbor-group` rebinding, and the
/// group-delete cascade.
/// Cross-borrow side-effect jobs an [`apply_inherited`] pass asks its
/// caller to run once the peer borrow ends. Each maps to the same
/// bgp-level reconciler the corresponding per-neighbor callback uses.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct InheritOutcome {
    /// A knob whose new value needs the session to reconnect — send
    /// `Event::Stop` (skip for Idle peers; the apply fns already
    /// account for that in their bounce decision).
    pub bounce: bool,
    /// `tcp-mss` changed — run `apply_tcp_mss_refresh_all` so the
    /// shared listener re-derives its per-AF minimum clamp.
    pub mss_refresh: bool,
    /// The MD5 password changed — run `apply_md5_refresh_for` with
    /// this peer's address to re-key the listener.
    pub md5_refresh: bool,
    /// The inherited TCP-AO config changed — run
    /// `apply_ao_refresh_all` so the listener MKT follows. Unlike
    /// MD5 there is no per-peer variant: AO resolution reads the
    /// key-chain table, which the whole-instance sweep already has.
    pub ao_refresh: bool,
    /// `update-source` changed — run `update_source_resolve`, which
    /// finds the address an interface gives, and then `bfd_apply` so
    /// an attached BFD session re-keys to the new local address.
    pub source_changed: bool,
}

/// Resolve the full inheritable-knob record for `config` against `groups`,
/// field-wise `explicit.or(group)` via [`resolve_knob`]. Factored out of
/// [`apply_inherited`] so the resolution has one implementation, shared by
/// the live global sweep and the per-VRF spawn / runtime path
/// ([`super::vrf::spawn::resolve_vrf_peer_config`]) — the latter resolves on
/// the global side and ships the record to the VRF task, which then applies
/// it with [`apply_resolved_session_knobs`].
pub(super) fn resolve_inherited_knobs(
    groups: &BTreeMap<String, NeighborGroup>,
    config: &PeerConfig,
) -> InheritableKnobs {
    // The struct literal names each field, so adding a knob to
    // `InheritableKnobs` refuses to compile until this site decides how to
    // resolve it.
    InheritableKnobs {
        passive: resolve_knob(groups, config, |k| k.passive),
        update_source: resolve_knob(groups, config, |k| k.update_source.clone()),
        port: resolve_knob(groups, config, |k| k.port),
        ttl_security: resolve_knob(groups, config, |k| k.ttl_security),
        ebgp_multihop: resolve_knob(groups, config, |k| k.ebgp_multihop),
        tcp_mss: resolve_knob(groups, config, |k| k.tcp_mss),
        password: resolve_knob(groups, config, |k| k.password.clone()),
        ao_config: resolve_knob(groups, config, |k| k.ao_config.clone()),
        disable_connected_check: resolve_knob(groups, config, |k| k.disable_connected_check),
        ip_transparent: resolve_knob(groups, config, |k| k.ip_transparent),
        policy_in: resolve_knob(groups, config, |k| k.policy_in.clone()),
        policy_out: resolve_knob(groups, config, |k| k.policy_out.clone()),
        prefix_set_in: resolve_knob(groups, config, |k| k.prefix_set_in.clone()),
        prefix_set_out: resolve_knob(groups, config, |k| k.prefix_set_out.clone()),
        allowas_in: resolve_knob(groups, config, |k| k.allowas_in),
        as_override: resolve_knob(groups, config, |k| k.as_override),
        remove_private_as: resolve_knob(groups, config, |k| k.remove_private_as),
        enforce_first_as: resolve_knob(groups, config, |k| k.enforce_first_as),
        otc_local_role: resolve_knob(groups, config, |k| k.otc_local_role),
        route_server_client: resolve_knob(groups, config, |k| k.route_server_client),
        route_reflector_client: resolve_knob(groups, config, |k| k.route_reflector_client),
        rpki_accept_state_community: resolve_knob(groups, config, |k| {
            k.rpki_accept_state_community
        }),
        rpki_send_state_community: resolve_knob(groups, config, |k| k.rpki_send_state_community),
        region_id: resolve_knob(groups, config, |k| k.region_id),
    }
}

/// Apply the already-resolved inheritable *session* knobs onto a peer and
/// return whether the change requires a re-OPEN (bounce). The apply half
/// of the knob machinery, paired with [`resolve_inherited_knobs`], so a
/// caller that resolved the knobs elsewhere (the per-VRF runtime path,
/// which resolves global-side and ships the record) can apply them
/// directly to a live peer. The per-VRF spawn / add path resolves via
/// [`resolve_inherited_knobs`] then applies here; the reconfigure path
/// reuses the returned bounce.
///
/// Covers the knobs that are a pure mutation of peer session state and
/// accumulates the bounce bool exactly as [`apply_inherited`] does. The
/// active/connect-side auth knobs (`password`, `ao_config`) ARE applied
/// here — they write `config.transport` fields the shared FSM connect path
/// reads when the PE dials the CE; their `_refresh` outcomes (which key a
/// shared listener) are discarded, since the per-VRF listener is keyed
/// separately by `refresh_listener_md5` / `refresh_listener_ao`. The
/// remaining refresh-only knobs (`tcp_mss`, `update_source`'s BFD re-arm)
/// still need a live-session reconcile a freshly-materialized peer has no
/// state for, so they are not applied here.
pub(super) fn apply_resolved_session_knobs(peer: &mut Peer, want: &InheritableKnobs) -> bool {
    let mut bounce = false;
    // ebgp-multihop before ttl-security: the two are mutually exclusive
    // and each guard observes the other, so the order must match
    // `apply_inherited`.
    bounce |= super::config::apply_ebgp_multihop(peer, want.ebgp_multihop);
    bounce |= super::config::apply_ttl_security(peer, want.ttl_security.unwrap_or(false));
    bounce |= super::config::apply_port(peer, want.port);
    bounce |= super::config::apply_disable_connected_check(
        peer,
        want.disable_connected_check.unwrap_or(false),
    );
    bounce |= super::config::apply_ip_transparent(peer, want.ip_transparent.unwrap_or(false));
    super::config::apply_passive(peer, want.passive.unwrap_or(false));
    super::config::apply_allowas_in(peer, want.allowas_in);
    super::config::apply_as_override(peer, want.as_override.unwrap_or(false));
    super::config::apply_remove_private_as(peer, want.remove_private_as);
    super::config::apply_enforce_first_as(peer, want.enforce_first_as.unwrap_or(false));
    bounce |= super::config::apply_otc_local_role(peer, want.otc_local_role);
    bounce |=
        super::config::apply_route_server_client(peer, want.route_server_client.unwrap_or(false));
    bounce |= super::config::apply_route_reflector_client(
        peer,
        want.route_reflector_client.unwrap_or(false),
    );
    super::config::apply_rpki_accept_state_community(
        peer,
        want.rpki_accept_state_community.unwrap_or(false),
    );
    super::config::apply_rpki_send_state_community(
        peer,
        want.rpki_send_state_community.unwrap_or(false),
    );
    // An interface name is only a name so far: the per-VRF task finds
    // what it gives among its own VRF's interfaces right after this
    // (`BgpVrf::update_source_resolve`), and reconciles BFD then.
    let _ = super::config::apply_update_source(peer, want.update_source.as_ref());
    // TCP-MD5 password (active/connect side): apply the already-resolved
    // knob onto `config.transport.md5_password`. The shared FSM connect path
    // (`peer_start_connection`) reads it and keys this peer's VRF-bound
    // *connect* socket, so the PE's outbound dial to the CE is authenticated.
    // The listener (passive) side is keyed separately by
    // `BgpVrf::refresh_listener_md5`; the `_refresh` outcome here is discarded.
    let _ = super::config::apply_md5_password(peer, want.password.clone());
    // TCP-AO (active/connect side): apply the resolved key-chain binding onto
    // `config.transport.ao_config`. The resolved key material
    // (`resolved_ao_key`) is filled in later, when the policy actor answers
    // the per-VRF key-chain Register — see `BgpVrf::process_policy_msg`'s
    // KeyChain arm. The listener side is keyed by `refresh_listener_ao`.
    let _ = super::config::apply_ao_config(peer, want.ao_config.clone());
    bounce
}

pub(super) fn apply_inherited(
    groups: &BTreeMap<String, NeighborGroup>,
    policy_tx: &tokio::sync::mpsc::UnboundedSender<crate::policy::Message>,
    peer: &mut Peer,
) -> InheritOutcome {
    recompute_peer_mp(groups, &mut peer.config);
    recompute_peer_nhs(groups, peer);
    // Covers the listen-range case this knob exists for: a dynamic peer
    // is materialized on accept and has no per-neighbor statement, so
    // this is the only place its ADD-PATH mode can come from. No bounce
    // is needed here — the peer has not sent its OPEN yet.
    recompute_peer_addpath(groups, &mut peer.config);
    super::max_prefix::refresh(groups, peer);

    // Resolve every knob up front by constructing the full record. Shared
    // with the per-VRF path via `resolve_inherited_knobs`; the destructure
    // below still makes an unapplied field a compile error here.
    let resolved = resolve_inherited_knobs(groups, &peer.config);
    // Destructure so an unapplied field is a compile error, not a
    // silently-ignored knob. Fields whose apply lands in a follow-up
    // batch are discarded explicitly below — remove the discard when
    // wiring the knob.
    let InheritableKnobs {
        passive,
        update_source,
        port,
        ttl_security,
        ebgp_multihop,
        tcp_mss,
        password,
        ao_config,
        disable_connected_check,
        ip_transparent,
        policy_in,
        policy_out,
        prefix_set_in,
        prefix_set_out,
        allowas_in,
        as_override,
        remove_private_as,
        enforce_first_as,
        otc_local_role,
        route_server_client,
        route_reflector_client,
        rpki_accept_state_community,
        rpki_send_state_community,
        region_id,
    } = resolved;

    // `region_id` (RFC 9572 §6.1) is not a session parameter — no FSM
    // bounce — but the EVPN receive / advertise paths can't reach
    // `neighbor_groups` to resolve it, so cache the resolved value on the
    // peer. Read by cross-region IMET suppression and Type-9 re-origination.
    peer.region_id = region_id;

    let mut outcome = InheritOutcome::default();
    let mut bounce = refresh_evpn_default_encap(groups, peer);
    // ebgp-multihop before ttl-security: the two are mutually
    // exclusive and each apply fn refuses to override the other, so
    // applying ebgp-multihop first lets `apply_ttl_security`'s guard
    // observe it — matching a per-neighbor commit where both leaves'
    // callbacks fire and the guard keeps whichever landed first.
    bounce |= super::config::apply_ebgp_multihop(peer, ebgp_multihop);
    bounce |= super::config::apply_ttl_security(peer, ttl_security.unwrap_or(false));
    bounce |= super::config::apply_port(peer, port);
    bounce |= super::config::apply_disable_connected_check(
        peer,
        disable_connected_check.unwrap_or(false),
    );
    // No listener-refresh outcome flag needed: the listener union folds
    // group opinions in directly, so a peer↔group binding change alone
    // never alters it — only the knob callbacks / group delete do, and
    // those reconcile the listeners themselves.
    bounce |= super::config::apply_ip_transparent(peer, ip_transparent.unwrap_or(false));
    super::config::apply_passive(peer, passive.unwrap_or(false));
    super::config::apply_allowas_in(peer, allowas_in);
    super::config::apply_as_override(peer, as_override.unwrap_or(false));
    super::config::apply_remove_private_as(peer, remove_private_as);
    super::config::apply_enforce_first_as(peer, enforce_first_as.unwrap_or(false));
    // Roles ride the OPEN, so a changed effective role bounces a live
    // member like the transport knobs do.
    bounce |= super::config::apply_otc_local_role(peer, otc_local_role);
    bounce |= super::config::apply_route_server_client(peer, route_server_client.unwrap_or(false));
    bounce |=
        super::config::apply_route_reflector_client(peer, route_reflector_client.unwrap_or(false));
    super::config::apply_rpki_accept_state_community(
        peer,
        rpki_accept_state_community.unwrap_or(false),
    );
    super::config::apply_rpki_send_state_community(
        peer,
        rpki_send_state_community.unwrap_or(false),
    );
    outcome.source_changed = super::config::apply_update_source(peer, update_source.as_ref());
    outcome.mss_refresh = super::config::apply_tcp_mss(peer, tcp_mss);
    outcome.md5_refresh = super::config::apply_md5_password(peer, password);
    outcome.ao_refresh = super::config::apply_ao_config(peer, ao_config);
    // Same reasoning as the password: the MKT is consulted at
    // handshake time, so a live session under the old key must bounce
    // to pick up the new one.
    bounce |= outcome.ao_refresh;
    // A password change must reset the session, like the per-neighbor
    // path: the listener / connect-socket key only takes effect on a
    // fresh connection, so a live session under the old key must bounce.
    // (`tcp-mss` is a clamp on new segments and does not break auth, so
    // it stays out of the bounce set.)
    bounce |= outcome.md5_refresh;
    super::config::apply_peer_policy_ref(
        policy_tx,
        peer,
        crate::policy::PolicyType::PolicyListIn,
        policy_in,
    );
    super::config::apply_peer_policy_ref(
        policy_tx,
        peer,
        crate::policy::PolicyType::PolicyListOut,
        policy_out,
    );
    super::config::apply_peer_policy_ref(
        policy_tx,
        peer,
        crate::policy::PolicyType::PrefixSetIn,
        prefix_set_in,
    );
    super::config::apply_peer_policy_ref(
        policy_tx,
        peer,
        crate::policy::PolicyType::PrefixSetOut,
        prefix_set_out,
    );
    outcome.bounce = bounce;
    outcome
}

/// Re-resolve the full inherited attribute set for every member of
/// group `name` and run the cross-borrow jobs each apply asked for.
/// The full-resolution sibling of [`sweep_members`], used by the
/// knobs whose side effects need `&mut Bgp` (listener clamps, MD5
/// re-keys, BFD reconciles) and by the group-delete cascade.
pub(super) fn sweep_members_inherit(bgp: &mut Bgp, name: &str) {
    let policy_tx = bgp.policy_tx.clone();
    let mut stops: Vec<usize> = Vec::new();
    let mut mss_refresh = false;
    let mut ao_refresh = false;
    // Collect idents, not addresses: the MD5 / BFD reconcilers must be
    // able to reach an interface-keyed (unnumbered) member, whose
    // link-local is not a map key (`get(&peer.address)` would miss it).
    let mut md5_idents: Vec<usize> = Vec::new();
    let mut bfd_idents: Vec<usize> = Vec::new();
    let vpnv6 = AfiSafi::new(Afi::Ip6, Safi::MplsVpn);
    let mut vpnv6_changed: Vec<usize> = Vec::new();
    for (_, peer) in bgp.peers.iter_mut_all() {
        if peer.config.neighbor_group.as_deref() != Some(name) {
            continue;
        }
        let nhs_before = peer.next_hop_self(Afi::Ip6, Safi::MplsVpn);
        let outcome = apply_inherited(&bgp.neighbor_groups, &policy_tx, peer);
        if peer.next_hop_self(Afi::Ip6, Safi::MplsVpn) != nhs_before
            && vpnv6_needs_resync(peer, vpnv6)
        {
            vpnv6_changed.push(peer.ident);
        }
        if outcome.bounce && !matches!(peer.state, State::Idle) {
            stops.push(peer.ident);
        }
        mss_refresh |= outcome.mss_refresh;
        ao_refresh |= outcome.ao_refresh;
        if outcome.md5_refresh {
            md5_idents.push(peer.ident);
        }
        if outcome.source_changed {
            bfd_idents.push(peer.ident);
        }
    }
    for ident in stops {
        bgp.stop_peer(ident);
    }
    // Inherited knobs may have changed update-group signature fields on
    // Established members (outbound bindings, as-override, next-hop
    // knobs, …): re-form their groups now; the commit-end re-sync covers
    // the movers (review finding #4). VPNv6 has no groups: its members
    // whose effective next-hop-self changed are queued for the same
    // re-sync directly.
    bgp.regroup_resync.extend(vpnv6_changed);
    super::config::regroup_stale_peers(bgp);
    if mss_refresh {
        super::config::apply_tcp_mss_refresh_all(bgp);
    }
    if ao_refresh {
        super::config::apply_ao_refresh_all(bgp);
    }
    // Unconditional (cheap, idempotent): this sweep also serves the
    // group-delete cascade, where a deleted `ip-transparent` opinion
    // must drop out of the listener union.
    super::config::apply_ip_transparent_refresh_all(bgp);
    for ident in md5_idents {
        super::config::apply_md5_refresh_for_ident(bgp, ident);
    }
    for ident in bfd_idents {
        super::config::update_source_resolve(bgp, ident);
        let _ = super::config::bfd_apply_ident(bgp, ident);
    }
}

/// Decide what to do with one peer that references the group whose
/// `remote-as` just changed. Pure function so the (small) sweep logic
/// is unit-testable without standing up a full [`Bgp`] instance.
///
/// `peer_remote_as` / `peer_inherited` describe the peer's current
/// state; `new_asn` is the group's new value (`None` = removed).
/// Returns the action the sweep should take.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum SweepAction {
    /// Peer is unaffected — either it doesn't reference this group's
    /// remote-as for its own (explicit per-peer override wins), or
    /// the value didn't actually change.
    Ignore,
    /// Adopt the new asn. Caller must rewrite `peer.remote_as`,
    /// mark `remote_as_inherited = true`, refresh `peer_type` and
    /// kick `peer.start()`.
    Adopt(u32),
    /// Peer was inherited and its asn changed — caller must rewrite
    /// the new asn, then bounce the session via `Event::Stop` so the
    /// FSM renegotiates.
    Rebounce(u32),
    /// Group's remote-as was deleted while this peer was inherited —
    /// caller must reset `remote_as = 0`, clear inheritance, deactivate
    /// the peer and send `Event::Stop`.
    TearDown,
}

pub(super) fn sweep_action(
    peer_remote_as: u32,
    peer_inherited: bool,
    peer_active: bool,
    new_asn: Option<u32>,
) -> SweepAction {
    // Explicit per-peer remote-as always wins.
    if !peer_inherited && peer_remote_as != 0 {
        return SweepAction::Ignore;
    }
    match new_asn {
        Some(asn) => {
            if peer_remote_as == asn {
                SweepAction::Ignore
            } else if peer_active {
                SweepAction::Rebounce(asn)
            } else {
                SweepAction::Adopt(asn)
            }
        }
        None if peer_inherited => SweepAction::TearDown,
        None => SweepAction::Ignore,
    }
}

/// Apply [`sweep_action`] to every peer whose `config.neighbor_group`
/// matches `name`. Collects FSM stop signals to send after the
/// peer-iteration borrow ends.
fn sweep_peers_for_group(bgp: &mut Bgp, name: &str, new_asn: Option<u32>) {
    let local_asn = bgp.asn;
    let mut stops: Vec<usize> = Vec::new();
    let mut inactive_dynamic = Vec::new();
    // Members whose session type may have changed: BFD infers its hop
    // mode from it.
    let mut retyped: Vec<usize> = Vec::new();

    // Interface-keyed peers carry the group back-reference even when
    // their remote-as came from the interface-neighbor cfg itself (the
    // reference also drives afi-safi inheritance). The remote-as sweep
    // must not adopt over such an explicit spec — `remote-as external`
    // materializes as the 0 placeholder, which the zero-means-unset
    // heuristic in [`sweep_action`] would otherwise treat as
    // group-eligible.
    let explicit_ifnames: std::collections::BTreeSet<&str> = bgp
        .interface_neighbors
        .iter()
        .filter(|(_, cfg)| cfg.remote_as != super::interface_neighbor::RemoteAsSpec::Unset)
        .map(|(ifname, _)| ifname.as_str())
        .collect();

    // `iter_mut_all` so interface-keyed (IPv6 unnumbered) members are
    // swept too — `iter_mut` silently skips them, which left an
    // unnumbered peer's inherited remote-as frozen across group edits.
    for (_, peer) in bgp.peers.iter_mut_all() {
        if peer.config.neighbor_group.as_deref() != Some(name) {
            continue;
        }
        if matches!(peer.origin, PeerOrigin::Interface { .. })
            && peer
                .ifname
                .as_deref()
                .is_some_and(|ifname| explicit_ifnames.contains(ifname))
        {
            continue;
        }
        match sweep_action(
            peer.remote_as,
            peer.config.remote_as_inherited,
            peer.active,
            new_asn,
        ) {
            SweepAction::Ignore => {}
            SweepAction::Adopt(asn) => {
                peer.remote_as = asn;
                peer.config.remote_as_inherited = true;
                peer.peer_type = if asn == local_asn {
                    PeerType::IBGP
                } else {
                    PeerType::EBGP
                };
                peer.start();
                retyped.push(peer.ident);
            }
            SweepAction::Rebounce(asn) => {
                peer.remote_as = asn;
                peer.config.remote_as_inherited = true;
                peer.peer_type = if asn == local_asn {
                    PeerType::IBGP
                } else {
                    PeerType::EBGP
                };
                peer.active = false;
                stops.push(peer.ident);
                retyped.push(peer.ident);
            }
            SweepAction::TearDown => {
                peer.remote_as = 0;
                peer.config.remote_as_inherited = false;
                peer.active = false;
                if matches!(peer.origin, PeerOrigin::Dynamic { .. })
                    && !matches!(
                        peer.state,
                        State::OpenSent | State::OpenConfirm | State::Established
                    )
                {
                    // No session to end, so the session-end reaper would never
                    // run: a `maximum-prefix` hold keeps the peer in Idle.
                    inactive_dynamic.push(peer.address);
                } else {
                    stops.push(peer.ident);
                }
            }
        }
    }

    super::dynamic_neighbors::remove_dynamic_peers(bgp, inactive_dynamic);
    for ident in stops {
        bgp.stop_peer(ident);
    }
    for ident in retyped {
        let _ = super::config::bfd_apply_ident(bgp, ident);
    }
}

/// Empty initialiser for the per-Bgp neighbor-group map. Centralised
/// so `Bgp::new` doesn't need to know the storage type.
pub fn empty_map() -> BTreeMap<String, NeighborGroup> {
    BTreeMap::new()
}

/// Look up the `remote-as` advertised by the named neighbor-group, if
/// any. Returns `None` when the group is absent or has no `remote-as`
/// set — both cases mean "the referring peer cannot start yet" and
/// the caller is expected to leave the peer dormant.
pub fn group_remote_as(bgp: &Bgp, name: &str) -> Option<u32> {
    bgp.neighbor_groups.get(name)?.remote_as
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_as_present() {
        let mut map: BTreeMap<String, NeighborGroup> = BTreeMap::new();
        map.insert(
            "RR".into(),
            NeighborGroup {
                remote_as: Some(65000),
                ..Default::default()
            },
        );
        assert_eq!(map.get("RR").and_then(|g| g.remote_as), Some(65000));
    }

    #[test]
    fn remote_as_absent_when_group_missing() {
        let map: BTreeMap<String, NeighborGroup> = BTreeMap::new();
        assert!(!map.contains_key("RR"));
    }

    #[test]
    fn remote_as_absent_when_group_has_no_asn() {
        let mut map: BTreeMap<String, NeighborGroup> = BTreeMap::new();
        map.insert("RR".into(), NeighborGroup::default());
        assert_eq!(map.get("RR").and_then(|g| g.remote_as), None);
    }

    // Sweep-decision matrix. Inputs: (peer_remote_as, peer_inherited,
    // peer_active, new_asn). The pure helper keeps the decision logic
    // in [`sweep_peers_for_group`] testable without standing up a
    // full Bgp instance.

    #[test]
    fn sweep_ignores_explicit_per_peer_override() {
        // Peer has its own explicit asn — group change must not touch
        // it regardless of Set/Delete.
        assert_eq!(
            sweep_action(65001, false, false, Some(65000)),
            SweepAction::Ignore
        );
        assert_eq!(sweep_action(65001, false, false, None), SweepAction::Ignore);
    }

    #[test]
    fn sweep_adopts_when_dormant_inherited_peer_gets_asn() {
        assert_eq!(
            sweep_action(0, true, false, Some(65000)),
            SweepAction::Adopt(65000),
        );
    }

    #[test]
    fn sweep_adopts_when_peer_has_no_remote_as_at_all() {
        // Static peer with only `neighbor-group X` reference — the
        // inheritance flag may not yet be flipped (e.g. peer created
        // before the group was). `remote_as == 0` is the trigger.
        assert_eq!(
            sweep_action(0, false, false, Some(65000)),
            SweepAction::Adopt(65000),
        );
    }

    #[test]
    fn sweep_rebounces_when_active_inherited_peers_asn_changes() {
        assert_eq!(
            sweep_action(65000, true, true, Some(65001)),
            SweepAction::Rebounce(65001),
        );
    }

    #[test]
    fn sweep_ignores_no_op_change() {
        assert_eq!(
            sweep_action(65000, true, true, Some(65000)),
            SweepAction::Ignore,
        );
    }

    #[test]
    fn sweep_tears_down_inherited_peer_on_delete() {
        assert_eq!(sweep_action(65000, true, true, None), SweepAction::TearDown);
        assert_eq!(
            sweep_action(65000, true, false, None),
            SweepAction::TearDown
        );
    }

    #[test]
    fn sweep_ignores_delete_when_peer_has_no_asn_anyway() {
        // Peer was never inherited and never got an explicit asn —
        // Delete on the group is a no-op from the sweep's perspective.
        assert_eq!(sweep_action(0, false, false, None), SweepAction::Ignore);
    }

    #[test]
    fn mp_family_expand_fans_out_mup_to_both_afis() {
        // `mup` enables both IPv4-MUP and IPv6-MUP (draft-ietf-bess-mup-safi).
        assert_eq!(
            mp_family_expand(AfiSafi::new(Afi::Ip, Safi::Mup)),
            vec![
                AfiSafi::new(Afi::Ip, Safi::Mup),
                AfiSafi::new(Afi::Ip6, Safi::Mup),
            ]
        );
        // Every other family passes through unchanged.
        let v4 = AfiSafi::new(Afi::Ip, Safi::Unicast);
        assert_eq!(mp_family_expand(v4), vec![v4]);
    }

    // [`effective_mp`] precedence matrix: built-in default (IPv4
    // unicast on) < group opinions < per-peer explicit statements.

    fn v4() -> AfiSafi {
        AfiSafi::new(Afi::Ip, Safi::Unicast)
    }

    fn v6() -> AfiSafi {
        AfiSafi::new(Afi::Ip6, Safi::Unicast)
    }

    fn families(mp: &AfiSafis<bool>) -> Vec<AfiSafi> {
        mp.keys().copied().collect()
    }

    /// Group `afi-safi <family> enabled <bool>` entry shorthand.
    fn entry(enabled: bool) -> GroupAfiSafi {
        GroupAfiSafi {
            enabled,
            ..Default::default()
        }
    }

    #[test]
    fn effective_mp_default_is_ipv4_unicast_only() {
        let mp = effective_mp(None, &BTreeMap::new());
        assert_eq!(families(&mp), vec![v4()]);
    }

    #[test]
    fn effective_mp_group_enables_extra_family() {
        let group = BTreeMap::from([(v6(), entry(true))]);
        let mp = effective_mp(Some(&group), &BTreeMap::new());
        assert_eq!(families(&mp), vec![v4(), v6()]);
    }

    #[test]
    fn effective_mp_group_disables_the_ipv4_default() {
        let group = BTreeMap::from([(v4(), entry(false)), (v6(), entry(true))]);
        let mp = effective_mp(Some(&group), &BTreeMap::new());
        assert_eq!(families(&mp), vec![v6()]);
    }

    #[test]
    fn effective_mp_explicit_wins_over_group() {
        // Group switches v4 off, but the peer's own `afi-safi ipv4
        // enabled true` stands; group's v6 opinion is unopposed.
        let group = BTreeMap::from([(v4(), entry(false)), (v6(), entry(true))]);
        let explicit = BTreeMap::from([(v4(), true)]);
        let mp = effective_mp(Some(&group), &explicit);
        assert_eq!(families(&mp), vec![v4(), v6()]);

        // ... and the mirror: group on, explicit off.
        let group = BTreeMap::from([(v6(), entry(true))]);
        let explicit = BTreeMap::from([(v6(), false)]);
        let mp = effective_mp(Some(&group), &explicit);
        assert_eq!(families(&mp), vec![v4()]);
    }

    #[test]
    fn effective_mp_explicit_without_group() {
        let explicit = BTreeMap::from([(v4(), false), (v6(), true)]);
        let mp = effective_mp(None, &explicit);
        assert_eq!(families(&mp), vec![v6()]);
    }

    #[test]
    fn effective_mp_group_gone_restores_default() {
        // Same shape the group-delete cascade produces: reference
        // still set on the peer, lookup misses → opinions = None.
        let mp = effective_mp(None, &BTreeMap::new());
        assert!(mp.has(&v4()));
        assert!(!mp.has(&v6()));
    }
}
