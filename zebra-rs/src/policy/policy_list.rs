use std::collections::BTreeMap;
use std::fmt::Write;
use std::net::IpAddr;

use anyhow::{Context, Error, Result};
use bgp_packet::Origin;
use strum_macros::{Display, EnumString};

use crate::config::{Args, ConfigOp};

use super::{
    AsPathSet, AsPathSetConfig, CommunitySet, CommunitySetConfig, ExtCommunitySet,
    ExtCommunitySetConfig, LargeCommunitySet, LargeCommunitySetConfig, Policy, PrefixSet,
    PrefixSetConfig,
};

#[derive(Default, Clone, Debug, PartialEq)]
pub struct PolicyList {
    pub entry: BTreeMap<u32, PolicyEntry>,
    pub delete: bool,
}

impl PolicyList {
    pub fn entry(&mut self, seq: u32) -> &mut PolicyEntry {
        self.entry.entry(seq).or_default()
    }

    pub fn lookup(&mut self, seq: &u32) -> Option<&mut PolicyEntry> {
        self.entry.get_mut(seq)
    }

    /// Whether the verdict can depend on a route's origin validation
    /// state: an entry of this policy, or of one it calls, has a
    /// `match rpki`. A change of that state then has to run the policy
    /// again.
    pub fn uses_rpki(&self) -> bool {
        self.entry.values().any(|entry| {
            entry.match_rpki.is_some()
                || entry
                    .call_policy
                    .as_ref()
                    .is_some_and(|callee| callee.uses_rpki())
        })
    }

    /// [`Self::uses_rpki`] for the outcome of the verification of a
    /// route's AS_PATH: an entry of this policy, or of one it calls,
    /// has a `match aspa`.
    pub fn uses_aspa(&self) -> bool {
        self.entry.values().any(|entry| {
            entry.match_aspa.is_some()
                || entry
                    .call_policy
                    .as_ref()
                    .is_some_and(|callee| callee.uses_aspa())
        })
    }
}

/// Per-entry terminal action. `permit` accepts the route and stops
/// scanning. `deny` rejects the route. `next` falls through to the
/// next entry (after applying any `set`).
///
/// `Default` returns `Permit` so a partially-constructed
/// `PolicyEntry` (e.g. mid config commit, before the YANG callback
/// has fired) doesn't silently flip semantics. The YANG schema
/// requires `action` to be explicitly set on every entry, so the
/// default is only ever observed transiently.
#[derive(EnumString, Display, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PolicyAction {
    #[default]
    #[strum(serialize = "permit")]
    Permit,
    #[strum(serialize = "next")]
    Next,
    #[strum(serialize = "deny")]
    Deny,
}

fn parse_origin(s: &str) -> Result<Origin> {
    match s {
        "igp" => Ok(Origin::Igp),
        "egp" => Ok(Origin::Egp),
        "incomplete" => Ok(Origin::Incomplete),
        other => Err(anyhow::anyhow!("invalid origin: {}", other)),
    }
}

/// BGP-EVPN NLRI route type discriminator for `match evpn
/// route-type ...`. Variant names follow RFC 7432 §7.1–7.4 and
/// RFC 9136 (Type-5). The strum tags match the YANG enum names
/// so the same string round-trips through config.
#[derive(EnumString, Display, Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvpnRouteType {
    #[strum(serialize = "ead")]
    Ead,
    #[strum(serialize = "es")]
    EthernetSegment,
    #[strum(serialize = "macip")]
    MacIp,
    #[strum(serialize = "multicast")]
    Multicast,
    #[strum(serialize = "prefix")]
    Prefix,
    #[strum(serialize = "smet")]
    Smet,
}

fn parse_evpn_route_type(s: &str) -> Result<EvpnRouteType> {
    s.parse::<EvpnRouteType>()
        .map_err(|_| anyhow::anyhow!("invalid evpn route-type: {}", s))
}

/// Set-action config for `set as-path-prepend ASN repeat NUM`.
/// At apply time the same ASN is prepended `repeat` times onto
/// AS_PATH — equivalent to IOS-XR's `prepend as-path NUM repeats N`.
#[derive(Clone, Debug, PartialEq)]
pub struct AsPathPrependConfig {
    pub asn: u32,
    pub repeat: u8,
}

impl AsPathPrependConfig {
    pub fn new(asn: u32) -> Self {
        Self { asn, repeat: 1 }
    }
}

/// Operator for numeric match clauses (`match med`,
/// `match as-path-len`, `match as-path-len-uniq`,
/// `match local-preference`, `match weight`) of shape
/// `{eq|le|ge} NUM`. The operand is bundled into the variant so
/// the type itself encodes "exactly one operator with its value".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NumericMatch {
    Eq(u32),
    Le(u32),
    Ge(u32),
}

impl NumericMatch {
    pub fn op_str(&self) -> &'static str {
        match self {
            NumericMatch::Eq(_) => "eq",
            NumericMatch::Le(_) => "le",
            NumericMatch::Ge(_) => "ge",
        }
    }

    pub fn value(&self) -> u32 {
        match self {
            NumericMatch::Eq(v) | NumericMatch::Le(v) | NumericMatch::Ge(v) => *v,
        }
    }

    pub fn matches(&self, v: u32) -> bool {
        match self {
            NumericMatch::Eq(target) => v == *target,
            NumericMatch::Le(target) => v <= *target,
            NumericMatch::Ge(target) => v >= *target,
        }
    }
}

/// Target for `set next-hop`. Either an explicit address or the
/// `self` keyword, which resolves at apply time to the local
/// router identifier used for the BGP session that's advertising
/// the route. IPv6 addresses are parsed and stored but currently
/// do not affect the route — `BgpNexthop` is IPv4-only today.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetNextHop {
    Address(IpAddr),
    SelfAddr,
}

/// Operator for numeric set actions (`set local-preference`,
/// `set med`) of shape `{set NUM | add NUM | sub NUM}`.
/// `Set` overwrites the attribute; `Add` and `Sub` mutate the
/// route's current value (treating absence as 0). Underflow on
/// `Sub` and overflow on `Add` saturate; arithmetic never drops
/// the route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NumericSet {
    Set(u32),
    Add(u32),
    Sub(u32),
}

impl NumericSet {
    pub fn op_str(&self) -> &'static str {
        match self {
            NumericSet::Set(_) => "set",
            NumericSet::Add(_) => "add",
            NumericSet::Sub(_) => "sub",
        }
    }

    pub fn value(&self) -> u32 {
        match self {
            NumericSet::Set(v) | NumericSet::Add(v) | NumericSet::Sub(v) => *v,
        }
    }

    /// Apply the action to the route's current value, treating
    /// absence as 0 and saturating on overflow / underflow.
    pub fn apply(&self, current: u32) -> u32 {
        match self {
            NumericSet::Set(v) => *v,
            NumericSet::Add(v) => current.saturating_add(*v),
            NumericSet::Sub(v) => current.saturating_sub(*v),
        }
    }
}

/// Operation applied by `set community NAME {|additive|delete}`.
/// `Replace` overwrites the COMMUNITIES attribute with the set's
/// members; `Additive` merges them in; `Delete` removes them
/// (set difference).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SetCommunityMode {
    #[default]
    Replace,
    Additive,
    Delete,
}

/// Set-action config for `set {community|ext-community|large-community}
/// NAME {|additive|delete}`. `name` references a set of that kind, `S`;
/// `resolved` is populated by `policy_entry_sync` from its registry.
///
/// A commit brings `name` and the mode as separate leaves in either order
/// (`additive` and `delete` sort before `name`), and another name as a
/// delete and a set of `name` alone. So each leaf is kept as it comes, and
/// `name` is empty while only the mode is there: within a commit only, as
/// the schema makes `name` mandatory.
#[derive(Clone, Debug, PartialEq)]
pub struct SetCommunityAction<S> {
    pub name: String,
    pub mode: SetCommunityMode,
    pub resolved: Option<S>,
}

pub type SetCommunityConfig = SetCommunityAction<CommunitySet>;
pub type SetExtCommunityConfig = SetCommunityAction<ExtCommunitySet>;
pub type SetLargeCommunityConfig = SetCommunityAction<LargeCommunitySet>;

impl<S> SetCommunityAction<S> {
    pub fn new(name: String) -> Self {
        Self {
            name,
            mode: SetCommunityMode::Replace,
            resolved: None,
        }
    }

    /// Set or, with an empty `name`, delete the `name` leaf of `action`.
    fn set_name(action: &mut Option<Self>, name: String) {
        action.get_or_insert_with(|| Self::new(String::new())).name = name;
        Self::drop_if_unset(action);
    }

    /// Set the `additive` or `delete` leaf of `action`.
    fn set_mode(action: &mut Option<Self>, mode: SetCommunityMode) {
        action.get_or_insert_with(|| Self::new(String::new())).mode = mode;
    }

    /// Delete the leaf of `mode`, unless the other one has replaced it.
    fn clear_mode(action: &mut Option<Self>, mode: SetCommunityMode) {
        if let Some(cfg) = action.as_mut()
            && cfg.mode == mode
        {
            cfg.mode = SetCommunityMode::Replace;
        }
        Self::drop_if_unset(action);
    }

    /// With none of its leaves left there is no action.
    fn drop_if_unset(action: &mut Option<Self>) {
        action.take_if(|cfg| cfg.name.is_empty() && cfg.mode == SetCommunityMode::Replace);
    }
}

#[derive(Default, Clone, Debug, PartialEq)]
pub struct PolicyEntry {
    // Match.
    pub prefix_set_name: Option<String>,
    pub prefix_set: Option<PrefixSet>,
    pub community_set_name: Option<String>,
    pub community_set: Option<CommunitySet>,
    pub ext_community_set_name: Option<String>,
    pub ext_community_set: Option<ExtCommunitySet>,
    pub large_community_set_name: Option<String>,
    pub large_community_set: Option<LargeCommunitySet>,
    pub as_path_set_name: Option<String>,
    pub as_path_set: Option<AsPathSet>,
    pub match_next_hop: Option<IpAddr>,
    pub match_med: Option<NumericMatch>,
    pub match_as_path_len: Option<NumericMatch>,
    pub match_as_path_len_uniq: Option<NumericMatch>,
    pub match_local_pref: Option<NumericMatch>,
    pub match_weight: Option<NumericMatch>,
    pub match_origin: Option<Origin>,
    pub match_source_vrf: Option<String>,
    pub match_evpn_route_type: Option<EvpnRouteType>,
    pub match_evpn_vni: Option<u32>,
    /// `match color N` — true when the route's EXT_COMMUNITIES list
    /// contains a Color extended community (RFC 9012 §4.3, type
    /// 0x03 0x0b) with value `N`. CO bits are not compared in v1;
    /// the value field is the discriminator.
    pub match_color: Option<u32>,
    /// `match tag N` — the route's tag equals `N`.
    ///
    /// The tag is a non-wire per-route marker: SONiC sets it on ingress
    /// (`FROM_BGP_PEER`) and matches it on egress (the TSA route-map and
    /// `CHECK_IDF_ISOLATION`), so it has to survive in the RIB between
    /// the two — the same lifecycle as `weight`, and stored beside it.
    pub match_tag: Option<u32>,
    /// `match rpki valid | invalid | not-found` — the route's origin
    /// validation state (RFC 6811) is this one.
    ///
    /// The state is given to a received IPv4 or IPv6 unicast route by
    /// the BGP instance that receives it, before its inbound policy
    /// runs. Every other route — another family, a locally originated or
    /// redistributed one — is `not-found`, as RFC 6811 has it for a
    /// route nothing was looked up for.
    pub match_rpki: Option<crate::rpki::RpkiState>,
    /// `match aspa valid | unknown | invalid` — the verification of the
    /// route's AS_PATH against the ASPA records
    /// (draft-ietf-sidrops-aspa-verification) came to this.
    ///
    /// A received IPv4 or IPv6 unicast route is verified by the BGP
    /// instance that receives it, before its inbound policy runs, when
    /// it came from an eBGP neighbor with an `otc-local-role`. Every
    /// other route is unverified, which is none of the three: no
    /// `match aspa` clause holds for it.
    pub match_aspa: Option<crate::rpki::AspaState>,
    // Set.
    pub local_pref: Option<NumericSet>,
    pub med: Option<NumericSet>,
    pub weight: Option<u32>,
    pub set_community: Option<SetCommunityConfig>,
    pub set_ext_community: Option<SetExtCommunityConfig>,
    pub set_large_community: Option<SetLargeCommunityConfig>,
    pub set_as_path_prepend: Option<AsPathPrependConfig>,
    /// The `repeat` leaf of `set as-path-prepend`, kept while its `asn` is
    /// not there: a commit that changes the ASN deletes it and sets it
    /// again, and does not send a `repeat` that stays as it is.
    pub as_path_prepend_repeat: Option<u8>,
    pub set_next_hop: Option<SetNextHop>,
    pub set_origin: Option<Origin>,
    /// `set color N` — append a Color extended community (RFC 9012
    /// §4.3) with CO bits = 00 and value `N` to the route's
    /// EXT_COMMUNITIES attribute. v1 always emits a single Color
    /// entry; multi-color fallback ordering (RFC 9256 §2.5) is a
    /// follow-up once the resolver consumes color lists.
    pub set_color: Option<u32>,
    /// `set prefix-sid label-index N` — replace the BGP Prefix-SID
    /// attribute (RFC 8669, attr 40) with a single Label-Index TLV
    /// whose flags = 0 and label_index = `N`. Any previously-set
    /// SRGB / SRv6-service TLVs on the route are dropped — the
    /// route-map is authoritative when the operator chose to set
    /// the label-index explicitly.
    pub set_prefix_sid_label_index: Option<u32>,
    /// `set tag N` — stamp the route with tag `N`. 0 means "no tag",
    /// matching FRR, so a tag of 0 cannot be matched.
    pub set_tag: Option<u32>,
    /// `call <policy>` — evaluate another policy from this entry, after
    /// this entry's `match` clauses have matched and before its terminal
    /// action. A callee `deny` denies the caller; a callee `permit`
    /// continues with this entry's own `set` clauses and action. The
    /// callee's `set` clauses are kept either way.
    pub call_name: Option<String>,
    /// Resolved callee, filled by [`resolve_calls`] at commit.
    ///
    /// `Arc` rather than `Box`: a box would deep-clone the callee into
    /// every caller, so a shared callee (A calls B and C, both call D)
    /// is duplicated per path and nesting multiplies it. Sharing by
    /// pointer keeps the resolved structure a DAG whose size is linear
    /// in the configuration however the calls fan out — which is what
    /// lets chain length go unbounded.
    ///
    /// `None` while `call_name` is `Some` means unresolved or cyclic,
    /// and the entry denies: the engine's convention is that a
    /// bound-but-unresolved reference is deny-all.
    pub call_policy: Option<std::sync::Arc<PolicyList>>,
    // Action.
    pub action: PolicyAction,
}

/// Resolve every `call` reference in `config` into an `Arc` of the
/// callee's already-resolved form, and report the policies that could
/// not be resolved.
///
/// There is deliberately **no depth limit**. A cap would only ever be an
/// approximation of the one structural condition that is actually
/// unresolvable — a cycle — which is detected here exactly, in O(V+E),
/// by a three-colour DFS. Any acyclic chain resolves however long it is.
///
/// Resolution order is what makes that possible: with cycles removed the
/// call graph is a DAG, so walking it in reverse topological order means
/// a callee is always already resolved when its caller needs it. Each
/// policy is processed once and each call edge costs one `Arc` clone,
/// independent of chain length or fan-out.
///
/// Returns the names whose `call` could not be resolved, so the caller
/// can log them once. Entries referencing them keep `call_policy = None`
/// and therefore deny.
pub fn resolve_calls(config: &mut BTreeMap<String, PolicyList>) -> Vec<String> {
    use std::sync::Arc;

    // Edges: caller -> callees. Only names that exist as policies can be
    // resolved; a call to an undefined name simply has no edge and stays
    // unresolved (deny), and re-resolves if the name is defined later.
    let mut edges: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (name, list) in config.iter() {
        let mut callees: Vec<String> = list
            .entry
            .values()
            .filter_map(|e| e.call_name.clone())
            .filter(|c| config.contains_key(c))
            .collect();
        callees.sort();
        callees.dedup();
        edges.insert(name.clone(), callees);
    }

    // Three-colour DFS, iterative so the traversal itself imposes no
    // depth limit either. White = unvisited, Grey = on the current path,
    // Black = finished. A grey target is a back edge, i.e. a cycle.
    #[derive(Clone, Copy, PartialEq)]
    enum Colour {
        White,
        Grey,
        Black,
    }
    let mut colour: BTreeMap<String, Colour> =
        config.keys().map(|n| (n.clone(), Colour::White)).collect();
    let mut on_cycle: std::collections::BTreeSet<String> = Default::default();
    // Finish order; reversing it yields callees before callers.
    let mut finished: Vec<String> = Vec::with_capacity(config.len());

    for root in config.keys() {
        if colour[root] != Colour::White {
            continue;
        }
        // (node, index of the next callee to visit)
        let mut stack: Vec<(String, usize)> = vec![(root.clone(), 0)];
        colour.insert(root.clone(), Colour::Grey);
        while let Some((node, idx)) = stack.pop() {
            let callees = edges.get(&node).cloned().unwrap_or_default();
            if idx < callees.len() {
                // Re-push the parent to resume at the next callee.
                stack.push((node.clone(), idx + 1));
                let next = &callees[idx];
                match colour.get(next).copied().unwrap_or(Colour::Black) {
                    Colour::White => {
                        colour.insert(next.clone(), Colour::Grey);
                        stack.push((next.clone(), 0));
                    }
                    Colour::Grey => {
                        // Back edge: every node on the current path from
                        // `next` through `node` is a member of the
                        // cycle, and ALL of them must be marked. Marking
                        // only the two endpoints — the previous
                        // behaviour — left the intermediate members of a
                        // 4+-policy cycle resolving their calls against
                        // a chain that denies at runtime through the
                        // broken link, while `show` reported
                        // `call_resolved: true` for them. The stack IS
                        // the grey path (a frame is pushed on entry and
                        // popped only at finish), so the segment from
                        // `next` onward is exactly the cycle.
                        let from = stack.iter().position(|(n, _)| n == next).unwrap_or(0);
                        for (member, _) in &stack[from..] {
                            on_cycle.insert(member.clone());
                        }
                        on_cycle.insert(next.clone());
                    }
                    Colour::Black => {}
                }
            } else {
                colour.insert(node.clone(), Colour::Black);
                finished.push(node);
            }
        }
    }

    // Reverse finish order = callees before callers.
    let mut unresolved: Vec<String> = Vec::new();
    let mut resolved: BTreeMap<String, Arc<PolicyList>> = BTreeMap::new();
    for name in finished {
        // Take the policy out, fill in its callees, put it back, and
        // publish an Arc of the finished form for its callers.
        let Some(mut list) = config.remove(&name) else {
            continue;
        };
        let mut failed = false;
        for entry in list.entry.values_mut() {
            let Some(callee) = entry.call_name.clone() else {
                entry.call_policy = None;
                continue;
            };
            if on_cycle.contains(&name) || on_cycle.contains(&callee) {
                entry.call_policy = None;
                failed = true;
                continue;
            }
            entry.call_policy = resolved.get(&callee).cloned();
            if entry.call_policy.is_none() {
                failed = true;
            }
        }
        if failed {
            unresolved.push(name.clone());
        }
        resolved.insert(name.clone(), Arc::new(list.clone()));
        config.insert(name, list);
    }
    unresolved
}

/// Names that transitively call any policy in `changed`, i.e. every
/// policy whose resolved form may have moved because something it calls
/// (directly or indirectly) did.
///
/// Computed as a closure over the reversed call graph rather than by
/// iterating a fixpoint: a fixpoint needs a bound to terminate safely,
/// while a graph walk visits each node once by construction and so has
/// no length limit to choose.
pub fn callers_of(
    config: &BTreeMap<String, PolicyList>,
    changed: &std::collections::BTreeSet<String>,
) -> std::collections::BTreeSet<String> {
    // Reverse edges: callee -> callers.
    let mut callers: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (name, list) in config.iter() {
        for entry in list.entry.values() {
            if let Some(callee) = &entry.call_name {
                callers
                    .entry(callee.clone())
                    .or_default()
                    .push(name.clone());
            }
        }
    }

    let mut out: std::collections::BTreeSet<String> = Default::default();
    let mut queue: Vec<String> = changed.iter().cloned().collect();
    while let Some(node) = queue.pop() {
        for caller in callers.get(&node).cloned().unwrap_or_default() {
            if out.insert(caller.clone()) {
                queue.push(caller);
            }
        }
    }
    // The changed policies themselves are the caller's concern, not
    // ours: this reports only what they drag along with them.
    for name in changed {
        out.remove(name);
    }
    out
}

pub fn policy_entry_sync(
    policy_list: &mut PolicyList,
    prefix_set: &PrefixSetConfig,
    community_set: &CommunitySetConfig,
    ext_community_set: &ExtCommunitySetConfig,
    large_community_set: &LargeCommunitySetConfig,
    as_path_set: &AsPathSetConfig,
) {
    for policy in policy_list.entry.values_mut() {
        // By name alone: a `match` taken out of the entry has none, and
        // the set it was resolved to goes with it.
        let name = policy.prefix_set_name.as_ref();
        policy.prefix_set = name.and_then(|n| prefix_set.config.get(n)).cloned();
        let name = policy.community_set_name.as_ref();
        policy.community_set = name.and_then(|n| community_set.config.get(n)).cloned();
        let name = policy.ext_community_set_name.as_ref();
        policy.ext_community_set = name.and_then(|n| ext_community_set.config.get(n)).cloned();
        let name = policy.large_community_set_name.as_ref();
        policy.large_community_set = name
            .and_then(|n| large_community_set.config.get(n))
            .cloned();
        let name = policy.as_path_set_name.as_ref();
        policy.as_path_set = name.and_then(|n| as_path_set.config.get(n)).cloned();
        if let Some(cfg) = policy.set_community.as_mut() {
            cfg.resolved = community_set.config.get(&cfg.name).cloned();
        }
        if let Some(cfg) = policy.set_ext_community.as_mut() {
            cfg.resolved = ext_community_set.config.get(&cfg.name).cloned();
        }
        if let Some(cfg) = policy.set_large_community.as_mut() {
            cfg.resolved = large_community_set.config.get(&cfg.name).cloned();
        }
    }
}

pub struct PolicyConfig {
    pub config: BTreeMap<String, PolicyList>,
    pub cache: BTreeMap<String, PolicyList>,
    builder: ConfigBuilder,
}

impl PolicyConfig {
    pub fn new() -> Self {
        PolicyConfig {
            config: BTreeMap::new(),
            cache: BTreeMap::new(),
            builder: ConfigBuilder::new(),
        }
    }

    pub fn exec(&mut self, path: String, mut args: Args, op: ConfigOp) -> Result<()> {
        const CONFIG_ERR: &str = "missing config handler";
        const POLICY_NAME_ERR: &str = "missing policy name arg";
        const ENTRY_SEQ_ERR: &str = "missing entry sequence number arg";

        let handler = self
            .builder
            .map
            .get(&(path.to_string(), op))
            .context(CONFIG_ERR)?;

        let name = args.string().context(POLICY_NAME_ERR)?;
        if !path.starts_with("/policy/entry") {
            handler(&mut self.config, &mut self.cache, name, 0, &mut args)
        } else {
            let seq = args.u32().context(ENTRY_SEQ_ERR)?;
            handler(&mut self.config, &mut self.cache, name, seq, &mut args)
        }
    }

    /// Take the edited policies of `cache` into `config` and send what
    /// has changed. `resynced` names the policies that were not edited,
    /// and have been resolved anew because a set they use has changed:
    /// they, and whatever calls them, are sent as well.
    #[allow(clippy::too_many_arguments)]
    pub fn commit<S: crate::policy::Syncer>(
        config: &mut BTreeMap<String, PolicyList>,
        cache: &mut BTreeMap<String, PolicyList>,
        resynced: std::collections::BTreeSet<String>,
        prefix_config: &PrefixSetConfig,
        community_config: &CommunitySetConfig,
        ext_community_config: &ExtCommunitySetConfig,
        large_community_config: &LargeCommunitySetConfig,
        as_path_config: &AsPathSetConfig,
        syncer: S,
    ) {
        // Merge the batch into `config` first, then resolve calls across
        // the whole map, then notify. Firing per policy inside the drain
        // loop would publish a caller before a callee defined in the same
        // batch had been resolved, so the caller would go out with
        // `call_policy: None` — denying — until something unrelated
        // touched it again.
        let mut changed = resynced;
        let mut removed: Vec<String> = Vec::new();
        while let Some((name, mut s)) = cache.pop_first() {
            if s.delete {
                removed.push(name.clone());
                config.remove(&name);
            } else {
                policy_entry_sync(
                    &mut s,
                    prefix_config,
                    community_config,
                    ext_community_config,
                    large_community_config,
                    as_path_config,
                );
                config.insert(name.clone(), s);
                changed.insert(name);
            }
        }
        if changed.is_empty() && removed.is_empty() {
            return;
        }

        // Callers of anything touched — including deletions, which flip a
        // resolved call back to deny — have to be recomputed and re-sent.
        // Collected before `resolve_calls` so the edges still reflect the
        // pre-resolution names.
        let mut touched = changed.clone();
        touched.extend(removed.iter().cloned());
        let affected = callers_of(config, &touched);

        let unresolved = resolve_calls(config);
        for name in &unresolved {
            tracing::warn!(
                "policy {name}: `call` unresolved (undefined callee or call cycle); \
                 entries with an unresolved call deny"
            );
        }

        for name in removed {
            syncer.policy_list_remove(&name);
        }
        for name in changed.iter().chain(affected.iter()) {
            if let Some(list) = config.get(name) {
                syncer.policy_list_update(name, list);
            }
        }
    }
}

type Handler = fn(
    policy: &mut BTreeMap<String, PolicyList>,
    cache: &mut BTreeMap<String, PolicyList>,
    name: String,
    seq: u32,
    args: &mut Args,
) -> Result<()>;

#[derive(Default)]
struct ConfigBuilder {
    path: String,
    map: BTreeMap<(String, ConfigOp), Handler>,
}

fn config_get(config: &BTreeMap<String, PolicyList>, name: &String) -> PolicyList {
    let Some(list) = config.get(name) else {
        return PolicyList::default();
    };
    list.clone()
}

fn config_lookup(config: &BTreeMap<String, PolicyList>, name: &String) -> Option<PolicyList> {
    let list = config.get(name)?;
    Some(list.clone())
}

fn cache_get<'a>(
    config: &'a BTreeMap<String, PolicyList>,
    cache: &'a mut BTreeMap<String, PolicyList>,
    name: &'a String,
) -> Option<&'a mut PolicyList> {
    if cache.get(name).is_none() {
        cache.insert(name.clone(), config_get(config, name));
    }
    cache.get_mut(name)
}

fn cache_lookup<'a>(
    config: &'a BTreeMap<String, PolicyList>,
    cache: &'a mut BTreeMap<String, PolicyList>,
    name: &'a String,
) -> Option<&'a mut PolicyList> {
    if cache.get(name).is_none() {
        cache.insert(name.clone(), config_lookup(config, name)?);
    }
    let cache = cache.get_mut(name)?;
    if cache.delete { None } else { Some(cache) }
}

impl ConfigBuilder {
    pub fn new() -> Self {
        const ARG_ERR: &str = "missing argument";

        ConfigBuilder::default()
            .path("")
            .set(|policy, cache, name, _seq, _args| {
                let _ = cache_get(policy, cache, &name).context(ARG_ERR)?;
                Ok(())
            })
            .del(|policy, cache, name, _seq, _args| {
                if let Some(list) = cache.get_mut(&name) {
                    list.delete = true;
                } else {
                    let mut list = config_lookup(policy, &name).context(ARG_ERR)?;
                    list.delete = true;
                    cache.insert(name, list);
                }
                Ok(())
            })
            .path("/entry")
            .set(|policy, cache, name, seq, _args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let _ = list.entry(seq);
                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                list.entry.remove(&seq).context(ARG_ERR)?;
                Ok(())
            })
            .path("/entry/match/tag")
            .set(|policy, cache, name, seq, args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.entry(seq);
                entry.match_tag = Some(args.u32().context(ARG_ERR)?);
                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                entry.match_tag = None;
                Ok(())
            })
            .path("/entry/match/rpki")
            .set(|policy, cache, name, seq, args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.entry(seq);
                let state = args.string().context(ARG_ERR)?;
                entry.match_rpki =
                    Some(crate::rpki::RpkiState::from_keyword(&state).context(ARG_ERR)?);
                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                entry.match_rpki = None;
                Ok(())
            })
            .path("/entry/match/aspa")
            .set(|policy, cache, name, seq, args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.entry(seq);
                let state = args.string().context(ARG_ERR)?;
                entry.match_aspa =
                    Some(crate::rpki::AspaState::from_keyword(&state).context(ARG_ERR)?);
                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                entry.match_aspa = None;
                Ok(())
            })
            .path("/entry/set/tag")
            .set(|policy, cache, name, seq, args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.entry(seq);
                entry.set_tag = Some(args.u32().context(ARG_ERR)?);
                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                entry.set_tag = None;
                Ok(())
            })
            .path("/entry/call")
            .set(|policy, cache, name, seq, args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.entry(seq);

                let callee = args.string().context(ARG_ERR)?;
                entry.call_name = Some(callee);

                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                entry.call_name = None;
                entry.call_policy = None;
                Ok(())
            })
            .path("/entry/match/prefix-set")
            .set(|policy, cache, name, seq, args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.entry(seq);

                let prefix_set = args.string().context(ARG_ERR)?;
                entry.prefix_set_name = Some(prefix_set);

                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                entry.prefix_set_name = None;
                Ok(())
            })
            .path("/entry/match/community")
            .set(|policy, cache, name, seq, args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.entry(seq);

                let community_set = args.string().context(ARG_ERR)?;
                entry.community_set_name = Some(community_set);

                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                entry.community_set_name = None;
                Ok(())
            })
            .path("/entry/match/source-vrf")
            .set(|policy, cache, name, seq, args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.entry(seq);
                entry.match_source_vrf = Some(args.string().context(ARG_ERR)?);
                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                entry.match_source_vrf = None;
                Ok(())
            })
            .path("/entry/match/ext-community")
            .set(|policy, cache, name, seq, args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.entry(seq);
                entry.ext_community_set_name = Some(args.string().context(ARG_ERR)?);
                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                entry.ext_community_set_name = None;
                Ok(())
            })
            .path("/entry/match/large-community")
            .set(|policy, cache, name, seq, args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.entry(seq);
                entry.large_community_set_name = Some(args.string().context(ARG_ERR)?);
                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                entry.large_community_set_name = None;
                Ok(())
            })
            .path("/entry/match/as-path")
            .set(|policy, cache, name, seq, args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.entry(seq);

                let as_path_set = args.string().context(ARG_ERR)?;
                entry.as_path_set_name = Some(as_path_set);

                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                entry.as_path_set_name = None;
                Ok(())
            })
            // `match next-hop ADDR` — direct IPv4/IPv6 address
            // compared for exact equality against the route's
            // BGP NEXT_HOP attribute.
            .path("/entry/match/next-hop")
            .set(|policy, cache, name, seq, args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.entry(seq);
                let s = args.string().context(ARG_ERR)?;
                entry.match_next_hop = Some(s.parse::<IpAddr>()?);
                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                entry.match_next_hop = None;
                Ok(())
            })
            // `match med {eq|le|ge} NUM` — presence container with
            // a `choice op` enforcing exactly-one operator. Each
            // case carries a mandatory uint32 operand; setting any
            // case writes the variant; deleting it (or the
            // container) clears the whole match.
            .path("/entry/match/med/eq")
            .set(|policy, cache, name, seq, args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.entry(seq);
                entry.match_med = Some(NumericMatch::Eq(args.u32().context(ARG_ERR)?));
                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                if matches!(entry.match_med, Some(NumericMatch::Eq(_))) {
                    entry.match_med = None;
                }
                Ok(())
            })
            .path("/entry/match/med/le")
            .set(|policy, cache, name, seq, args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.entry(seq);
                entry.match_med = Some(NumericMatch::Le(args.u32().context(ARG_ERR)?));
                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                if matches!(entry.match_med, Some(NumericMatch::Le(_))) {
                    entry.match_med = None;
                }
                Ok(())
            })
            .path("/entry/match/med/ge")
            .set(|policy, cache, name, seq, args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.entry(seq);
                entry.match_med = Some(NumericMatch::Ge(args.u32().context(ARG_ERR)?));
                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                if matches!(entry.match_med, Some(NumericMatch::Ge(_))) {
                    entry.match_med = None;
                }
                Ok(())
            })
            .path("/entry/match/med")
            .del(|policy, cache, name, seq, _args| {
                // Container-level delete clears the whole match.
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                entry.match_med = None;
                Ok(())
            })
            // `match as-path-len {eq|le|ge} NUM` — same shape as med.
            .path("/entry/match/as-path-len/eq")
            .set(|policy, cache, name, seq, args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.entry(seq);
                entry.match_as_path_len = Some(NumericMatch::Eq(args.u32().context(ARG_ERR)?));
                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                if matches!(entry.match_as_path_len, Some(NumericMatch::Eq(_))) {
                    entry.match_as_path_len = None;
                }
                Ok(())
            })
            .path("/entry/match/as-path-len/le")
            .set(|policy, cache, name, seq, args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.entry(seq);
                entry.match_as_path_len = Some(NumericMatch::Le(args.u32().context(ARG_ERR)?));
                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                if matches!(entry.match_as_path_len, Some(NumericMatch::Le(_))) {
                    entry.match_as_path_len = None;
                }
                Ok(())
            })
            .path("/entry/match/as-path-len/ge")
            .set(|policy, cache, name, seq, args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.entry(seq);
                entry.match_as_path_len = Some(NumericMatch::Ge(args.u32().context(ARG_ERR)?));
                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                if matches!(entry.match_as_path_len, Some(NumericMatch::Ge(_))) {
                    entry.match_as_path_len = None;
                }
                Ok(())
            })
            .path("/entry/match/as-path-len")
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                entry.match_as_path_len = None;
                Ok(())
            })
            // `match as-path-len-uniq {eq|le|ge} NUM` — same shape.
            .path("/entry/match/as-path-len-uniq/eq")
            .set(|policy, cache, name, seq, args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.entry(seq);
                entry.match_as_path_len_uniq = Some(NumericMatch::Eq(args.u32().context(ARG_ERR)?));
                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                if matches!(entry.match_as_path_len_uniq, Some(NumericMatch::Eq(_))) {
                    entry.match_as_path_len_uniq = None;
                }
                Ok(())
            })
            .path("/entry/match/as-path-len-uniq/le")
            .set(|policy, cache, name, seq, args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.entry(seq);
                entry.match_as_path_len_uniq = Some(NumericMatch::Le(args.u32().context(ARG_ERR)?));
                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                if matches!(entry.match_as_path_len_uniq, Some(NumericMatch::Le(_))) {
                    entry.match_as_path_len_uniq = None;
                }
                Ok(())
            })
            .path("/entry/match/as-path-len-uniq/ge")
            .set(|policy, cache, name, seq, args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.entry(seq);
                entry.match_as_path_len_uniq = Some(NumericMatch::Ge(args.u32().context(ARG_ERR)?));
                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                if matches!(entry.match_as_path_len_uniq, Some(NumericMatch::Ge(_))) {
                    entry.match_as_path_len_uniq = None;
                }
                Ok(())
            })
            .path("/entry/match/as-path-len-uniq")
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                entry.match_as_path_len_uniq = None;
                Ok(())
            })
            // `match local-preference {eq|le|ge} NUM` — same shape.
            .path("/entry/match/local-preference/eq")
            .set(|policy, cache, name, seq, args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.entry(seq);
                entry.match_local_pref = Some(NumericMatch::Eq(args.u32().context(ARG_ERR)?));
                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                if matches!(entry.match_local_pref, Some(NumericMatch::Eq(_))) {
                    entry.match_local_pref = None;
                }
                Ok(())
            })
            .path("/entry/match/local-preference/le")
            .set(|policy, cache, name, seq, args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.entry(seq);
                entry.match_local_pref = Some(NumericMatch::Le(args.u32().context(ARG_ERR)?));
                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                if matches!(entry.match_local_pref, Some(NumericMatch::Le(_))) {
                    entry.match_local_pref = None;
                }
                Ok(())
            })
            .path("/entry/match/local-preference/ge")
            .set(|policy, cache, name, seq, args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.entry(seq);
                entry.match_local_pref = Some(NumericMatch::Ge(args.u32().context(ARG_ERR)?));
                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                if matches!(entry.match_local_pref, Some(NumericMatch::Ge(_))) {
                    entry.match_local_pref = None;
                }
                Ok(())
            })
            .path("/entry/match/local-preference")
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                entry.match_local_pref = None;
                Ok(())
            })
            // `match weight {eq|le|ge} NUM` — same shape.
            .path("/entry/match/weight/eq")
            .set(|policy, cache, name, seq, args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.entry(seq);
                entry.match_weight = Some(NumericMatch::Eq(args.u32().context(ARG_ERR)?));
                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                if matches!(entry.match_weight, Some(NumericMatch::Eq(_))) {
                    entry.match_weight = None;
                }
                Ok(())
            })
            .path("/entry/match/weight/le")
            .set(|policy, cache, name, seq, args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.entry(seq);
                entry.match_weight = Some(NumericMatch::Le(args.u32().context(ARG_ERR)?));
                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                if matches!(entry.match_weight, Some(NumericMatch::Le(_))) {
                    entry.match_weight = None;
                }
                Ok(())
            })
            .path("/entry/match/weight/ge")
            .set(|policy, cache, name, seq, args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.entry(seq);
                entry.match_weight = Some(NumericMatch::Ge(args.u32().context(ARG_ERR)?));
                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                if matches!(entry.match_weight, Some(NumericMatch::Ge(_))) {
                    entry.match_weight = None;
                }
                Ok(())
            })
            .path("/entry/match/weight")
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                entry.match_weight = None;
                Ok(())
            })
            .path("/entry/match/origin")
            .set(|policy, cache, name, seq, args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.entry(seq);
                let origin_str = args.string().context(ARG_ERR)?;
                entry.match_origin = Some(parse_origin(&origin_str).context(ARG_ERR)?);
                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                entry.match_origin = None;
                Ok(())
            })
            .path("/entry/match/evpn/route-type")
            .set(|policy, cache, name, seq, args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.entry(seq);
                let s = args.string().context(ARG_ERR)?;
                entry.match_evpn_route_type = Some(parse_evpn_route_type(&s).context(ARG_ERR)?);
                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                entry.match_evpn_route_type = None;
                Ok(())
            })
            .path("/entry/match/evpn/vni")
            .set(|policy, cache, name, seq, args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.entry(seq);
                entry.match_evpn_vni = Some(args.u32().context(ARG_ERR)?);
                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                entry.match_evpn_vni = None;
                Ok(())
            })
            // `match color N` — Color extended community (RFC 9012
            // §4.3) value match. Set form takes a uint32 operand;
            // delete clears the predicate.
            .path("/entry/match/color")
            .set(|policy, cache, name, seq, args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.entry(seq);
                entry.match_color = Some(args.u32().context(ARG_ERR)?);
                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                entry.match_color = None;
                Ok(())
            })
            // `set local-preference {set|add|sub} NUM` — presence
            // container with mandatory choice; `set` overwrites,
            // `add`/`sub` mutate the route's current value with
            // saturating arithmetic.
            .path("/entry/set/local-preference/set")
            .set(|policy, cache, name, seq, args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.entry(seq);
                entry.local_pref = Some(NumericSet::Set(args.u32().context(ARG_ERR)?));
                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                if matches!(entry.local_pref, Some(NumericSet::Set(_))) {
                    entry.local_pref = None;
                }
                Ok(())
            })
            .path("/entry/set/local-preference/add")
            .set(|policy, cache, name, seq, args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.entry(seq);
                entry.local_pref = Some(NumericSet::Add(args.u32().context(ARG_ERR)?));
                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                if matches!(entry.local_pref, Some(NumericSet::Add(_))) {
                    entry.local_pref = None;
                }
                Ok(())
            })
            .path("/entry/set/local-preference/sub")
            .set(|policy, cache, name, seq, args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.entry(seq);
                entry.local_pref = Some(NumericSet::Sub(args.u32().context(ARG_ERR)?));
                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                if matches!(entry.local_pref, Some(NumericSet::Sub(_))) {
                    entry.local_pref = None;
                }
                Ok(())
            })
            .path("/entry/set/local-preference")
            .del(|policy, cache, name, seq, _args| {
                // Container-level delete clears the whole action.
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                entry.local_pref = None;
                Ok(())
            })
            // `set med {set|add|sub} NUM` — same shape.
            .path("/entry/set/med/set")
            .set(|policy, cache, name, seq, args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.entry(seq);
                entry.med = Some(NumericSet::Set(args.u32().context(ARG_ERR)?));
                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                if matches!(entry.med, Some(NumericSet::Set(_))) {
                    entry.med = None;
                }
                Ok(())
            })
            .path("/entry/set/med/add")
            .set(|policy, cache, name, seq, args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.entry(seq);
                entry.med = Some(NumericSet::Add(args.u32().context(ARG_ERR)?));
                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                if matches!(entry.med, Some(NumericSet::Add(_))) {
                    entry.med = None;
                }
                Ok(())
            })
            .path("/entry/set/med/sub")
            .set(|policy, cache, name, seq, args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.entry(seq);
                entry.med = Some(NumericSet::Sub(args.u32().context(ARG_ERR)?));
                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                if matches!(entry.med, Some(NumericSet::Sub(_))) {
                    entry.med = None;
                }
                Ok(())
            })
            .path("/entry/set/med")
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                entry.med = None;
                Ok(())
            })
            .path("/entry/set/weight")
            .set(|policy, cache, name, seq, args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.entry(seq);
                entry.weight = Some(args.u32().context(ARG_ERR)?);
                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                entry.weight = None;
                Ok(())
            })
            // `set community NAME {|additive|delete}` — presence
            // container with a mandatory `name` and a `choice mode`
            // whose three cases are bare keywords (or empty for
            // replace). YANG fires per-leaf callbacks; we maintain a
            // single `SetCommunityConfig` and patch in/out the mode.
            .path("/entry/set/community/name")
            .set(|policy, cache, name, seq, args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.entry(seq);
                let set_name = args.string().context(ARG_ERR)?;
                SetCommunityConfig::set_name(&mut entry.set_community, set_name);
                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                SetCommunityConfig::set_name(&mut entry.set_community, String::new());
                Ok(())
            })
            .path("/entry/set/community/additive")
            .set(|policy, cache, name, seq, _args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.entry(seq);
                SetCommunityConfig::set_mode(&mut entry.set_community, SetCommunityMode::Additive);
                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                SetCommunityConfig::clear_mode(
                    &mut entry.set_community,
                    SetCommunityMode::Additive,
                );
                Ok(())
            })
            .path("/entry/set/community/delete")
            .set(|policy, cache, name, seq, _args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.entry(seq);
                SetCommunityConfig::set_mode(&mut entry.set_community, SetCommunityMode::Delete);
                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                SetCommunityConfig::clear_mode(&mut entry.set_community, SetCommunityMode::Delete);
                Ok(())
            })
            .path("/entry/set/community")
            .del(|policy, cache, name, seq, _args| {
                // Container-level delete clears the whole config.
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                entry.set_community = None;
                Ok(())
            })
            // `set ext-community NAME {|additive|delete}` — same presence
            // container shape as `set community`, over the EXT_COMMUNITIES
            // attribute. Only exact `rt:`/`soo:` members contribute values.
            .path("/entry/set/ext-community/name")
            .set(|policy, cache, name, seq, args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.entry(seq);
                let set_name = args.string().context(ARG_ERR)?;
                SetExtCommunityConfig::set_name(&mut entry.set_ext_community, set_name);
                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                SetExtCommunityConfig::set_name(&mut entry.set_ext_community, String::new());
                Ok(())
            })
            .path("/entry/set/ext-community/additive")
            .set(|policy, cache, name, seq, _args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.entry(seq);
                SetExtCommunityConfig::set_mode(
                    &mut entry.set_ext_community,
                    SetCommunityMode::Additive,
                );
                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                SetExtCommunityConfig::clear_mode(
                    &mut entry.set_ext_community,
                    SetCommunityMode::Additive,
                );
                Ok(())
            })
            .path("/entry/set/ext-community/delete")
            .set(|policy, cache, name, seq, _args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.entry(seq);
                SetExtCommunityConfig::set_mode(
                    &mut entry.set_ext_community,
                    SetCommunityMode::Delete,
                );
                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                SetExtCommunityConfig::clear_mode(
                    &mut entry.set_ext_community,
                    SetCommunityMode::Delete,
                );
                Ok(())
            })
            .path("/entry/set/ext-community")
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                entry.set_ext_community = None;
                Ok(())
            })
            // `set large-community NAME {|additive|delete}` — same shape,
            // over the LARGE_COMMUNITIES attribute.
            .path("/entry/set/large-community/name")
            .set(|policy, cache, name, seq, args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.entry(seq);
                let set_name = args.string().context(ARG_ERR)?;
                SetLargeCommunityConfig::set_name(&mut entry.set_large_community, set_name);
                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                SetLargeCommunityConfig::set_name(&mut entry.set_large_community, String::new());
                Ok(())
            })
            .path("/entry/set/large-community/additive")
            .set(|policy, cache, name, seq, _args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.entry(seq);
                SetLargeCommunityConfig::set_mode(
                    &mut entry.set_large_community,
                    SetCommunityMode::Additive,
                );
                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                SetLargeCommunityConfig::clear_mode(
                    &mut entry.set_large_community,
                    SetCommunityMode::Additive,
                );
                Ok(())
            })
            .path("/entry/set/large-community/delete")
            .set(|policy, cache, name, seq, _args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.entry(seq);
                SetLargeCommunityConfig::set_mode(
                    &mut entry.set_large_community,
                    SetCommunityMode::Delete,
                );
                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                SetLargeCommunityConfig::clear_mode(
                    &mut entry.set_large_community,
                    SetCommunityMode::Delete,
                );
                Ok(())
            })
            .path("/entry/set/large-community")
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                entry.set_large_community = None;
                Ok(())
            })
            // `set as-path-prepend ASN [repeat NUM]` is modeled as
            // a presence container with two leaves. YANG fires
            // callbacks per leaf, in either order; a missing `repeat`
            // defaults to 1 (matches the YANG default).
            .path("/entry/set/as-path-prepend/asn")
            .set(|policy, cache, name, seq, args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.entry(seq);
                let asn = args.u32().context("as-path-prepend asn: parse")?;
                let mut cfg = AsPathPrependConfig::new(asn);
                if let Some(repeat) = entry.as_path_prepend_repeat {
                    cfg.repeat = repeat;
                }
                entry.set_as_path_prepend = Some(cfg);
                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                // `asn` is mandatory: without it there is no action.
                entry.set_as_path_prepend = None;
                Ok(())
            })
            .path("/entry/set/as-path-prepend/repeat")
            .set(|policy, cache, name, seq, args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.entry(seq);
                let repeat = args.u8().context("as-path-prepend repeat: parse")?;
                if repeat == 0 {
                    anyhow::bail!("as-path-prepend repeat: must be >= 1");
                }
                entry.as_path_prepend_repeat = Some(repeat);
                if let Some(cfg) = entry.set_as_path_prepend.as_mut() {
                    cfg.repeat = repeat;
                }
                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                entry.as_path_prepend_repeat = None;
                if let Some(cfg) = entry.set_as_path_prepend.as_mut() {
                    cfg.repeat = 1;
                }
                Ok(())
            })
            .path("/entry/set/as-path-prepend")
            .del(|policy, cache, name, seq, _args| {
                // Container-level delete clears the whole config.
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                entry.set_as_path_prepend = None;
                entry.as_path_prepend_repeat = None;
                Ok(())
            })
            // `set next-hop {ADDR|self}` — choice between a literal
            // address (IPv4 or IPv6) and the `self` keyword.
            .path("/entry/set/next-hop/address")
            .set(|policy, cache, name, seq, args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.entry(seq);
                let s = args.string().context(ARG_ERR)?;
                entry.set_next_hop = Some(SetNextHop::Address(s.parse::<IpAddr>()?));
                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                if matches!(entry.set_next_hop, Some(SetNextHop::Address(_))) {
                    entry.set_next_hop = None;
                }
                Ok(())
            })
            .path("/entry/set/next-hop/self")
            .set(|policy, cache, name, seq, _args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.entry(seq);
                entry.set_next_hop = Some(SetNextHop::SelfAddr);
                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                if matches!(entry.set_next_hop, Some(SetNextHop::SelfAddr)) {
                    entry.set_next_hop = None;
                }
                Ok(())
            })
            .path("/entry/set/next-hop")
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                entry.set_next_hop = None;
                Ok(())
            })
            .path("/entry/set/origin")
            .set(|policy, cache, name, seq, args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.entry(seq);
                let s = args.string().context(ARG_ERR)?;
                entry.set_origin = Some(parse_origin(&s).context(ARG_ERR)?);
                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                entry.set_origin = None;
                Ok(())
            })
            // `set color N` — append one Color extended community
            // (RFC 9012 §4.3) with CO=0 to the route's ext-comm list
            // at apply time.
            .path("/entry/set/color")
            .set(|policy, cache, name, seq, args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.entry(seq);
                entry.set_color = Some(args.u32().context(ARG_ERR)?);
                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                entry.set_color = None;
                Ok(())
            })
            // `set prefix-sid label-index N` — install a Label-Index
            // TLV (RFC 8669 §3.1) inside attr 40 at apply time.
            // Overwrites any existing Prefix-SID attribute on the
            // route.
            .path("/entry/set/prefix-sid/label-index")
            .set(|policy, cache, name, seq, args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.entry(seq);
                entry.set_prefix_sid_label_index = Some(args.u32().context(ARG_ERR)?);
                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                entry.set_prefix_sid_label_index = None;
                Ok(())
            })
            .path("/entry/action")
            .set(|policy, cache, name, seq, args| {
                let list = cache_get(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.entry(seq);
                entry.action = args.string().context(ARG_ERR)?.parse()?;
                Ok(())
            })
            .del(|policy, cache, name, seq, _args| {
                let list = cache_lookup(policy, cache, &name).context(ARG_ERR)?;
                let entry = list.lookup(&seq).context(ARG_ERR)?;
                // YANG marks `action` mandatory; deleting just the
                // leaf reverts to the default (Permit). The whole
                // entry should be deleted to remove the policy line.
                entry.action = PolicyAction::default();
                Ok(())
            })
    }

    pub fn path(mut self, path: &str) -> Self {
        let prefix = "/policy";
        self.path = format!("{prefix}{path}");
        self
    }

    pub fn set(mut self, func: Handler) -> Self {
        self.map.insert((self.path.clone(), ConfigOp::Set), func);
        self
    }

    pub fn del(mut self, func: Handler) -> Self {
        self.map.insert((self.path.clone(), ConfigOp::Delete), func);
        self
    }
}

/// Build the JSON object for one policy entry: `seq`, `action`, and the
/// present-only `match` / `set` sub-objects. Mirrors the text renderer
/// below field-for-field (plus `action`, which the text omits).
fn entry_to_json(seq: u32, entry: &PolicyEntry) -> serde_json::Value {
    use serde_json::{Map, Value, json};

    let op_val = |op: &str, value: u32| json!({ "op": op, "value": value });

    let mut m = Map::new();
    if let Some(x) = &entry.match_tag {
        m.insert("tag".into(), json!(x));
    }
    if let Some(x) = &entry.set_tag {
        m.insert("set_tag".into(), json!(x));
    }
    if let Some(x) = &entry.call_name {
        m.insert("call".into(), json!(x));
        // An unresolved call denies. An operator debugging a policy that
        // drops everything should see why here rather than in the log.
        m.insert("call_resolved".into(), json!(entry.call_policy.is_some()));
    }
    if let Some(name) = &entry.match_source_vrf {
        m.insert("source_vrf".into(), json!(name));
    }
    if let Some(x) = &entry.prefix_set_name {
        m.insert("prefix_set".into(), json!(x));
    }
    if let Some(x) = &entry.community_set_name {
        m.insert("community_set".into(), json!(x));
    }
    if let Some(x) = &entry.ext_community_set_name {
        m.insert("ext_community_set".into(), json!(x));
    }
    if let Some(x) = &entry.large_community_set_name {
        m.insert("large_community_set".into(), json!(x));
    }
    if let Some(x) = &entry.as_path_set_name {
        m.insert("as_path_set".into(), json!(x));
    }
    if let Some(x) = &entry.match_next_hop {
        m.insert("next_hop".into(), json!(x.to_string()));
    }
    if let Some(x) = &entry.match_med {
        m.insert("med".into(), op_val(x.op_str(), x.value()));
    }
    if let Some(x) = &entry.match_as_path_len {
        m.insert("as_path_len".into(), op_val(x.op_str(), x.value()));
    }
    if let Some(x) = &entry.match_as_path_len_uniq {
        m.insert("as_path_len_uniq".into(), op_val(x.op_str(), x.value()));
    }
    if let Some(x) = &entry.match_local_pref {
        m.insert("local_preference".into(), op_val(x.op_str(), x.value()));
    }
    if let Some(x) = &entry.match_weight {
        m.insert("weight".into(), op_val(x.op_str(), x.value()));
    }
    if let Some(x) = &entry.match_origin {
        m.insert("origin".into(), json!(format!("{:?}", x)));
    }
    if let Some(x) = &entry.match_evpn_route_type {
        m.insert("evpn_route_type".into(), json!(x.to_string()));
    }
    if let Some(x) = &entry.match_evpn_vni {
        m.insert("evpn_vni".into(), json!(x));
    }
    if let Some(x) = &entry.match_rpki {
        m.insert("rpki".into(), json!(x.as_str()));
    }
    if let Some(x) = &entry.match_aspa {
        m.insert("aspa".into(), json!(x.as_str()));
    }

    let mut s = Map::new();
    if let Some(x) = &entry.local_pref {
        s.insert("local_preference".into(), op_val(x.op_str(), x.value()));
    }
    if let Some(x) = &entry.med {
        s.insert("med".into(), op_val(x.op_str(), x.value()));
    }
    if let Some(x) = &entry.weight {
        s.insert("weight".into(), json!(x));
    }
    if let Some(cfg) = &entry.set_community {
        let mode = match cfg.mode {
            SetCommunityMode::Replace => "replace",
            SetCommunityMode::Additive => "additive",
            SetCommunityMode::Delete => "delete",
        };
        s.insert(
            "community".into(),
            json!({ "name": cfg.name, "mode": mode }),
        );
    }
    if let Some(cfg) = &entry.set_ext_community {
        let mode = match cfg.mode {
            SetCommunityMode::Replace => "replace",
            SetCommunityMode::Additive => "additive",
            SetCommunityMode::Delete => "delete",
        };
        s.insert(
            "ext_community".into(),
            json!({ "name": cfg.name, "mode": mode }),
        );
    }
    if let Some(cfg) = &entry.set_large_community {
        let mode = match cfg.mode {
            SetCommunityMode::Replace => "replace",
            SetCommunityMode::Additive => "additive",
            SetCommunityMode::Delete => "delete",
        };
        s.insert(
            "large_community".into(),
            json!({ "name": cfg.name, "mode": mode }),
        );
    }
    if let Some(p) = &entry.set_as_path_prepend {
        s.insert(
            "as_path_prepend".into(),
            json!({ "asn": p.asn, "repeat": p.repeat }),
        );
    }
    if let Some(nh) = &entry.set_next_hop {
        let v = match nh {
            SetNextHop::Address(a) => a.to_string(),
            SetNextHop::SelfAddr => "self".to_string(),
        };
        s.insert("next_hop".into(), json!(v));
    }
    if let Some(o) = &entry.set_origin {
        s.insert("origin".into(), json!(format!("{:?}", o)));
    }

    json!({
        "seq": seq,
        "action": entry.action.to_string(),
        "match": Value::Object(m),
        "set": Value::Object(s),
    })
}

pub fn show(policy: &Policy, _args: Args, json: bool) -> Result<String, Error> {
    if json {
        let list: Vec<serde_json::Value> = policy
            .policy_config
            .config
            .iter()
            .map(|(name, plist)| {
                let entries: Vec<serde_json::Value> = plist
                    .entry
                    .iter()
                    .map(|(seq, entry)| entry_to_json(*seq, entry))
                    .collect();
                serde_json::json!({ "name": name, "entries": entries })
            })
            .collect();
        return Ok(serde_json::to_string_pretty(&list)?);
    }

    let mut buf = String::new();
    for (name, policy) in policy.policy_config.config.iter() {
        let _ = writeln!(buf, "policy-list: {}", name);
        for (seq, entry) in policy.entry.iter() {
            write_entry(&mut buf, *seq, entry);
        }
    }
    Ok(buf)
}

/// The config keyword of a BGP origin, as `match origin` / `set origin`
/// take it.
fn origin_name(origin: &Origin) -> &'static str {
    match origin {
        Origin::Igp => "igp",
        Origin::Egp => "egp",
        Origin::Incomplete => "incomplete",
    }
}

/// One `show policy` entry: its sequence number and action, then its
/// `match`, `call` and `set` lines, each in the keyword the config uses.
/// The action used to be left out, so a `deny` entry read like a
/// `permit` one, and some matches showed their field names
/// (`prefix_set`); `match color`, `set color` and `set prefix-sid` were
/// not shown at all.
fn write_entry(buf: &mut String, seq: u32, entry: &PolicyEntry) {
    let _ = writeln!(buf, " entry: {} {}", seq, entry.action);
    if let Some(tag) = &entry.match_tag {
        let _ = writeln!(buf, "  match: tag {}", tag);
    }
    if let Some(tag) = &entry.set_tag {
        let _ = writeln!(buf, "  set: tag {}", tag);
    }
    if let Some(callee) = &entry.call_name {
        if entry.call_policy.is_some() {
            let _ = writeln!(buf, "  call: {}", callee);
        } else {
            let _ = writeln!(buf, "  call: {} [unresolved: denies]", callee);
        }
    }
    if let Some(name) = &entry.match_source_vrf {
        let _ = writeln!(buf, "  match: source-vrf {}", name);
    }
    if let Some(prefix_set) = &entry.prefix_set_name {
        let _ = writeln!(buf, "  match: prefix-set {}", prefix_set);
    }
    if let Some(community_set) = &entry.community_set_name {
        let _ = writeln!(buf, "  match: community {}", community_set);
    }
    if let Some(name) = &entry.ext_community_set_name {
        let _ = writeln!(buf, "  match: ext-community {}", name);
    }
    if let Some(name) = &entry.large_community_set_name {
        let _ = writeln!(buf, "  match: large-community {}", name);
    }
    if let Some(as_path_set) = &entry.as_path_set_name {
        let _ = writeln!(buf, "  match: as-path {}", as_path_set);
    }
    if let Some(addr) = &entry.match_next_hop {
        let _ = writeln!(buf, "  match: next-hop {}", addr);
    }
    if let Some(m) = &entry.match_med {
        let _ = writeln!(buf, "  match: med {} {}", m.op_str(), m.value());
    }
    if let Some(m) = &entry.match_as_path_len {
        let _ = writeln!(buf, "  match: as-path-len {} {}", m.op_str(), m.value());
    }
    if let Some(m) = &entry.match_as_path_len_uniq {
        let _ = writeln!(
            buf,
            "  match: as-path-len-uniq {} {}",
            m.op_str(),
            m.value()
        );
    }
    if let Some(m) = &entry.match_local_pref {
        let _ = writeln!(
            buf,
            "  match: local-preference {} {}",
            m.op_str(),
            m.value()
        );
    }
    if let Some(m) = &entry.match_weight {
        let _ = writeln!(buf, "  match: weight {} {}", m.op_str(), m.value());
    }
    if let Some(origin) = &entry.match_origin {
        let _ = writeln!(buf, "  match: origin {}", origin_name(origin));
    }
    if let Some(rt) = &entry.match_evpn_route_type {
        let _ = writeln!(buf, "  match: evpn route-type {}", rt);
    }
    if let Some(vni) = &entry.match_evpn_vni {
        let _ = writeln!(buf, "  match: evpn vni {}", vni);
    }
    if let Some(color) = &entry.match_color {
        let _ = writeln!(buf, "  match: color {}", color);
    }
    if let Some(state) = &entry.match_rpki {
        let _ = writeln!(buf, "  match: rpki {}", state);
    }
    if let Some(state) = &entry.match_aspa {
        let _ = writeln!(buf, "  match: aspa {}", state);
    }
    if let Some(s) = &entry.local_pref {
        let _ = writeln!(buf, "  set: local-preference {} {}", s.op_str(), s.value());
    }
    if let Some(s) = &entry.med {
        let _ = writeln!(buf, "  set: med {} {}", s.op_str(), s.value());
    }
    if let Some(w) = &entry.weight {
        let _ = writeln!(buf, "  set: weight {}", w);
    }
    if let Some(cfg) = &entry.set_community {
        let suffix = match cfg.mode {
            SetCommunityMode::Replace => "",
            SetCommunityMode::Additive => " additive",
            SetCommunityMode::Delete => " delete",
        };
        let _ = writeln!(buf, "  set: community {}{}", cfg.name, suffix);
    }
    if let Some(cfg) = &entry.set_ext_community {
        let suffix = match cfg.mode {
            SetCommunityMode::Replace => "",
            SetCommunityMode::Additive => " additive",
            SetCommunityMode::Delete => " delete",
        };
        let _ = writeln!(buf, "  set: ext-community {}{}", cfg.name, suffix);
    }
    if let Some(cfg) = &entry.set_large_community {
        let suffix = match cfg.mode {
            SetCommunityMode::Replace => "",
            SetCommunityMode::Additive => " additive",
            SetCommunityMode::Delete => " delete",
        };
        let _ = writeln!(buf, "  set: large-community {}{}", cfg.name, suffix);
    }
    if let Some(prepend) = &entry.set_as_path_prepend {
        let _ = writeln!(
            buf,
            "  set: as-path-prepend {} repeat {}",
            prepend.asn, prepend.repeat
        );
    }
    if let Some(nh) = &entry.set_next_hop {
        match nh {
            SetNextHop::Address(a) => {
                let _ = writeln!(buf, "  set: next-hop {}", a);
            }
            SetNextHop::SelfAddr => {
                let _ = writeln!(buf, "  set: next-hop self");
            }
        }
    }
    if let Some(o) = &entry.set_origin {
        let _ = writeln!(buf, "  set: origin {}", origin_name(o));
    }
    if let Some(color) = &entry.set_color {
        let _ = writeln!(buf, "  set: color {}", color);
    }
    if let Some(index) = &entry.set_prefix_sid_label_index {
        let _ = writeln!(buf, "  set: prefix-sid label-index {}", index);
    }
}

#[cfg(test)]
#[path = "tests/source_vrf.rs"]
mod source_vrf_tests;

#[cfg(test)]
#[path = "tests/as_path_prepend_leaves.rs"]
mod as_path_prepend_leaves_tests;

#[cfg(test)]
mod tests {
    use crate::policy::prefix::set::{PrefixSet, PrefixSetEntry};

    /// `show policy` names each entry's action and uses the config's
    /// keywords. A deny entry used to read like a permit one, three
    /// matches showed field names (`prefix_set`), origin its Debug form,
    /// and color and prefix-sid were not shown.
    #[test]
    fn show_entry_names_the_action_and_config_keywords() {
        let entry = PolicyEntry {
            action: PolicyAction::Deny,
            prefix_set_name: Some("NETS".into()),
            community_set_name: Some("COMM".into()),
            as_path_set_name: Some("PATH".into()),
            match_origin: Some(Origin::Igp),
            match_color: Some(7),
            set_color: Some(8),
            set_prefix_sid_label_index: Some(5),
            ..Default::default()
        };
        let mut buf = String::new();
        write_entry(&mut buf, 20, &entry);
        assert_eq!(
            buf,
            " entry: 20 deny\n  match: prefix-set NETS\n  match: community COMM\n  \
             match: as-path PATH\n  match: origin igp\n  match: color 7\n  set: color 8\n  \
             set: prefix-sid label-index 5\n"
        );
    }

    use super::*;

    #[test]
    fn policy_list() {
        use ipnet::Ipv4Net;
        use std::str::FromStr;

        // Create a prefix-set named "pset" with prefix 1.1.1.1/32
        let mut prefix_set = PrefixSet::default();
        let prefix = Ipv4Net::from_str("1.1.1.1/32").unwrap();
        prefix_set.insert(prefix.into(), PrefixSetEntry::default());

        // Create a policy-list with an entry that matches "pset" and permits.
        let mut plist = PolicyList::default();

        // Entry 10: match prefix-set "pset" and action permit.
        let entry = plist.entry(10);
        entry.prefix_set_name = Some("pset".to_string());
        entry.action = PolicyAction::Permit;

        // Verify the policy list configuration
        assert_eq!(plist.entry.len(), 1);
        let entry = plist.entry.get(&10).unwrap();
        assert_eq!(entry.prefix_set_name, Some("pset".to_string()));
        assert_eq!(entry.action, PolicyAction::Permit);

        // Verify prefix-set contains the correct prefix
        assert_eq!(prefix_set.iter().count(), 1);
        assert!(prefix_set.iter().any(|(p, _)| *p == prefix.into()));

        // Note: Default deny behavior is implicit - if no entry matches,
        // the policy should deny by default (this would be implemented
        // in the actual policy evaluation logic)
    }

    #[test]
    fn parse_evpn_route_type_round_trips() {
        let cases = [
            ("ead", EvpnRouteType::Ead),
            ("es", EvpnRouteType::EthernetSegment),
            ("macip", EvpnRouteType::MacIp),
            ("multicast", EvpnRouteType::Multicast),
            ("prefix", EvpnRouteType::Prefix),
            ("smet", EvpnRouteType::Smet),
        ];
        for (s, want) in cases {
            assert_eq!(parse_evpn_route_type(s).unwrap(), want);
            assert_eq!(want.to_string(), s);
        }
    }

    #[test]
    fn parse_evpn_route_type_rejects_unknown() {
        assert!(parse_evpn_route_type("type1").is_err());
        assert!(parse_evpn_route_type("").is_err());
    }

    fn args(items: &[&str]) -> Args {
        Args(items.iter().map(|s| s.to_string()).collect())
    }

    /// `policy P entry 10 match rpki <state>` and its `delete`, through
    /// the handlers the configuration manager's lines reach.
    #[test]
    fn match_rpki_is_set_and_deleted() {
        use crate::rpki::RpkiState;
        let path = || "/policy/entry/match/rpki".to_string();
        let mut policy = PolicyConfig::new();
        for (keyword, state) in [
            ("valid", RpkiState::Valid),
            ("invalid", RpkiState::Invalid),
            ("not-found", RpkiState::NotFound),
        ] {
            policy
                .exec(path(), args(&["P", "10", keyword]), ConfigOp::Set)
                .unwrap();
            assert_eq!(policy.cache["P"].entry[&10].match_rpki, Some(state));
        }
        // What the schema would not let through is refused here too,
        // and leaves the entry as it was.
        for keyword in ["notfound", "Valid", ""] {
            assert!(
                policy
                    .exec(path(), args(&["P", "10", keyword]), ConfigOp::Set)
                    .is_err(),
                "{keyword:?}"
            );
        }
        assert!(
            policy
                .exec(path(), args(&["P", "10"]), ConfigOp::Set)
                .is_err()
        );
        assert_eq!(
            policy.cache["P"].entry[&10].match_rpki,
            Some(RpkiState::NotFound)
        );

        policy
            .exec(path(), args(&["P", "10", "not-found"]), ConfigOp::Delete)
            .unwrap();
        assert_eq!(policy.cache["P"].entry[&10].match_rpki, None);
        assert!(
            policy
                .exec(path(), args(&["Q", "10", "valid"]), ConfigOp::Delete)
                .is_err(),
            "no such policy"
        );
    }

    /// `show policy` spells the clause as the configuration does, in
    /// text and in JSON.
    #[test]
    fn show_entry_names_the_rpki_state() {
        use crate::rpki::RpkiState;
        for (state, keyword) in [
            (RpkiState::Valid, "valid"),
            (RpkiState::Invalid, "invalid"),
            (RpkiState::NotFound, "not-found"),
        ] {
            let entry = PolicyEntry {
                action: PolicyAction::Deny,
                match_rpki: Some(state),
                ..Default::default()
            };
            let mut buf = String::new();
            write_entry(&mut buf, 10, &entry);
            assert_eq!(buf, format!(" entry: 10 deny\n  match: rpki {keyword}\n"));
            let json = entry_to_json(10, &entry);
            assert_eq!(json["match"]["rpki"], keyword, "{json}");
        }
        let plain = PolicyEntry::default();
        let mut buf = String::new();
        write_entry(&mut buf, 10, &plain);
        assert!(!buf.contains("rpki"), "{buf}");
        assert!(!entry_to_json(10, &plain).to_string().contains("rpki"));
    }

    /// A policy looks at the state when one of its entries does, or one
    /// of an entry's callees — however deep.
    #[test]
    fn uses_rpki_follows_the_calls() {
        use crate::rpki::RpkiState;
        let mut plain = PolicyList::default();
        plain.entry(10).match_tag = Some(1);
        assert!(!plain.uses_rpki());
        assert!(!PolicyList::default().uses_rpki());

        let mut direct = PolicyList::default();
        direct.entry(10).action = PolicyAction::Permit;
        direct.entry(20).match_rpki = Some(RpkiState::Invalid);
        assert!(direct.uses_rpki());

        let calling = |callee: &PolicyList| {
            let mut list = PolicyList::default();
            list.entry(10).call_name = Some("X".to_string());
            list.entry(10).call_policy = Some(std::sync::Arc::new(callee.clone()));
            list
        };
        assert!(calling(&direct).uses_rpki());
        assert!(calling(&calling(&direct)).uses_rpki());
        assert!(!calling(&calling(&plain)).uses_rpki());

        // A callee that is not resolved decides nothing about it.
        let mut dangling = PolicyList::default();
        dangling.entry(10).call_name = Some("MISSING".to_string());
        assert!(!dangling.uses_rpki());
    }

    /// `policy P entry 10 match aspa <state>` and its `delete`, through
    /// the handlers the configuration manager's lines reach. The clause
    /// is beside `match rpki`, not in its place.
    #[test]
    fn match_aspa_is_set_and_deleted() {
        use crate::rpki::{AspaState, RpkiState};
        let path = || "/policy/entry/match/aspa".to_string();
        let mut policy = PolicyConfig::new();
        policy
            .exec(
                "/policy/entry/match/rpki".to_string(),
                args(&["P", "10", "invalid"]),
                ConfigOp::Set,
            )
            .unwrap();
        for (keyword, state) in [
            ("valid", AspaState::Valid),
            ("invalid", AspaState::Invalid),
            ("unknown", AspaState::Unknown),
        ] {
            policy
                .exec(path(), args(&["P", "10", keyword]), ConfigOp::Set)
                .unwrap();
            assert_eq!(policy.cache["P"].entry[&10].match_aspa, Some(state));
        }
        // What the schema would not let through is refused here too,
        // and leaves the entry as it was. A route that was not verified
        // is not something the clause can ask for.
        for keyword in ["unverified", "not-found", "Valid", ""] {
            assert!(
                policy
                    .exec(path(), args(&["P", "10", keyword]), ConfigOp::Set)
                    .is_err(),
                "{keyword:?}"
            );
        }
        assert!(
            policy
                .exec(path(), args(&["P", "10"]), ConfigOp::Set)
                .is_err()
        );
        let entry = &policy.cache["P"].entry[&10];
        assert_eq!(entry.match_aspa, Some(AspaState::Unknown));
        assert_eq!(entry.match_rpki, Some(RpkiState::Invalid));

        policy
            .exec(path(), args(&["P", "10", "unknown"]), ConfigOp::Delete)
            .unwrap();
        let entry = &policy.cache["P"].entry[&10];
        assert_eq!(entry.match_aspa, None);
        assert_eq!(entry.match_rpki, Some(RpkiState::Invalid));
        assert!(
            policy
                .exec(path(), args(&["Q", "10", "valid"]), ConfigOp::Delete)
                .is_err(),
            "no such policy"
        );
    }

    /// `show policy` spells the clause as the configuration does, in
    /// text and in JSON, after `match rpki` when the entry has both.
    #[test]
    fn show_entry_names_the_aspa_state() {
        use crate::rpki::{AspaState, RpkiState};
        for (state, keyword) in [
            (AspaState::Valid, "valid"),
            (AspaState::Invalid, "invalid"),
            (AspaState::Unknown, "unknown"),
        ] {
            let entry = PolicyEntry {
                action: PolicyAction::Deny,
                match_aspa: Some(state),
                ..Default::default()
            };
            let mut buf = String::new();
            write_entry(&mut buf, 10, &entry);
            assert_eq!(buf, format!(" entry: 10 deny\n  match: aspa {keyword}\n"));
            let json = entry_to_json(10, &entry);
            assert_eq!(json["match"]["aspa"], keyword, "{json}");
            assert!(json["match"].get("rpki").is_none(), "{json}");
        }
        let both = PolicyEntry {
            action: PolicyAction::Deny,
            match_rpki: Some(RpkiState::Invalid),
            match_aspa: Some(AspaState::Invalid),
            ..Default::default()
        };
        let mut buf = String::new();
        write_entry(&mut buf, 10, &both);
        assert_eq!(
            buf,
            " entry: 10 deny\n  match: rpki invalid\n  match: aspa invalid\n"
        );
        let plain = PolicyEntry::default();
        let mut buf = String::new();
        write_entry(&mut buf, 10, &plain);
        assert!(!buf.contains("aspa"), "{buf}");
        assert!(!entry_to_json(10, &plain).to_string().contains("aspa"));
    }

    /// A policy looks at the outcome of the AS_PATH verification when
    /// one of its entries does, or one of an entry's callees — however
    /// deep. `match rpki` is another clause: it does not count, and
    /// `match aspa` does not count for it.
    #[test]
    fn uses_aspa_follows_the_calls() {
        use crate::rpki::{AspaState, RpkiState};
        let mut plain = PolicyList::default();
        plain.entry(10).match_rpki = Some(RpkiState::Invalid);
        assert!(!plain.uses_aspa());
        assert!(!PolicyList::default().uses_aspa());

        let mut direct = PolicyList::default();
        direct.entry(10).action = PolicyAction::Permit;
        direct.entry(20).match_aspa = Some(AspaState::Invalid);
        assert!(direct.uses_aspa());
        assert!(!direct.uses_rpki());

        let calling = |callee: &PolicyList| {
            let mut list = PolicyList::default();
            list.entry(10).call_name = Some("X".to_string());
            list.entry(10).call_policy = Some(std::sync::Arc::new(callee.clone()));
            list
        };
        assert!(calling(&direct).uses_aspa());
        assert!(calling(&calling(&direct)).uses_aspa());
        assert!(!calling(&calling(&plain)).uses_aspa());

        // A callee that is not resolved decides nothing about it.
        let mut dangling = PolicyList::default();
        dangling.entry(10).call_name = Some("MISSING".to_string());
        assert!(!dangling.uses_aspa());
    }
}

#[cfg(test)]
#[path = "tests/set_community_mode.rs"]
mod set_community_mode_tests;

#[cfg(test)]
mod call_tests {
    use super::*;

    fn policy_calling(callee: Option<&str>) -> PolicyList {
        let mut list = PolicyList::default();
        let entry = list.entry(10);
        entry.action = PolicyAction::Permit;
        entry.call_name = callee.map(|c| c.to_string());
        list
    }

    fn config(pairs: &[(&str, Option<&str>)]) -> BTreeMap<String, PolicyList> {
        pairs
            .iter()
            .map(|(name, callee)| (name.to_string(), policy_calling(*callee)))
            .collect()
    }

    fn call_policy_of(
        config: &BTreeMap<String, PolicyList>,
        name: &str,
    ) -> Option<Arc<PolicyList>> {
        config[name].entry[&10].call_policy.clone()
    }

    use std::sync::Arc;

    #[test]
    fn resolves_a_simple_call() {
        let mut cfg = config(&[("A", Some("B")), ("B", None)]);
        assert!(resolve_calls(&mut cfg).is_empty());
        assert!(call_policy_of(&cfg, "A").is_some());
    }

    #[test]
    fn undefined_callee_stays_unresolved() {
        let mut cfg = config(&[("A", Some("NOPE"))]);
        assert_eq!(resolve_calls(&mut cfg), vec!["A".to_string()]);
        assert!(
            call_policy_of(&cfg, "A").is_none(),
            "an unresolved call must stay None so the entry denies"
        );
    }

    #[test]
    fn direct_cycle_is_rejected() {
        let mut cfg = config(&[("A", Some("A"))]);
        assert_eq!(resolve_calls(&mut cfg), vec!["A".to_string()]);
        assert!(call_policy_of(&cfg, "A").is_none());
    }

    #[test]
    fn indirect_cycle_is_rejected() {
        let mut cfg = config(&[("A", Some("B")), ("B", Some("A"))]);
        let unresolved = resolve_calls(&mut cfg);
        assert!(unresolved.contains(&"A".to_string()));
        assert!(unresolved.contains(&"B".to_string()));
        assert!(call_policy_of(&cfg, "A").is_none());
        assert!(call_policy_of(&cfg, "B").is_none());
    }

    /// Every member of a longer cycle must be rejected, not just the
    /// two endpoints of the back edge. With only {A, D} marked in
    /// A→B→C→D→A, B and C resolved their calls against a chain that
    /// denies at runtime through the broken D→A link while reporting
    /// `call_resolved: true`.
    #[test]
    fn every_member_of_a_long_cycle_is_rejected() {
        let mut cfg = config(&[
            ("A", Some("B")),
            ("B", Some("C")),
            ("C", Some("D")),
            ("D", Some("A")),
        ]);
        let unresolved = resolve_calls(&mut cfg);
        for name in ["A", "B", "C", "D"] {
            assert!(
                unresolved.contains(&name.to_string()),
                "{name} must report unresolved"
            );
            assert!(
                call_policy_of(&cfg, name).is_none(),
                "{name}'s call must stay None so the entry denies"
            );
        }
    }

    /// The wider marking must not swallow the rest of the graph: a
    /// caller INTO the cycle is fail-closed too (its call can never
    /// work), but an unrelated chain resolves untouched.
    #[test]
    fn cycle_marking_does_not_leak_to_unrelated_policies() {
        let mut cfg = config(&[
            ("X", Some("A")), // calls into the cycle: denied
            ("A", Some("B")),
            ("B", Some("A")), // the cycle {A, B}
            ("Y", Some("Z")), // unrelated chain: resolves
            ("Z", None),
        ]);
        let unresolved = resolve_calls(&mut cfg);
        for name in ["A", "B", "X"] {
            assert!(unresolved.contains(&name.to_string()), "{name}");
            assert!(call_policy_of(&cfg, name).is_none(), "{name}");
        }
        assert!(!unresolved.contains(&"Y".to_string()));
        assert!(call_policy_of(&cfg, "Y").is_some(), "Y→Z must resolve");
    }

    /// The property the design exists to guarantee: chain length is not
    /// capped. A depth limit creeping back in would fail here rather
    /// than in production.
    #[test]
    fn deep_call_chain_has_no_depth_limit() {
        const DEPTH: usize = 256;
        let mut cfg: BTreeMap<String, PolicyList> = BTreeMap::new();
        for i in 0..DEPTH {
            let callee = (i + 1 < DEPTH).then(|| format!("P{}", i + 1));
            cfg.insert(format!("P{i}"), policy_calling(callee.as_deref()));
        }
        assert!(
            resolve_calls(&mut cfg).is_empty(),
            "a {DEPTH}-deep acyclic chain must resolve"
        );
        assert!(call_policy_of(&cfg, "P0").is_some());
        assert!(call_policy_of(&cfg, &format!("P{}", DEPTH - 2)).is_some());
    }

    /// A shared callee is resolved once and shared by pointer, not
    /// duplicated per caller — the reason `call_policy` is an `Arc` and
    /// not a `Box`, and what keeps a diamond from multiplying.
    #[test]
    fn diamond_shares_the_common_callee() {
        let mut cfg = config(&[
            ("A", Some("B")),
            ("B", Some("D")),
            ("C", Some("D")),
            ("D", None),
        ]);
        assert!(resolve_calls(&mut cfg).is_empty());
        let from_b = call_policy_of(&cfg, "B").unwrap();
        let from_c = call_policy_of(&cfg, "C").unwrap();
        assert!(
            Arc::ptr_eq(&from_b, &from_c),
            "both callers must share one resolved D, not hold copies"
        );
    }

    #[test]
    fn callers_of_is_transitive() {
        // A -> B -> C. Changing C must drag in both B and A.
        let cfg = config(&[("A", Some("B")), ("B", Some("C")), ("C", None)]);
        let changed: std::collections::BTreeSet<String> = ["C".to_string()].into_iter().collect();
        let affected = callers_of(&cfg, &changed);
        assert!(affected.contains("B"), "direct caller must be affected");
        assert!(
            affected.contains("A"),
            "transitive caller must be affected — a single-level cascade \
             would leave A filtering on a stale copy of C"
        );
        assert!(
            !affected.contains("C"),
            "the changed policy itself is the caller's business"
        );
    }

    #[test]
    fn callers_of_terminates_on_a_cycle() {
        // The reverse walk must not spin on a cyclic configuration, even
        // though resolve_calls will refuse to resolve it.
        let cfg = config(&[("A", Some("B")), ("B", Some("A"))]);
        let changed: std::collections::BTreeSet<String> = ["A".to_string()].into_iter().collect();
        let affected = callers_of(&cfg, &changed);
        assert!(affected.contains("B"));
    }
}
