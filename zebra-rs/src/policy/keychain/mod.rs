//! Shared RFC 8177 key-chain registry.
//!
//! Owns the canonical `/key-chains/...` data model. The policy actor
//! parses the YANG subtree once on commit and pushes per-name
//! snapshots to subscribed protocols via `PolicyRx::KeyChain`. OSPF
//! (per-interface `key-chain`), BGP (per-neighbor `tcp-ao/key-chain`),
//! IS-IS (per-scope `area-password` / `domain-password` /
//! per-link `hello-authentication`) and the RPKI task (per-cache
//! `tcp-ao/key-chain`) all consume from this registry.
//! Each protocol carries its own selection helpers (lowest active by
//! lifetime, key-id-matched receive, …) and projects the shared
//! `CryptoAlgorithm` enum down to its own supported subset.

pub mod set;
#[cfg(test)]
pub use set::LifetimeEnd;
pub use set::{CryptoAlgorithm, Key, KeyChain, KeysUsed, Lifetime};

pub mod config;
pub use config::KeyChainSetConfig;

pub mod show;

/// Where a key-chain is referenced from. Carried in
/// `PolicyType::KeyChain` so a subscriber receiving a `PolicyRx::KeyChain`
/// can demultiplex updates back to the right per-protocol container
/// (per-link, per-neighbor, per-IS-IS-scope) using its own `ident`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyChainScope {
    /// OSPFv2/v3 per-interface `key-chain <name>` leaf.
    OspfInterface,
    /// BGP per-neighbor `tcp-ao/key-chain <name>` leaf.
    BgpNeighbor,
    /// BGP `neighbor-group <g> tcp-ao/key-chain <name>` leaf. Distinct
    /// from [`Self::BgpNeighbor`] because the actor's unregister
    /// matches on `(proto, ident, policy_type)`: a group's watch ident
    /// comes from its own registry, not from `PeerMap`, so the two
    /// spaces would otherwise collide and one unbind could drop the
    /// other's watch.
    BgpNeighborGroup,
    /// IS-IS per-interface `hello-authentication/key-chain <name>`.
    IsisIih,
    /// IS-IS `/router/isis/area-password/key-chain <name>`.
    IsisAreaPw,
    /// IS-IS `/router/isis/domain-password/key-chain <name>`.
    IsisDomainPw,
    /// `rpki cache <c> tcp-ao key-chain <name>`: the RPKI task, which
    /// keeps the chains its caches name by name.
    RpkiCache,
}
