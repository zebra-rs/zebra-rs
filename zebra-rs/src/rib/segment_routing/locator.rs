//! SRv6 locator configuration. Per-protocol modules (IS-IS, OSPF, BGP-LU)
//! reference a locator by name from their `segment-routing/srv6/locator`
//! leaf.

use std::collections::BTreeMap;
use std::net::Ipv6Addr;

use anyhow::{Context, Result};
use ipnet::Ipv6Net;
use tokio::sync::mpsc::UnboundedSender;

use crate::config::{Args, ConfigOp};
use crate::rib::Message;

/// Locator-wide endpoint behavior. The YANG enum lists `usid` (RFC 9800
/// NEXT-C-SID) and `replace` (RFC 9800 REPLACE-C-SID); the variant is
/// `Option<...>` on Locator because the absence of the leaf means the
/// classic RFC 8986 full SID layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocatorBehavior {
    /// RFC 9800 NEXT-C-SID (micro-SID) format.
    Usid,
    /// RFC 9800 REPLACE-C-SID format: 32-bit C-SIDs (LN 16 + Fun 16)
    /// consumed from packed containers, index argument in the DA.
    Replace,
}

impl LocatorBehavior {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "usid" => Some(Self::Usid),
            "replace" => Some(Self::Replace),
            _ => None,
        }
    }
}

/// RFC 8986 §4.16 endpoint-flavor bits, OR-able in `Locator::flavors`.
/// Deliberately the same encoding as cradle's `SRV6_FLAVOR_*` ABI so the
/// mask travels the tee unchanged.
pub const FLAVOR_PSP: u8 = 1;
pub const FLAVOR_USP: u8 = 2;
pub const FLAVOR_USD: u8 = 4;

/// Parse one YANG `flavor` leaf-list member to its bit.
pub fn flavor_bit(s: &str) -> Option<u8> {
    match s {
        "psp" => Some(FLAVOR_PSP),
        "usp" => Some(FLAVOR_USP),
        "usd" => Some(FLAVOR_USD),
        _ => None,
    }
}

/// The names of the flavors in a mask, in the order psp, usp, usd.
pub fn flavor_names(flavors: u8) -> Vec<&'static str> {
    [
        (FLAVOR_PSP, "psp"),
        (FLAVOR_USP, "usp"),
        (FLAVOR_USD, "usd"),
    ]
    .into_iter()
    .filter(|(bit, _)| flavors & bit != 0)
    .map(|(_, name)| name)
    .collect()
}

/// What a show line puts after a behavior that has flavors: `" (PSP,
/// USD)"`, or nothing for none. `End (PSP, USD)` is how the IS-IS
/// database view names the advertised behavior, so a local SID reads the
/// same in every show.
pub fn flavor_suffix(flavors: u8) -> String {
    let names = flavor_names(flavors);
    if names.is_empty() {
        String::new()
    } else {
        format!(" ({})", names.join(", ").to_uppercase())
    }
}

/// Applied snapshot of an SRv6 locator, exported to the rest of the system
/// once a config commit lands. Keyed by name in `Rib::locators`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Locator {
    pub prefix: Option<Ipv6Net>,
    pub behavior: Option<LocatorBehavior>,
    /// `FLAVOR_*` bitmask applied to the SIDs allocated from this locator.
    pub flavors: u8,
    /// VRF the node SID's egress lookup is scoped to (End.T / uT,
    /// RFC 8986 §4.3). `None` = plain End/uN.
    pub vrf: Option<String>,
    /// The VRF's resolved table id — filled by the RIB when the locator
    /// snapshot is committed (and re-resolved when the VRF appears or
    /// disappears); 0 while unresolved.
    pub table_id: u32,
}

impl Locator {
    /// First address of the locator prefix — the canonical Node SID for
    /// owners that need an End SID. Returns `None` when no prefix is
    /// configured yet (the locator exists in config but has nothing to
    /// allocate from). Always uses the network address so a locator
    /// configured with host bits set still produces the correct Node
    /// SID.
    pub fn node_sid_addr(&self) -> Option<Ipv6Addr> {
        self.prefix.map(|p| p.network())
    }

    /// Geometry of SIDs allocated under this locator (RFC 9352 §9 SID
    /// Structure). Returns `None` when the locator has no prefix yet.
    ///
    /// Single source of truth so the IS-IS LSP advertisement and the
    /// FIB install can't drift on LB/LN/Fun. uSID locators cap LB at
    /// 32 (the typical uSID block size); classic locators cap at 40
    /// (IPv6 DOC / SR block convention). Function is fixed at 16 bits
    /// — the width `function_addr()` actually places into the SID.
    /// Argument is 0; we don't allocate argument-bearing SIDs.
    ///
    /// REPLACE-C-SID locators (RFC 9800 §4.2): the locator prefix is
    /// Block + Node with a fixed 16-bit Node, the C-SID is Node +
    /// Function = 32 bits, and the Argument is everything left —
    /// mandatory, since the index that drives the container walk lives
    /// in its least significant bits (AL = 128 - LBL - LNFL, §8's
    /// canonical example: /64 locator → LB 48, LN 16, Fun 16, Arg 48).
    pub fn sid_structure(&self) -> Option<crate::rib::SidStructure> {
        let prefix = self.prefix?;
        let plen = prefix.prefix_len();
        if matches!(self.behavior, Some(LocatorBehavior::Replace)) {
            let lb_bits = plen.saturating_sub(16);
            return Some(crate::rib::SidStructure {
                lb_bits,
                ln_bits: plen - lb_bits,
                fun_bits: 16,
                arg_bits: 128u8.saturating_sub(plen).saturating_sub(16),
            });
        }
        let lb_bits = match self.behavior {
            Some(LocatorBehavior::Usid) => plen.min(32),
            _ => plen.min(40),
        };
        Some(crate::rib::SidStructure {
            lb_bits,
            ln_bits: plen.saturating_sub(lb_bits),
            fun_bits: 16,
            arg_bits: 0,
        })
    }

    /// `sid_structure()` for a BGP service SID (End.DT46, End.DT2U, ...)
    /// under this locator, which has no argument: RFC 9252 §3.2.1 wants an
    /// Argument Length of 0 then. The argument of a REPLACE-C-SID locator is
    /// that of its End and End.X SIDs, whose behaviors have the flavor.
    pub fn service_sid_structure(&self) -> Option<crate::rib::SidStructure> {
        self.sid_structure()
            .map(|s| crate::rib::SidStructure { arg_bits: 0, ..s })
    }

    /// `sid_structure()` as an IGP may advertise it. The four sizes MUST
    /// NOT add up to more than 128 bits, and a receiver ignores the whole
    /// SID when they do (RFC 9352 §9, RFC 9513 §10). A locator longer than
    /// /112 has no room for the 16-bit Function, so its node SID goes out
    /// without the structure, which is optional.
    pub fn advertised_sid_structure(&self) -> Option<crate::rib::SidStructure> {
        self.sid_structure().filter(|s| {
            [s.lb_bits, s.ln_bits, s.fun_bits, s.arg_bits]
                .into_iter()
                .map(u16::from)
                .sum::<u16>()
                <= 128
        })
    }
}

/// `segment-routing locator <name> prefix`: a locator is at least one
/// bit long. IS-IS carries its length as Loc-Size, which MUST be 1-128,
/// and a receiver ignores the whole SRv6 Locator TLV when one is not
/// (RFC 9352 §7.1). That TLV also carries the router's other locators,
/// so a `::/0` locator would take every one of them out of the network.
/// `::/0` is no range to allocate SIDs from either.
pub fn check_prefix(value: &str) -> Result<(), String> {
    let prefix: Ipv6Net = value
        .parse()
        .map_err(|_| "a locator prefix is an IPv6 prefix".to_string())?;
    check_prefix_len(prefix.prefix_len())
}

fn check_prefix_len(len: u8) -> Result<(), String> {
    if len == 0 {
        return Err("a locator prefix is 1 to 128 bits long, not 0".to_string());
    }
    Ok(())
}

/// In-flight Locator configuration, mirroring the YANG list shape:
///
/// ```yang
/// list locator {
///   key "name";
///   leaf name     { type string; }
///   leaf prefix   { type inet:ipv6-prefix; }
///   leaf behavior { type enumeration { enum usid; } }
/// }
/// ```
#[derive(Debug, Default, Clone)]
pub struct LocatorConfig {
    pub delete: bool,
    pub prefix: Option<Ipv6Net>,
    pub behavior: Option<LocatorBehavior>,
    pub flavors: u8,
    pub vrf: Option<String>,
}

impl LocatorConfig {
    pub fn to_locator(&self) -> Locator {
        Locator {
            prefix: self.prefix,
            behavior: self.behavior.clone(),
            flavors: self.flavors,
            vrf: self.vrf.clone(),
            // Resolved by the RIB against its VRF registry at commit.
            table_id: 0,
        }
    }
}

pub struct LocatorBuilder {
    pub config: BTreeMap<String, LocatorConfig>,
    pub cache: BTreeMap<String, LocatorConfig>,
    builder: ConfigBuilder,
}

impl LocatorBuilder {
    pub fn new() -> Self {
        LocatorBuilder {
            config: BTreeMap::new(),
            cache: BTreeMap::new(),
            builder: ConfigBuilder::new(),
        }
    }

    pub fn exec(&mut self, path: String, mut args: Args, op: ConfigOp) -> Result<()> {
        const CONFIG_ERR: &str = "missing config handler";
        const NAME_ERR: &str = "missing locator name argument";

        let func = self
            .builder
            .map
            .get(&(path.to_string(), op))
            .context(CONFIG_ERR)?;

        let name: String = args.string().context(NAME_ERR)?;

        func(&mut self.config, &mut self.cache, &name, &mut args)
    }

    pub fn commit(&mut self, tx: UnboundedSender<Message>) {
        while let Some((name, config)) = self.cache.pop_first() {
            if config.delete {
                self.config.remove(&name);
                let _ = tx.send(Message::LocatorDel { name });
            } else {
                self.config.insert(name.clone(), config.clone());
                let _ = tx.send(Message::LocatorAdd { name, config });
            }
        }
    }
}

type Handler = fn(
    config: &mut BTreeMap<String, LocatorConfig>,
    cache: &mut BTreeMap<String, LocatorConfig>,
    name: &String,
    args: &mut Args,
) -> Result<()>;

fn config_get(config: &BTreeMap<String, LocatorConfig>, name: &String) -> LocatorConfig {
    let Some(entry) = config.get(name) else {
        return LocatorConfig::default();
    };
    entry.clone()
}

fn config_lookup(config: &BTreeMap<String, LocatorConfig>, name: &String) -> Option<LocatorConfig> {
    let entry = config.get(name)?;
    Some(entry.clone())
}

fn cache_get<'a>(
    config: &'a BTreeMap<String, LocatorConfig>,
    cache: &'a mut BTreeMap<String, LocatorConfig>,
    name: &'a String,
) -> Option<&'a mut LocatorConfig> {
    if cache.get(name).is_none() {
        cache.insert(name.to_string(), config_get(config, name));
    }
    cache.get_mut(name)
}

fn cache_lookup<'a>(
    config: &'a BTreeMap<String, LocatorConfig>,
    cache: &'a mut BTreeMap<String, LocatorConfig>,
    name: &'a String,
) -> Option<&'a mut LocatorConfig> {
    if cache.get(name).is_none() {
        cache.insert(name.clone(), config_lookup(config, name)?);
    }
    let cache = cache.get_mut(name)?;
    if cache.delete { None } else { Some(cache) }
}

#[derive(Default)]
struct ConfigBuilder {
    path: String,
    map: BTreeMap<(String, ConfigOp), Handler>,
}

impl ConfigBuilder {
    pub fn new() -> Self {
        const CONFIG_ERR: &str = "missing config";
        const PREFIX_ERR: &str = "expected ipv6 prefix";
        const BEHAVIOR_ERR: &str = "unknown locator behavior";
        const FLAVOR_ERR: &str = "unknown locator flavor";
        const VRF_ERR: &str = "locator vrf must be a string";

        ConfigBuilder::default()
            .path("")
            .set(|config, cache, name, _args| {
                let _ = cache_get(config, cache, name).context(CONFIG_ERR)?;
                Ok(())
            })
            .del(|config, cache, name, _args| {
                if let Some(s) = cache.get_mut(name) {
                    s.delete = true;
                } else {
                    let mut s = config_lookup(config, name).context(CONFIG_ERR)?;
                    s.delete = true;
                    cache.insert(name.clone(), s);
                }
                Ok(())
            })
            .path("/prefix")
            .set(|config, cache, name, args| {
                let prefix = args.v6net().context(PREFIX_ERR)?;
                // A commit is refused before it gets here
                // (`config::check::startup_tolerant_check`); a startup
                // config only warns, and its `/0` is not applied.
                check_prefix_len(prefix.prefix_len()).map_err(anyhow::Error::msg)?;
                let s = cache_get(config, cache, name).context(CONFIG_ERR)?;
                s.prefix = Some(prefix);
                Ok(())
            })
            .del(|config, cache, name, _args| {
                let s = cache_lookup(config, cache, name).context(CONFIG_ERR)?;
                s.prefix = None;
                Ok(())
            })
            .path("/behavior")
            .set(|config, cache, name, args| {
                let raw = args.string().context(BEHAVIOR_ERR)?;
                let b = LocatorBehavior::parse(&raw).context(BEHAVIOR_ERR)?;
                let s = cache_get(config, cache, name).context(CONFIG_ERR)?;
                s.behavior = Some(b);
                Ok(())
            })
            .del(|config, cache, name, _args| {
                let s = cache_lookup(config, cache, name).context(CONFIG_ERR)?;
                s.behavior = None;
                Ok(())
            })
            .path("/vrf")
            .set(|config, cache, name, args| {
                let raw = args.string().context(VRF_ERR)?;
                let s = cache_get(config, cache, name).context(CONFIG_ERR)?;
                s.vrf = Some(raw);
                Ok(())
            })
            .del(|config, cache, name, _args| {
                let s = cache_lookup(config, cache, name).context(CONFIG_ERR)?;
                s.vrf = None;
                Ok(())
            })
            // Leaf-list: set ORs one member's bit in, delete removes that
            // one member (the value rides as the argument) — not the whole
            // field.
            .path("/flavor")
            .set(|config, cache, name, args| {
                let raw = args.string().context(FLAVOR_ERR)?;
                let bit = flavor_bit(&raw).context(FLAVOR_ERR)?;
                let s = cache_get(config, cache, name).context(CONFIG_ERR)?;
                s.flavors |= bit;
                Ok(())
            })
            .del(|config, cache, name, args| {
                let raw = args.string().context(FLAVOR_ERR)?;
                let bit = flavor_bit(&raw).context(FLAVOR_ERR)?;
                let s = cache_lookup(config, cache, name).context(CONFIG_ERR)?;
                s.flavors &= !bit;
                Ok(())
            })
    }

    pub fn path(mut self, path: &str) -> Self {
        let prefix = "/segment-routing/locator";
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_sid_uses_prefix_network_address() {
        let loc = Locator {
            prefix: Some("2001:db8:a:2::/64".parse().unwrap()),
            behavior: None,
            flavors: 0,
            vrf: None,
            table_id: 0,
        };
        assert_eq!(loc.node_sid_addr(), Some("2001:db8:a:2::".parse().unwrap()));
    }

    #[test]
    fn node_sid_zeros_host_bits_when_prefix_has_them_set() {
        // An operator typo like ".../64 with ::5 host bits" should still
        // resolve to the canonical first address; protocols rely on
        // this to advertise a stable Node SID.
        let loc = Locator {
            prefix: Some("2001:db8:a:2::5/64".parse().unwrap()),
            behavior: None,
            flavors: 0,
            vrf: None,
            table_id: 0,
        };
        assert_eq!(loc.node_sid_addr(), Some("2001:db8:a:2::".parse().unwrap()));
    }

    /// A `::/0` from a startup config, which the commit check only warns
    /// about, is not applied: the locator keeps the prefix it had, and a
    /// new one is not created.
    #[test]
    fn default_prefix_is_not_applied() {
        use crate::config::{Args, ConfigOp};
        let set = |b: &mut LocatorBuilder, name: &str, prefix: &str| {
            let args = Args([name.to_string(), prefix.to_string()].into());
            b.exec(
                "/segment-routing/locator/prefix".into(),
                args,
                ConfigOp::Set,
            )
        };
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut b = LocatorBuilder::new();
        set(&mut b, "A", "2001:db8:1::/48").expect("a /48 is applied");
        b.commit(tx.clone());
        assert!(matches!(rx.try_recv(), Ok(Message::LocatorAdd { .. })));

        assert!(set(&mut b, "A", "::/0").is_err());
        assert!(set(&mut b, "B", "::/0").is_err());
        b.commit(tx);
        assert!(rx.try_recv().is_err(), "nothing is sent");
        assert_eq!(
            b.config.get("A").and_then(|c| c.prefix),
            Some("2001:db8:1::/48".parse().unwrap())
        );
        assert!(!b.config.contains_key("B"));
    }

    #[test]
    fn node_sid_none_when_prefix_unset() {
        let loc = Locator {
            prefix: None,
            behavior: None,
            flavors: 0,
            vrf: None,
            table_id: 0,
        };
        assert_eq!(loc.node_sid_addr(), None);
    }
}

#[cfg(test)]
#[path = "tests/advertised_sid_structure.rs"]
mod advertised_sid_structure_tests;
