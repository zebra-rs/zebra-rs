use std::collections::BTreeMap;

use anyhow::{Context, Result};
use tokio::sync::mpsc::UnboundedSender;

use crate::config::{Args, ConfigOp};
use crate::rib::Message;

use super::VrfConfig;

/// Stage `set vrf NAME` / `delete vrf NAME` calls and emit
/// `Message::VrfAdd` / `Message::VrfDel` on commit.
///
/// Layout matches `BridgeBuilder` / `VxlanBuilder` — `config` is the
/// committed map; `cache` is the in-flight edit set built up across an
/// entire commit batch and drained by `commit()`.
pub struct VrfBuilder {
    pub config: BTreeMap<String, VrfConfig>,
    pub cache: BTreeMap<String, VrfConfig>,
    builder: ConfigBuilder,
}

impl VrfBuilder {
    pub fn new() -> Self {
        VrfBuilder {
            config: BTreeMap::new(),
            cache: BTreeMap::new(),
            builder: ConfigBuilder::new(),
        }
    }

    pub fn exec(&mut self, path: String, mut args: Args, op: ConfigOp) -> Result<()> {
        const CONFIG_ERR: &str = "missing config handler";
        const VRF_ERR: &str = "missing vrf name argument";

        let func = self
            .builder
            .map
            .get(&(path.to_string(), op))
            .context(CONFIG_ERR)?;

        let name: String = args.string().context(VRF_ERR)?;

        func(&mut self.config, &mut self.cache, &name, &mut args)
    }

    pub fn commit(&mut self, tx: UnboundedSender<Message>) {
        while let Some((name, config)) = self.cache.pop_first() {
            if config.delete {
                self.config.remove(&name);
                let _ = tx.send(Message::VrfDel { name });
            } else {
                // Snapshot the RT sets before moving `config` into
                // `self.config`. The two sends order matters: the
                // receiving end relies on the `Vrf` row existing
                // before `VrfRouteTargets` arrives so the RT
                // update has a target to mutate.
                let ipv4_import_rts = config.ipv4_import_rts.clone();
                let ipv4_export_rts = config.ipv4_export_rts.clone();
                let ipv6_import_rts = config.ipv6_import_rts.clone();
                let ipv6_export_rts = config.ipv6_export_rts.clone();
                let mup_import_rts = config.mup_import_rts.clone();
                let mup_export_rts = config.mup_export_rts.clone();
                let evpn_import_rts = config.evpn_import_rts.clone();
                let evpn_export_rts = config.evpn_export_rts.clone();
                let router_id = config.router_id;
                let mpls_ttl_propagate = config.mpls_ttl_propagate;
                self.config.insert(name.clone(), config);
                let _ = tx.send(Message::VrfAdd { name: name.clone() });
                let _ = tx.send(Message::VrfRouteTargets {
                    name: name.clone(),
                    ipv4_import_rts,
                    ipv4_export_rts,
                    ipv6_import_rts,
                    ipv6_export_rts,
                    mup_import_rts,
                    mup_export_rts,
                    evpn_import_rts,
                    evpn_export_rts,
                });
                // Router-id snapshot follows the same VrfAdd-first
                // ordering contract as the RT message; `None` (leaf
                // absent or deleted this commit) clears the override.
                let _ = tx.send(Message::VrfRouterId {
                    name: name.clone(),
                    router_id,
                });
                // Per-VRF MPLS TTL model, same VrfAdd-first ordering; `None`
                // inherits the global model.
                let _ = tx.send(Message::VrfMplsTtl {
                    name,
                    model: mpls_ttl_propagate,
                });
            }
        }
    }
}

impl Default for VrfBuilder {
    fn default() -> Self {
        Self::new()
    }
}

type Handler = fn(
    config: &mut BTreeMap<String, VrfConfig>,
    cache: &mut BTreeMap<String, VrfConfig>,
    name: &String,
    args: &mut Args,
) -> Result<()>;

fn config_get(config: &BTreeMap<String, VrfConfig>, name: &String) -> VrfConfig {
    let Some(entry) = config.get(name) else {
        return VrfConfig::default();
    };
    entry.clone()
}

fn config_lookup(config: &BTreeMap<String, VrfConfig>, name: &String) -> Option<VrfConfig> {
    let entry = config.get(name)?;
    Some(entry.clone())
}

fn cache_get<'a>(
    config: &'a BTreeMap<String, VrfConfig>,
    cache: &'a mut BTreeMap<String, VrfConfig>,
    name: &'a String,
) -> Option<&'a mut VrfConfig> {
    if cache.get(name).is_none() {
        cache.insert(name.to_string(), config_get(config, name));
    }
    cache.get_mut(name)
}

#[derive(Default)]
struct ConfigBuilder {
    path: String,
    map: BTreeMap<(String, ConfigOp), Handler>,
}

impl ConfigBuilder {
    pub fn new() -> Self {
        use std::str::FromStr;

        const CONFIG_ERR: &str = "missing config";
        const RT_ERR: &str = "missing route-target argument";
        const RT_PARSE_ERR: &str =
            "route-target must parse as ASN:value, IPv4:value, or 4byteASN:value";
        const ROUTER_ID_ERR: &str = "missing or invalid router-id argument";
        const MPLS_TTL_ERR: &str = "mpls ttl propagate must be inherit, pipe, or uniform";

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
            // /vrf/<name>/router-id — per-VRF Router-ID override.
            // Delete clears the leaf; the RIB then falls back to the
            // derived per-VRF pick (or the global effective value).
            .path("/router-id")
            .set(|config, cache, name, args| {
                let router_id = args.v4addr().context(ROUTER_ID_ERR)?;
                cache_get(config, cache, name)
                    .context(CONFIG_ERR)?
                    .router_id = Some(router_id);
                Ok(())
            })
            .del(|config, cache, name, _args| {
                cache_get(config, cache, name)
                    .context(CONFIG_ERR)?
                    .router_id = None;
                Ok(())
            })
            // /vrf/<name>/mpls-ttl-propagate — per-VRF RFC 3443 model.
            // `inherit` (and delete) clear the override, falling back to the
            // global `mpls ttl propagate`.
            .path("/mpls-ttl-propagate")
            .set(|config, cache, name, args| {
                let raw = args.string().context(MPLS_TTL_ERR)?;
                let model = match raw.as_str() {
                    "inherit" => None,
                    s => Some(crate::rib::inst::TtlModel::from_yang(s).context(MPLS_TTL_ERR)?),
                };
                cache_get(config, cache, name)
                    .context(CONFIG_ERR)?
                    .mpls_ttl_propagate = model;
                Ok(())
            })
            .del(|config, cache, name, _args| {
                cache_get(config, cache, name)
                    .context(CONFIG_ERR)?
                    .mpls_ttl_propagate = None;
                Ok(())
            })
            // /vrf/<name>/ipv4/route-target/import — leaf-list, one
            // RT value per callback. RT shares the on-wire 6-octet
            // encoding with RD, so we parse via the `bgp_packet`
            // `RouteDistinguisher::from_str` and store the same
            // `RouteDistinguisher` value. The YANG-layer label
            // distinguishes RT from RD at the user surface.
            .path("/ipv4/route-target/import")
            .set(|config, cache, name, args| {
                let raw = args.string().context(RT_ERR)?;
                let rt = bgp_packet::RouteDistinguisher::from_str(&raw)
                    .map_err(|_| anyhow::anyhow!(RT_PARSE_ERR))?;
                cache_get(config, cache, name)
                    .context(CONFIG_ERR)?
                    .ipv4_import_rts
                    .insert(rt);
                Ok(())
            })
            .del(|config, cache, name, args| {
                let raw = args.string().context(RT_ERR)?;
                let rt = bgp_packet::RouteDistinguisher::from_str(&raw)
                    .map_err(|_| anyhow::anyhow!(RT_PARSE_ERR))?;
                cache_get(config, cache, name)
                    .context(CONFIG_ERR)?
                    .ipv4_import_rts
                    .remove(&rt);
                Ok(())
            })
            .path("/ipv4/route-target/export")
            .set(|config, cache, name, args| {
                let raw = args.string().context(RT_ERR)?;
                let rt = bgp_packet::RouteDistinguisher::from_str(&raw)
                    .map_err(|_| anyhow::anyhow!(RT_PARSE_ERR))?;
                cache_get(config, cache, name)
                    .context(CONFIG_ERR)?
                    .ipv4_export_rts
                    .insert(rt);
                Ok(())
            })
            .del(|config, cache, name, args| {
                let raw = args.string().context(RT_ERR)?;
                let rt = bgp_packet::RouteDistinguisher::from_str(&raw)
                    .map_err(|_| anyhow::anyhow!(RT_PARSE_ERR))?;
                cache_get(config, cache, name)
                    .context(CONFIG_ERR)?
                    .ipv4_export_rts
                    .remove(&rt);
                Ok(())
            })
            .path("/ipv6/route-target/import")
            .set(|config, cache, name, args| {
                let raw = args.string().context(RT_ERR)?;
                let rt = bgp_packet::RouteDistinguisher::from_str(&raw)
                    .map_err(|_| anyhow::anyhow!(RT_PARSE_ERR))?;
                cache_get(config, cache, name)
                    .context(CONFIG_ERR)?
                    .ipv6_import_rts
                    .insert(rt);
                Ok(())
            })
            .del(|config, cache, name, args| {
                let raw = args.string().context(RT_ERR)?;
                let rt = bgp_packet::RouteDistinguisher::from_str(&raw)
                    .map_err(|_| anyhow::anyhow!(RT_PARSE_ERR))?;
                cache_get(config, cache, name)
                    .context(CONFIG_ERR)?
                    .ipv6_import_rts
                    .remove(&rt);
                Ok(())
            })
            .path("/ipv6/route-target/export")
            .set(|config, cache, name, args| {
                let raw = args.string().context(RT_ERR)?;
                let rt = bgp_packet::RouteDistinguisher::from_str(&raw)
                    .map_err(|_| anyhow::anyhow!(RT_PARSE_ERR))?;
                cache_get(config, cache, name)
                    .context(CONFIG_ERR)?
                    .ipv6_export_rts
                    .insert(rt);
                Ok(())
            })
            .del(|config, cache, name, args| {
                let raw = args.string().context(RT_ERR)?;
                let rt = bgp_packet::RouteDistinguisher::from_str(&raw)
                    .map_err(|_| anyhow::anyhow!(RT_PARSE_ERR))?;
                cache_get(config, cache, name)
                    .context(CONFIG_ERR)?
                    .ipv6_export_rts
                    .remove(&rt);
                Ok(())
            })
            // /vrf/<name>/mup/route-target/{import,export} —
            // BGP MUP (SAFI 85) RT policy, same shape as ipv4 / ipv6.
            .path("/mup/route-target/import")
            .set(|config, cache, name, args| {
                let raw = args.string().context(RT_ERR)?;
                let rt = bgp_packet::RouteDistinguisher::from_str(&raw)
                    .map_err(|_| anyhow::anyhow!(RT_PARSE_ERR))?;
                cache_get(config, cache, name)
                    .context(CONFIG_ERR)?
                    .mup_import_rts
                    .insert(rt);
                Ok(())
            })
            .del(|config, cache, name, args| {
                let raw = args.string().context(RT_ERR)?;
                let rt = bgp_packet::RouteDistinguisher::from_str(&raw)
                    .map_err(|_| anyhow::anyhow!(RT_PARSE_ERR))?;
                cache_get(config, cache, name)
                    .context(CONFIG_ERR)?
                    .mup_import_rts
                    .remove(&rt);
                Ok(())
            })
            .path("/mup/route-target/export")
            .set(|config, cache, name, args| {
                let raw = args.string().context(RT_ERR)?;
                let rt = bgp_packet::RouteDistinguisher::from_str(&raw)
                    .map_err(|_| anyhow::anyhow!(RT_PARSE_ERR))?;
                cache_get(config, cache, name)
                    .context(CONFIG_ERR)?
                    .mup_export_rts
                    .insert(rt);
                Ok(())
            })
            .del(|config, cache, name, args| {
                let raw = args.string().context(RT_ERR)?;
                let rt = bgp_packet::RouteDistinguisher::from_str(&raw)
                    .map_err(|_| anyhow::anyhow!(RT_PARSE_ERR))?;
                cache_get(config, cache, name)
                    .context(CONFIG_ERR)?
                    .mup_export_rts
                    .remove(&rt);
                Ok(())
            })
            // /vrf/<name>/evpn/route-target/{import,export} —
            // EVPN RT policy, same shape as ipv4 / ipv6.
            .path("/evpn/route-target/import")
            .set(|config, cache, name, args| {
                let raw = args.string().context(RT_ERR)?;
                let rt = bgp_packet::RouteDistinguisher::from_str(&raw)
                    .map_err(|_| anyhow::anyhow!(RT_PARSE_ERR))?;
                cache_get(config, cache, name)
                    .context(CONFIG_ERR)?
                    .evpn_import_rts
                    .insert(rt);
                Ok(())
            })
            .del(|config, cache, name, args| {
                let raw = args.string().context(RT_ERR)?;
                let rt = bgp_packet::RouteDistinguisher::from_str(&raw)
                    .map_err(|_| anyhow::anyhow!(RT_PARSE_ERR))?;
                cache_get(config, cache, name)
                    .context(CONFIG_ERR)?
                    .evpn_import_rts
                    .remove(&rt);
                Ok(())
            })
            .path("/evpn/route-target/export")
            .set(|config, cache, name, args| {
                let raw = args.string().context(RT_ERR)?;
                let rt = bgp_packet::RouteDistinguisher::from_str(&raw)
                    .map_err(|_| anyhow::anyhow!(RT_PARSE_ERR))?;
                cache_get(config, cache, name)
                    .context(CONFIG_ERR)?
                    .evpn_export_rts
                    .insert(rt);
                Ok(())
            })
            .del(|config, cache, name, args| {
                let raw = args.string().context(RT_ERR)?;
                let rt = bgp_packet::RouteDistinguisher::from_str(&raw)
                    .map_err(|_| anyhow::anyhow!(RT_PARSE_ERR))?;
                cache_get(config, cache, name)
                    .context(CONFIG_ERR)?
                    .evpn_export_rts
                    .remove(&rt);
                Ok(())
            })
    }

    pub fn path(mut self, path: &str) -> Self {
        let prefix = "/vrf";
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
    use std::str::FromStr;

    use tokio::sync::mpsc;

    use crate::config::{Args, ConfigOp};

    use super::*;

    fn args(words: &[&str]) -> Args {
        Args(words.iter().map(|s| s.to_string()).collect())
    }

    #[test]
    fn commit_emits_vrf_add_then_route_targets() {
        // Operator typed:
        //   set vrf v1 ipv4 route-target import 65000:1
        //   set vrf v1 ipv4 route-target export 65000:2
        //   commit
        // The receiving end should see `VrfAdd { v1 }` followed
        // by a `VrfRouteTargets { v1, ... }` carrying both RTs.
        let mut builder = VrfBuilder::new();
        builder
            .exec("/vrf".into(), args(&["v1"]), ConfigOp::Set)
            .expect("create vrf");
        builder
            .exec(
                "/vrf/ipv4/route-target/import".into(),
                args(&["v1", "65000:1"]),
                ConfigOp::Set,
            )
            .expect("add import RT");
        builder
            .exec(
                "/vrf/ipv4/route-target/export".into(),
                args(&["v1", "65000:2"]),
                ConfigOp::Set,
            )
            .expect("add export RT");

        let (tx, mut rx) = mpsc::unbounded_channel();
        builder.commit(tx);

        let first = rx.try_recv().expect("VrfAdd present");
        let Message::VrfAdd { name } = first else {
            panic!("first message is not VrfAdd");
        };
        assert_eq!(name, "v1");

        let second = rx.try_recv().expect("VrfRouteTargets present");
        let Message::VrfRouteTargets {
            name,
            ipv4_import_rts,
            ipv4_export_rts,
            ipv6_import_rts,
            ipv6_export_rts,
            mup_import_rts,
            mup_export_rts,
            evpn_import_rts,
            evpn_export_rts,
        } = second
        else {
            panic!("second message is not VrfRouteTargets");
        };
        assert_eq!(name, "v1");
        let imp = bgp_packet::RouteDistinguisher::from_str("65000:1").unwrap();
        let exp = bgp_packet::RouteDistinguisher::from_str("65000:2").unwrap();
        assert!(ipv4_import_rts.contains(&imp));
        assert!(ipv4_export_rts.contains(&exp));
        assert!(ipv6_import_rts.is_empty());
        assert!(ipv6_export_rts.is_empty());
        assert!(mup_import_rts.is_empty());
        assert!(mup_export_rts.is_empty());
        assert!(evpn_import_rts.is_empty());
        assert!(evpn_export_rts.is_empty());

        // The router-id snapshot always trails the RT message — `None`
        // here because the operator never set `vrf v1 router-id`.
        let third = rx.try_recv().expect("VrfRouterId present");
        let Message::VrfRouterId { name, router_id } = third else {
            panic!("third message is not VrfRouterId");
        };
        assert_eq!(name, "v1");
        assert_eq!(router_id, None);

        // The per-VRF MPLS TTL snapshot trails router-id — `None` (inherit)
        // here because the operator never set `vrf v1 mpls ttl propagate`.
        let fourth = rx.try_recv().expect("VrfMplsTtl present");
        let Message::VrfMplsTtl { name, model } = fourth else {
            panic!("fourth message is not VrfMplsTtl");
        };
        assert_eq!(name, "v1");
        assert_eq!(model, None);
        assert!(rx.try_recv().is_err(), "no fifth message expected");
    }

    /// `vrf v1 evpn route-target` reaches the message in its own sets, and
    /// a deleted entry leaves them.
    #[test]
    fn commit_carries_the_evpn_route_targets() {
        let mut builder = VrfBuilder::new();
        let mut commit = |edits: &[(&str, &str, ConfigOp)]| {
            for (direction, rt, op) in edits {
                let path = format!("/vrf/evpn/route-target/{direction}");
                builder.exec(path, args(&["v1", rt]), *op).unwrap();
            }
            let (tx, mut rx) = mpsc::unbounded_channel();
            builder.commit(tx);
            while let Ok(msg) = rx.try_recv() {
                if let Message::VrfRouteTargets {
                    evpn_import_rts,
                    evpn_export_rts,
                    ipv4_import_rts,
                    ..
                } = msg
                {
                    assert!(ipv4_import_rts.is_empty());
                    let list = |rts: std::collections::BTreeSet<bgp_packet::RouteDistinguisher>| {
                        rts.iter().map(|rt| rt.to_string()).collect::<Vec<_>>()
                    };
                    return (list(evpn_import_rts), list(evpn_export_rts));
                }
            }
            panic!("no VrfRouteTargets");
        };
        let set = [
            ("import", "65000:1", ConfigOp::Set),
            ("export", "65000:2", ConfigOp::Set),
        ];
        let want = (vec!["65000:1".to_string()], vec!["65000:2".to_string()]);
        assert_eq!(commit(&set), want);
        let del = [
            ("import", "65000:1", ConfigOp::Delete),
            ("export", "65000:2", ConfigOp::Delete),
        ];
        assert_eq!(commit(&del), (vec![], vec![]));
    }

    #[test]
    fn commit_carries_configured_router_id_and_delete_clears_it() {
        let mut builder = VrfBuilder::new();
        builder
            .exec("/vrf".into(), args(&["v1"]), ConfigOp::Set)
            .expect("create vrf");
        builder
            .exec(
                "/vrf/router-id".into(),
                args(&["v1", "11.11.11.11"]),
                ConfigOp::Set,
            )
            .expect("set router-id");

        let (tx, mut rx) = mpsc::unbounded_channel();
        builder.commit(tx);
        let mut router_ids = Vec::new();
        while let Ok(msg) = rx.try_recv() {
            if let Message::VrfRouterId { name, router_id } = msg {
                assert_eq!(name, "v1");
                router_ids.push(router_id);
            }
        }
        assert_eq!(router_ids, vec![Some("11.11.11.11".parse().unwrap())]);

        // Delete the leaf in a second commit batch — the staged edit
        // starts from the committed config, so the snapshot reports
        // the cleared override.
        builder
            .exec(
                "/vrf/router-id".into(),
                args(&["v1", "11.11.11.11"]),
                ConfigOp::Delete,
            )
            .expect("delete router-id");
        let (tx, mut rx) = mpsc::unbounded_channel();
        builder.commit(tx);
        let mut router_ids = Vec::new();
        while let Ok(msg) = rx.try_recv() {
            if let Message::VrfRouterId { name, router_id } = msg {
                assert_eq!(name, "v1");
                router_ids.push(router_id);
            }
        }
        assert_eq!(router_ids, vec![None]);
    }

    #[test]
    fn commit_carries_configured_mpls_ttl_and_inherit_clears_it() {
        use crate::rib::inst::TtlModel;
        let drain_model = |rx: &mut mpsc::UnboundedReceiver<Message>| {
            let mut models = Vec::new();
            while let Ok(msg) = rx.try_recv() {
                if let Message::VrfMplsTtl { name, model } = msg {
                    assert_eq!(name, "v1");
                    models.push(model);
                }
            }
            models
        };

        // set vrf v1 mpls ttl propagate uniform
        let mut builder = VrfBuilder::new();
        builder
            .exec("/vrf".into(), args(&["v1"]), ConfigOp::Set)
            .expect("create vrf");
        builder
            .exec(
                "/vrf/mpls-ttl-propagate".into(),
                args(&["v1", "uniform"]),
                ConfigOp::Set,
            )
            .expect("set mpls ttl propagate");
        let (tx, mut rx) = mpsc::unbounded_channel();
        builder.commit(tx);
        assert_eq!(drain_model(&mut rx), vec![Some(TtlModel::Uniform)]);

        // Overwrite with pipe.
        builder
            .exec(
                "/vrf/mpls-ttl-propagate".into(),
                args(&["v1", "pipe"]),
                ConfigOp::Set,
            )
            .expect("set pipe");
        let (tx, mut rx) = mpsc::unbounded_channel();
        builder.commit(tx);
        assert_eq!(drain_model(&mut rx), vec![Some(TtlModel::Pipe)]);

        // `inherit` clears the override back to None (use the global model).
        builder
            .exec(
                "/vrf/mpls-ttl-propagate".into(),
                args(&["v1", "inherit"]),
                ConfigOp::Set,
            )
            .expect("set inherit");
        let (tx, mut rx) = mpsc::unbounded_channel();
        builder.commit(tx);
        assert_eq!(drain_model(&mut rx), vec![None]);
    }

    #[test]
    fn invalid_mpls_ttl_value_returns_an_error() {
        let mut builder = VrfBuilder::new();
        builder
            .exec("/vrf".into(), args(&["v1"]), ConfigOp::Set)
            .expect("create vrf");
        let err = builder
            .exec(
                "/vrf/mpls-ttl-propagate".into(),
                args(&["v1", "bogus"]),
                ConfigOp::Set,
            )
            .expect_err("garbage TTL model must be rejected");
        assert!(
            err.to_string().contains("mpls ttl propagate"),
            "expected TTL-specific error, got: {err}",
        );
    }

    #[test]
    fn invalid_rt_string_returns_an_error() {
        let mut builder = VrfBuilder::new();
        builder
            .exec("/vrf".into(), args(&["v1"]), ConfigOp::Set)
            .expect("create vrf");
        let err = builder
            .exec(
                "/vrf/ipv4/route-target/import".into(),
                args(&["v1", "not-an-rt"]),
                ConfigOp::Set,
            )
            .expect_err("garbage RT must be rejected");
        assert!(
            err.to_string().contains("route-target"),
            "expected RT-specific error, got: {err}",
        );
    }
}
