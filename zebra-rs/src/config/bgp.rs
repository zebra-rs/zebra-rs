use crate::bgp::inst;
use crate::rib;

use super::ConfigManager;

pub fn spawn_bgp(config: &ConfigManager) {
    // Idempotent — see `spawn_ospfv3`. `commit_config` calls this on
    // every commit whose diff touches `router bgp`; re-spawning would
    // replace the live task and tear down every BGP session + Loc-RIB.
    // Config reaches the running instance via its `cm` subscription.
    if config.protocol_tasks.borrow().contains_key("bgp") {
        // Already spawned. The shard count (`router bgp sharding rib-sharding <n>`) is
        // frozen at spawn — the pool can't be resized without re-hashing the
        // whole RIB — so warn rather than silently diverge if the operator
        // changes it on the live instance.
        if let Some(requested) = configured_shards(config) {
            let live = inst::shard_count();
            if requested.clamp(1, 64) != live {
                tracing::warn!(
                    "router bgp sharding rib-sharding {requested} ignored: the shard count is fixed \
                     at {live} for the BGP instance lifetime — clear `router bgp` or \
                     restart the daemon to re-shard"
                );
            }
        }
        // Same lifetime contract for the egress model: the PET and
        // update-group models are alternatives, fixed at spawn.
        if let Some(requested) = configured_peer_task(config) {
            let live = crate::bgp::peer_egress::peer_egress_task_enabled();
            if requested != live {
                tracing::warn!(
                    "router bgp sharding peer-sharding {requested} ignored: the egress model is \
                     fixed for the BGP instance lifetime — clear `router bgp` or \
                     restart the daemon to switch"
                );
            }
        }
        return;
    }
    // Capture BFD / ND client handles so per-neighbor `bfd { enabled }`
    // and IPv6 unnumbered RA hand-off can submit requests later. Both
    // are guaranteed to be populated when BGP is spawned via
    // `commit_config`: the BGP arm there spawns ND *and* BFD eagerly,
    // before `spawn_bgp`, so neither depends on commit order or on a
    // top-level `bfd { … }` block. Code paths that bypass
    // `commit_config` and call `spawn_bgp` directly may still see
    // `None` here; the captured-by-value contract is unchanged.
    let bfd_client_tx = config.bfd_client_tx.borrow().clone();
    let nd_client_tx = config.nd_client_tx.borrow().clone();
    let (rib_client, rib_rx) = config.subscribe_to_rib("bgp");
    let ctx = crate::context::ProtoContext::default_table(rib_client);
    // Seed the `sharding` trace gate *before* the two freeze calls below:
    // they log the value they froze, and neither can reach a `BgpTracing`
    // (the instance does not exist until `Bgp::new`). Scanning the
    // candidate config here — the same text `configured_shards` reads —
    // means a `router bgp tracing sharding` landing in the same commit as
    // `router bgp` is already visible, with no node-ordering dependency.
    // `config_tracing_dispatch` keeps the global in step afterwards.
    crate::bgp::tracing::set_trace_sharding(configured_trace_sharding(config));
    // C.4: freeze the shard count from the `router bgp sharding rib-sharding
    // <n>` leaf (else `ZEBRA_BGP_SHARDS`, else 1) before `Bgp::new` spawns the
    // pool.
    inst::init_shard_count(configured_shards(config));
    // Freeze the per-peer egress-task model from the `router bgp sharding
    // peer-sharding` leaf (else `ZEBRA_BGP_PEER_TASK`, else off) before any
    // peer establishes.
    crate::bgp::peer_egress::init_peer_task(configured_peer_task(config));
    let mut bgp = inst::Bgp::new(
        ctx,
        rib_rx,
        config.rib_subscriber(),
        config.policy_tx.clone(),
        bfd_client_tx,
        nd_client_tx,
        config.tx.clone(),
    );
    // Origin validation: read the daemon's validation database, and be
    // told when its VRPs change.
    if let Some(handle) = config.rpki.borrow().clone() {
        bgp.rpki_attach(handle);
    }
    // Hand the IS-IS task a sender into BGP so the BGP-LS producer
    // (RFC 9552) can push Link-State add/withdraw. `spawn_isis` captures
    // this by value, so `commit_config` pre-spawns BGP before IS-IS when
    // both land in one commit (mirrors the `bfd_client_tx` contract).
    *config.bgp_tx.borrow_mut() = Some(bgp.tx.clone());
    config.subscribe("bgp", bgp.cm.tx.clone());
    config.subscribe_show("bgp", bgp.show.tx.clone());
    let task = inst::serve(bgp);
    config
        .protocol_tasks
        .borrow_mut()
        .insert("bgp".to_string(), task);
}

pub fn despawn_bgp(config: &ConfigManager) {
    config.cm_clients.borrow_mut().remove("bgp");
    config.show_clients.borrow_mut().remove("bgp");
    config.protocol_tasks.borrow_mut().remove("bgp");
    let _ = config.rib_tx.send(rib::Message::ProtoCleanup {
        proto: "bgp".to_string(),
    });
}

/// Read the `router bgp sharding rib-sharding <n>` leaf (RIB sharding C.4) from the
/// committed candidate config, if set. Scans the flattened config lines —
/// the same text `commit_config`'s `proto_in_candidate` reads — rather than
/// the diff, so the value is visible at spawn regardless of where the
/// `shards` line sits in the triggering commit (no node-ordering or
/// "evaluate before `router bgp`" dependency). `None` ⇒ the caller falls
/// back to `ZEBRA_BGP_SHARDS` / the default.
fn configured_shards(config: &ConfigManager) -> Option<usize> {
    let mut text = String::new();
    config.store.candidate.borrow().list(&mut text);
    shards_from_config_text(&text)
}

/// Pure line-scan (unit-tested): pull the `shards` value out of the
/// flattened config text. The leaf augments `router bgp` directly, so the
/// `Config::list` line is `router bgp sharding rib-sharding <n>` — the same
/// flattened form `proto_in_candidate` matches and the `bgp_shards_grammar` parse test
/// pins.
fn shards_from_config_text(text: &str) -> Option<usize> {
    text.lines().find_map(|line| {
        line.strip_prefix("router bgp sharding rib-sharding ")?
            .trim()
            .parse::<usize>()
            .ok()
    })
}

/// Read the `router bgp sharding peer-sharding <bool>` leaf from the committed candidate
/// config, if set. Same flattened-text scan as [`configured_shards`].
/// `None` ⇒ the caller falls back to `ZEBRA_BGP_PEER_TASK` / off.
fn configured_peer_task(config: &ConfigManager) -> Option<bool> {
    let mut text = String::new();
    config.store.candidate.borrow().list(&mut text);
    peer_task_from_config_text(&text)
}

/// Pure line-scan (unit-tested): pull the `peer-task` boolean out of the
/// flattened config text — `router bgp sharding peer-sharding <true|false>`, the form the
/// `bgp_peer_task_grammar` parse test pins.
fn peer_task_from_config_text(text: &str) -> Option<bool> {
    text.lines().find_map(|line| {
        let v = line
            .strip_prefix("router bgp sharding peer-sharding ")?
            .trim();
        Some(v == "true" || v == "1")
    })
}

/// Read the `router bgp tracing sharding` / `tracing all` presence leaves from
/// the committed candidate config. Same flattened-text scan as
/// [`configured_shards`], for the same reason: the spawn-time sharding traces
/// fire before `Bgp::new` exists to hold a `BgpTracing`, so the gate has to be
/// resolved from the config text directly.
fn configured_trace_sharding(config: &ConfigManager) -> bool {
    let mut text = String::new();
    config.store.candidate.borrow().list(&mut text);
    trace_sharding_from_config_text(&text)
}

/// Pure line-scan (unit-tested): is the instance-level `sharding` trace
/// category on? `tracing all` is the master switch and implies it, matching
/// [`BgpTracing::should_trace_sharding`]. Neighbor-scoped lines
/// (`router bgp neighbor … tracing …`) must NOT match — sharding is an
/// instance property.
fn trace_sharding_from_config_text(text: &str) -> bool {
    text.lines().any(|line| {
        matches!(
            line.trim_end(),
            "router bgp tracing sharding" | "router bgp tracing all"
        )
    })
}

#[cfg(test)]
mod tests {
    use super::{shards_from_config_text, trace_sharding_from_config_text};

    #[test]
    fn trace_sharding_line_scan() {
        // The category itself, and the `all` master switch that implies it.
        assert!(trace_sharding_from_config_text(
            "router bgp tracing sharding\nrouter bgp sharding rib-sharding 4\n"
        ));
        assert!(trace_sharding_from_config_text("router bgp tracing all\n"));
        // Absent ⇒ off (the spawn-time traces stay silent).
        assert!(!trace_sharding_from_config_text(
            "router bgp sharding rib-sharding 4\n"
        ));
        assert!(!trace_sharding_from_config_text(""));
        // A different category must not turn it on.
        assert!(!trace_sharding_from_config_text("router bgp tracing fsm\n"));
        // Instance-scoped: the neighbor-scoped path must NOT match, and
        // neither may a longer line that merely starts with the same text.
        assert!(!trace_sharding_from_config_text(
            "router bgp neighbor 10.0.0.1 tracing sharding\n"
        ));
        assert!(!trace_sharding_from_config_text(
            "router bgp tracing sharding-something-else\n"
        ));
    }

    #[test]
    fn shards_line_scan() {
        // Picked out among other `router bgp` lines.
        assert_eq!(
            shards_from_config_text(
                "router bgp sharding rib-sharding 4\nrouter bgp neighbor 10.0.0.1 remote-as 65000\n"
            ),
            Some(4)
        );
        // Order-independent — a preceding unrelated line doesn't hide it.
        assert_eq!(
            shards_from_config_text("interface eth0\nrouter bgp sharding rib-sharding 8\n"),
            Some(8)
        );
        // Absent ⇒ None (caller falls back to env / default).
        assert_eq!(
            shards_from_config_text("router bgp neighbor 10.0.0.1 remote-as 65000\n"),
            None
        );
        assert_eq!(shards_from_config_text(""), None);
    }

    #[test]
    fn peer_task_line_scan() {
        use super::peer_task_from_config_text;
        assert_eq!(
            peer_task_from_config_text("router bgp sharding peer-sharding true\n"),
            Some(true)
        );
        // Explicit false is distinguishable from absent (so config can
        // override an env-on).
        assert_eq!(
            peer_task_from_config_text("router bgp sharding peer-sharding false\n"),
            Some(false)
        );
        // Absent ⇒ None (caller falls back to env / off).
        assert_eq!(
            peer_task_from_config_text("router bgp sharding rib-sharding 4\n"),
            None
        );
        assert_eq!(peer_task_from_config_text(""), None);
    }
}
