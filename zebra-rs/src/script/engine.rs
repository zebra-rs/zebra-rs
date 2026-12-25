//! Per-thread Lua VM, sandbox, and script loading (feature = "lua").
//!
//! Each worker thread owns one [`Engine`] (a sandboxed `mlua::Lua` plus
//! the per-script environment tables). The Loc-RIB hooks call
//! synchronously from whatever thread owns the route — the sharded
//! Loc-RIB means that can be any shard worker — so a thread-local VM
//! avoids cross-thread sharing of the `!Sync` `Lua` and keeps the hot
//! path lock-free. A reload is picked up lazily: the first call on each
//! thread after a generation bump rebuilds that thread's VM.

use std::cell::RefCell;
use std::collections::BTreeMap;

use bgp_packet::{BgpAttr, EvpnRoute};
use ipnet::IpNet;
use mlua::{Function, Lua, Table, Value};

use super::{Action, ImportOutcome, PeerView, Scripts, current, marshal};

thread_local! {
    static ENGINE: RefCell<Engine> = RefCell::new(Engine::new());
}

/// Per-thread compiled state: one sandboxed VM plus the per-script
/// environment tables that hold each script's hook functions.
/// `generation` records which registry snapshot this VM was built from;
/// a mismatch triggers a lazy rebuild in [`Engine::sync`].
struct Engine {
    lua: Lua,
    generation: u64,
    envs: BTreeMap<String, Table>,
}

/// Safe standard-library symbols copied into each script's environment.
/// Everything else — `os`, `io`, `package`, `require`, `load*`,
/// `dofile`, `debug`, `print` — is intentionally absent (sandbox). The
/// non-blocking host helpers (`zlog`, `ecom`, `sideeffect`, `map`) are
/// added by [`install_host_helpers`].
const SAFE_GLOBALS: &[&str] = &[
    "string",
    "table",
    "math",
    "tostring",
    "tonumber",
    "type",
    "pairs",
    "ipairs",
    "next",
    "select",
    "pcall",
    "xpcall",
    "error",
    "assert",
    "rawget",
    "rawset",
    "rawequal",
    "rawlen",
    "setmetatable",
    "getmetatable",
];

/// Dangerous globals stripped from the VM itself, as defence-in-depth on
/// top of the per-script environment (a script's `_ENV` already excludes
/// these, but dropping them from the VM closes any leak path).
const STRIPPED_GLOBALS: &[&str] = &[
    "os",
    "io",
    "package",
    "require",
    "dofile",
    "loadfile",
    "load",
    "loadstring",
    "debug",
    "collectgarbage",
    "print",
];

impl Engine {
    fn new() -> Self {
        // Start at u64::MAX so the first call on this thread always syncs
        // against the registry (whose initial generation is 0).
        Engine {
            lua: Lua::new(),
            generation: u64::MAX,
            envs: BTreeMap::new(),
        }
    }

    /// Recompile against `scripts` if our generation is stale. A fresh VM
    /// is built so old script state and functions are fully dropped. A
    /// script that fails to load is logged and skipped (its hooks then
    /// fail-safe to `NoMatch`); the generation still advances so we do
    /// not retry-compile on every call.
    fn sync(&mut self, scripts: &Scripts) {
        if self.generation == scripts.generation {
            return;
        }
        let lua = Lua::new();
        let globals = lua.globals();
        for &sym in STRIPPED_GLOBALS {
            let _ = globals.set(sym, Value::Nil);
        }
        let mut envs = BTreeMap::new();
        for (name, src) in &scripts.sources {
            match load_script(&lua, name, src) {
                Ok(env) => {
                    envs.insert(name.clone(), env);
                }
                Err(err) => {
                    tracing::warn!("lua: script '{name}' failed to load: {err}");
                }
            }
        }
        self.lua = lua;
        self.envs = envs;
        self.generation = scripts.generation;
    }

    fn run_import(
        &self,
        name: &str,
        prefix: IpNet,
        attr: &BgpAttr,
        peer: &PeerView,
    ) -> mlua::Result<ImportOutcome> {
        let prefix_t = marshal::prefix_table(&self.lua, prefix)?;
        self.run_import_prefix(name, prefix_t, attr, peer)
    }

    fn run_import_evpn(
        &self,
        name: &str,
        route: &EvpnRoute,
        attr: &BgpAttr,
        peer: &PeerView,
    ) -> mlua::Result<ImportOutcome> {
        let prefix_t = marshal::evpn_prefix_table(&self.lua, route, attr)?;
        self.run_import_prefix(name, prefix_t, attr, peer)
    }

    fn run_import_prefix(
        &self,
        name: &str,
        prefix_t: Table,
        attr: &BgpAttr,
        peer: &PeerView,
    ) -> mlua::Result<ImportOutcome> {
        self.run_hook(name, "loc_rib_import", prefix_t, attr, peer)
    }

    fn run_adj_rib_out(
        &self,
        name: &str,
        prefix: IpNet,
        attr: &BgpAttr,
        peer: &PeerView,
    ) -> mlua::Result<ImportOutcome> {
        let prefix_t = marshal::prefix_table(&self.lua, prefix)?;
        self.run_hook(name, "adj_rib_out", prefix_t, attr, peer)
    }

    fn run_adj_rib_out_evpn(
        &self,
        name: &str,
        route: &EvpnRoute,
        attr: &BgpAttr,
        peer: &PeerView,
    ) -> mlua::Result<ImportOutcome> {
        let prefix_t = marshal::evpn_prefix_table(&self.lua, route, attr)?;
        self.run_hook(name, "adj_rib_out", prefix_t, attr, peer)
    }

    /// Prefix- and direction-agnostic core of a transforming hook: given
    /// the already-built `prefix` table (v4 or EVPN) and the script
    /// function name (`loc_rib_import` or `adj_rib_out`), build
    /// `attributes` / `peer`, call the function, and fold a mutated
    /// `attributes` table back on `MATCH_AND_CHANGE`.
    fn run_hook(
        &self,
        name: &str,
        func_name: &str,
        prefix_t: Table,
        attr: &BgpAttr,
        peer: &PeerView,
    ) -> mlua::Result<ImportOutcome> {
        let env = self
            .envs
            .get(name)
            .ok_or_else(|| mlua::Error::RuntimeError(format!("no loaded script '{name}'")))?;
        let func: Function = env.get(func_name)?;
        let attr_t = marshal::attr_table(&self.lua, attr)?;
        let peer_t = marshal::peer_table(&self.lua, peer)?;
        let ret: Value = func.call((
            prefix_t,
            attr_t,
            peer_t,
            Action::Failure as i64,
            Action::NoMatch as i64,
            Action::Match as i64,
            Action::MatchAndChange as i64,
        ))?;
        let Value::Table(table) = ret else {
            return Err(mlua::Error::RuntimeError(
                "script must return a table { action = ... }".into(),
            ));
        };
        let action_i: i64 = table.get("action")?;
        let action = Action::from_i64(action_i)
            .ok_or_else(|| mlua::Error::RuntimeError(format!("unknown action {action_i}")))?;
        // Fold a mutated `attributes` table back onto the input attr only
        // on MATCH_AND_CHANGE; a missing `attributes` field means "no
        // change" (admit with the original).
        let new_attr = if action == Action::MatchAndChange {
            match table.get::<Option<Table>>("attributes")? {
                Some(attrs) => Some(marshal::read_attr(&attrs, attr)?),
                None => None,
            }
        } else {
            None
        };
        Ok(ImportOutcome {
            action,
            attr: new_attr,
        })
    }

    fn run_withdraw(
        &self,
        name: &str,
        prefix: IpNet,
        attr: &BgpAttr,
        peer: &PeerView,
    ) -> mlua::Result<()> {
        let prefix_t = marshal::prefix_table(&self.lua, prefix)?;
        self.run_withdraw_prefix(name, prefix_t, attr, peer)
    }

    fn run_withdraw_evpn(
        &self,
        name: &str,
        route: &EvpnRoute,
        attr: &BgpAttr,
        peer: &PeerView,
    ) -> mlua::Result<()> {
        let prefix_t = marshal::evpn_prefix_table(&self.lua, route, attr)?;
        self.run_withdraw_prefix(name, prefix_t, attr, peer)
    }

    /// Prefix-agnostic core of the withdraw hook. Observe-only: the return
    /// value is ignored (the route is already gone), so there is no
    /// attribute write-back. A script that defines no `loc_rib_withdraw`
    /// is a silent no-op (a script may bind only the import hook).
    fn run_withdraw_prefix(
        &self,
        name: &str,
        prefix_t: Table,
        attr: &BgpAttr,
        peer: &PeerView,
    ) -> mlua::Result<()> {
        let env = self
            .envs
            .get(name)
            .ok_or_else(|| mlua::Error::RuntimeError(format!("no loaded script '{name}'")))?;
        let Some(func) = env.get::<Option<Function>>("loc_rib_withdraw")? else {
            return Ok(());
        };
        let attr_t = marshal::attr_table(&self.lua, attr)?;
        let peer_t = marshal::peer_table(&self.lua, peer)?;
        // The withdraw hook is strictly observe-only: pass the tables
        // deeply read-only so a script cannot even appear to mutate route
        // state (the route is already gone — there is nothing to change).
        let prefix_t = freeze(&self.lua, &prefix_t)?;
        let attr_t = freeze(&self.lua, &attr_t)?;
        let peer_t = freeze(&self.lua, &peer_t)?;
        let _: Value = func.call((
            prefix_t,
            attr_t,
            peer_t,
            Action::Failure as i64,
            Action::NoMatch as i64,
            Action::Match as i64,
            Action::MatchAndChange as i64,
        ))?;
        Ok(())
    }
}

/// Recursively wrap `table` (and its nested table values) in a read-only
/// proxy: an empty table whose metatable indexes the backing for reads and
/// errors on every write. Existing keys are blocked too (the proxy is
/// empty, so all access goes through `__index` / `__newindex`), and
/// `__metatable = false` hides the metatable so a script can't unwrap it.
/// `ipairs` and field reads work through `__index`; the withdraw hook uses
/// this so it cannot mutate the route values it observes.
fn freeze(lua: &Lua, table: &Table) -> mlua::Result<Table> {
    // Freeze nested tables in the backing first (collect, then replace —
    // no mutation during iteration).
    let mut nested: Vec<(Value, Table)> = Vec::new();
    table.for_each::<Value, Value>(|key, value| {
        if let Value::Table(child) = value {
            nested.push((key, child));
        }
        Ok(())
    })?;
    for (key, child) in nested {
        let frozen = freeze(lua, &child)?;
        table.raw_set(key, frozen)?;
    }

    let proxy = lua.create_table()?;
    let meta = lua.create_table()?;
    meta.set("__index", table.clone())?;
    let backing = table.clone();
    meta.set(
        "__len",
        lua.create_function(move |_, _: Table| Ok(backing.raw_len()))?,
    )?;
    meta.set(
        "__newindex",
        lua.create_function(
            |_, (_t, _k, _v): (Table, Value, Value)| -> mlua::Result<()> {
                Err(mlua::Error::RuntimeError(
                    "read-only: the withdraw hook cannot modify route values".into(),
                ))
            },
        )?,
    )?;
    // Hide the metatable so a script cannot reach `__newindex` to disable it.
    meta.set("__metatable", false)?;
    proxy.set_metatable(Some(meta));
    Ok(proxy)
}

/// Load one script source into its own sandboxed environment table and
/// return that table. The chunk's `_ENV` is the env table, so the script
/// sees only [`SAFE_GLOBALS`] and its own definitions — no cross-script
/// global collisions. After `exec`, the env holds the script's
/// `loc_rib_import` / `loc_rib_withdraw` functions.
fn load_script(lua: &Lua, name: &str, src: &str) -> mlua::Result<Table> {
    let env = lua.create_table()?;
    let globals = lua.globals();
    for &sym in SAFE_GLOBALS {
        let value: Value = globals.get(sym)?;
        if value != Value::Nil {
            env.set(sym, value)?;
        }
    }
    install_host_helpers(lua, &env)?;
    lua.load(src)
        .set_name(name)
        .set_environment(env.clone())
        .exec()?;
    Ok(env)
}

/// Register the non-blocking host helpers exposed to scripts: `zlog`
/// (logging) and the `ecom` typed Group-Policy-ID helpers
/// (draft-wlin-bess, type 0x03, sub-type 0x17). `map` / `sideeffect`
/// (the non-blocking side-effect channel) follow in a later PR.
fn install_host_helpers(lua: &Lua, env: &Table) -> mlua::Result<()> {
    let zlog = lua.create_table()?;
    zlog.set(
        "info",
        lua.create_function(|_, msg: String| {
            tracing::info!("lua: {msg}");
            Ok(())
        })?,
    )?;
    zlog.set(
        "warn",
        lua.create_function(|_, msg: String| {
            tracing::warn!("lua: {msg}");
            Ok(())
        })?,
    )?;
    zlog.set(
        "error",
        lua.create_function(|_, msg: String| {
            tracing::error!("lua: {msg}");
            Ok(())
        })?,
    )?;
    env.set("zlog", zlog)?;

    let ecom = lua.create_table()?;
    // ecom.gpi(tag) -> 8-octet GPI extended-community value.
    ecom.set(
        "gpi",
        lua.create_function(|lua, tag: u16| {
            let mut bytes = [0u8; 8];
            bytes[0] = 0x03;
            bytes[1] = 0x17;
            bytes[6] = (tag >> 8) as u8;
            bytes[7] = (tag & 0xff) as u8;
            lua.create_string(&bytes[..])
        })?,
    )?;
    // ecom.parse_gpi(value) -> tag, or nil if not a GPI ext-community.
    ecom.set(
        "parse_gpi",
        lua.create_function(|_, value: mlua::String| {
            let bytes = value.as_bytes();
            Ok(
                if bytes.len() == 8 && bytes[0] == 0x03 && bytes[1] == 0x17 {
                    Some(u16::from_be_bytes([bytes[6], bytes[7]]))
                } else {
                    None
                },
            )
        })?,
    )?;
    env.set("ecom", ecom)?;

    // sideeffect.nft{op=, table=, set=, elem=} enqueues a non-blocking
    // nftables mutation onto the background drainer (the route path never
    // runs `nft` inline).
    let sideeffect = lua.create_table()?;
    sideeffect.set(
        "nft",
        lua.create_function(|_, opts: Table| {
            let op: String = opts.get("op")?;
            super::sideeffect::enqueue(super::sideeffect::NftOp {
                add: op == "add",
                table: opts.get("table")?,
                set: opts.get("set")?,
                elem: opts.get("elem")?,
            });
            Ok(())
        })?,
    )?;
    env.set("sideeffect", sideeffect)?;

    // map.get(namespace, key) → value string, or nil. A synchronous,
    // non-blocking read of a config-seeded lookup table (the non-blocking
    // replacement for FRR's blocking HTTP GET).
    let map = lua.create_table()?;
    map.set(
        "get",
        lua.create_function(|_, (namespace, key): (String, String)| {
            Ok(super::map_get(&namespace, &key))
        })?,
    )?;
    env.set("map", map)?;
    Ok(())
}

/// Sync the thread-local VM and run `op` against it, mapping any error to
/// the fail-safe [`ImportOutcome::nomatch`] (errors logged).
fn with_engine(
    name: &str,
    op: impl FnOnce(&Engine) -> mlua::Result<ImportOutcome>,
) -> ImportOutcome {
    let scripts = current();
    ENGINE.with(|cell| {
        let mut engine = cell.borrow_mut();
        engine.sync(&scripts);
        match op(&engine) {
            Ok(outcome) => outcome,
            Err(err) => {
                tracing::warn!("lua: import hook '{name}' error: {err}");
                ImportOutcome::nomatch()
            }
        }
    })
}

/// Thread-local entry point used by [`super::loc_rib_import_v4`].
pub fn loc_rib_import(name: &str, prefix: IpNet, attr: &BgpAttr, peer: &PeerView) -> ImportOutcome {
    with_engine(name, |engine| engine.run_import(name, prefix, attr, peer))
}

/// Thread-local entry point used by [`super::loc_rib_import_evpn`].
pub fn loc_rib_import_evpn(
    name: &str,
    route: &EvpnRoute,
    attr: &BgpAttr,
    peer: &PeerView,
) -> ImportOutcome {
    with_engine(name, |engine| {
        engine.run_import_evpn(name, route, attr, peer)
    })
}

/// Thread-local entry point used by [`super::adj_rib_out_v4`].
pub fn adj_rib_out(name: &str, prefix: IpNet, attr: &BgpAttr, peer: &PeerView) -> ImportOutcome {
    with_engine(name, |engine| {
        engine.run_adj_rib_out(name, prefix, attr, peer)
    })
}

/// Thread-local entry point used by [`super::adj_rib_out_evpn`].
pub fn adj_rib_out_evpn(
    name: &str,
    route: &EvpnRoute,
    attr: &BgpAttr,
    peer: &PeerView,
) -> ImportOutcome {
    with_engine(name, |engine| {
        engine.run_adj_rib_out_evpn(name, route, attr, peer)
    })
}

/// Sync the thread-local VM and run an observe-only `op` against it,
/// logging (and otherwise swallowing) any error — the fail-safe used by
/// both withdraw entry points.
fn with_engine_unit(name: &str, op: impl FnOnce(&Engine) -> mlua::Result<()>) {
    let scripts = current();
    ENGINE.with(|cell| {
        let mut engine = cell.borrow_mut();
        engine.sync(&scripts);
        if let Err(err) = op(&engine) {
            tracing::warn!("lua: withdraw hook '{name}' error: {err}");
        }
    });
}

/// Thread-local entry point used by [`super::loc_rib_withdraw_v4`].
pub fn loc_rib_withdraw(name: &str, prefix: IpNet, attr: &BgpAttr, peer: &PeerView) {
    with_engine_unit(name, |engine| engine.run_withdraw(name, prefix, attr, peer));
}

/// Thread-local entry point used by [`super::loc_rib_withdraw_evpn`].
pub fn loc_rib_withdraw_evpn(name: &str, route: &EvpnRoute, attr: &BgpAttr, peer: &PeerView) {
    with_engine_unit(name, |engine| {
        engine.run_withdraw_evpn(name, route, attr, peer)
    });
}

/// Test-only: run a withdraw hook and surface the `Result` (the public
/// entries swallow errors by design), so a test can assert the script ran
/// and saw the stored attributes.
#[cfg(test)]
fn run_withdraw_test(
    name: &str,
    prefix: IpNet,
    attr: &BgpAttr,
    peer: &PeerView,
) -> mlua::Result<()> {
    let scripts = current();
    ENGINE.with(|cell| {
        let mut engine = cell.borrow_mut();
        engine.sync(&scripts);
        engine.run_withdraw(name, prefix, attr, peer)
    })
}

/// Test-only EVPN twin of [`run_withdraw_test`].
#[cfg(test)]
fn run_withdraw_evpn_test(
    name: &str,
    route: &EvpnRoute,
    attr: &BgpAttr,
    peer: &PeerView,
) -> mlua::Result<()> {
    let scripts = current();
    ENGINE.with(|cell| {
        let mut engine = cell.borrow_mut();
        engine.sync(&scripts);
        engine.run_withdraw_evpn(name, route, attr, peer)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bgp_packet::{ExtCommunity, ExtCommunityValue};
    use std::collections::BTreeMap;
    use std::sync::{Mutex, MutexGuard};

    // The registry and per-thread VMs are process-global, so tests must
    // not install concurrently. Each test holds this lock for its whole
    // body; `into_inner` ignores poisoning so one panicking test does not
    // cascade-fail the rest.
    static TEST_LOCK: Mutex<()> = Mutex::new(());

    fn install_one(name: &str, src: &str) -> MutexGuard<'static, ()> {
        let guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut map = BTreeMap::new();
        map.insert(name.to_string(), src.to_string());
        crate::script::install(map);
        guard
    }

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    fn peer() -> PeerView {
        PeerView {
            remote_as: 65001,
            local_as: 65000,
            remote_id: "2.2.2.2".parse().unwrap(),
            local_id: "1.1.1.1".parse().unwrap(),
            remote_address: "10.0.0.2".parse().unwrap(),
            state: "Established".into(),
            is_ibgp: false,
        }
    }

    fn import(name: &str, prefix: &str, attr: &BgpAttr) -> Action {
        loc_rib_import(name, net(prefix), attr, &peer()).action
    }

    #[test]
    fn import_returns_nomatch() {
        let _g = install_one(
            "t",
            r#"
            function loc_rib_import(prefix, attributes, peer,
                                    RM_FAILURE, RM_NOMATCH, RM_MATCH, RM_MATCH_AND_CHANGE)
                return { action = RM_NOMATCH }
            end
        "#,
        );
        assert_eq!(
            import("t", "10.0.0.0/24", &BgpAttr::default()),
            Action::NoMatch
        );
    }

    #[test]
    fn prefix_and_peer_are_marshalled() {
        let _g = install_one(
            "t2",
            r#"
            function loc_rib_import(prefix, attributes, peer, FAIL, NOMATCH, MATCH, CHANGE)
                if prefix.network == "1.1.1.0/24"
                   and prefix.afi == "ipv4"
                   and peer.remote_as == 65001 then
                    return { action = FAIL }
                end
                return { action = NOMATCH }
            end
        "#,
        );
        assert_eq!(
            import("t2", "1.1.1.0/24", &BgpAttr::default()),
            Action::Failure
        );
        assert_eq!(
            import("t2", "2.2.2.0/24", &BgpAttr::default()),
            Action::NoMatch
        );
    }

    #[test]
    fn reads_gpi_ext_community() {
        // GPI ext-community (draft-wlin-bess): type 0x03, sub-type 0x17,
        // scope=0, reserved=0, tag=300 (0x012c). The script extracts the
        // tag with FRR's `string.unpack(">BBHHH", ...)` idiom.
        let ecom = ExtCommunity::from([ExtCommunityValue {
            high_type: 0x03,
            low_type: 0x17,
            val: [0x00, 0x00, 0x00, 0x00, 0x01, 0x2c],
        }]);
        let attr = BgpAttr {
            ecom: Some(ecom),
            ..Default::default()
        };
        let _g = install_one(
            "gbp",
            r#"
            function loc_rib_import(prefix, attributes, peer, FAIL, NOMATCH, MATCH, CHANGE)
                for _, ec in ipairs(attributes.ext_community) do
                    local ht, lt, scope, resv, tag = string.unpack(">BBHHH", ec)
                    if ht == 0x03 and lt == 0x17 and tag == 300 then
                        return { action = FAIL }
                    end
                end
                return { action = NOMATCH }
            end
        "#,
        );
        assert_eq!(import("gbp", "10.0.0.0/24", &attr), Action::Failure);
        // No ext-community → loop is empty → NoMatch.
        assert_eq!(
            import("gbp", "10.0.0.0/24", &BgpAttr::default()),
            Action::NoMatch
        );
    }

    #[test]
    fn sandbox_blocks_os() {
        // `os` is absent from the script env, so referencing it raises a
        // runtime error, which fail-safes to NoMatch.
        let _g = install_one(
            "t3",
            r#"
            function loc_rib_import(prefix, a, p, FAIL, NOMATCH, MATCH, CHANGE)
                local _ = os.time()
                return { action = MATCH }
            end
        "#,
        );
        assert_eq!(
            import("t3", "10.0.0.0/24", &BgpAttr::default()),
            Action::NoMatch
        );
    }

    #[test]
    fn missing_function_failsafe() {
        let _g = install_one("t4", "x = 1\n");
        assert_eq!(
            import("t4", "10.0.0.0/24", &BgpAttr::default()),
            Action::NoMatch
        );
    }

    #[test]
    fn unknown_script_failsafe() {
        let _g = install_one("t5", "function loc_rib_import() return { action = 1 } end");
        assert_eq!(
            import("nope", "10.0.0.0/24", &BgpAttr::default()),
            Action::NoMatch
        );
    }

    #[test]
    fn bad_return_failsafe() {
        let _g = install_one(
            "t6",
            "function loc_rib_import(prefix, a, p, F, N, M, C) return 42 end",
        );
        assert_eq!(
            import("t6", "10.0.0.0/24", &BgpAttr::default()),
            Action::NoMatch
        );
    }

    #[test]
    fn import_v4_binding_dispatch() {
        let _g = install_one(
            "bind",
            r#"
            function loc_rib_import(prefix, a, p, FAIL, NOMATCH, MATCH, CHANGE)
                if prefix.network == "9.9.9.0/24" then return { action = FAIL } end
                return { action = NOMATCH }
            end
        "#,
        );
        // Unbound → NoMatch regardless of the route.
        assert_eq!(
            crate::script::loc_rib_import_v4(net("9.9.9.0/24"), &BgpAttr::default(), &peer())
                .action,
            Action::NoMatch
        );
        // Bound → the script decides.
        crate::script::set_import_binding_v4(Some("bind".to_string()));
        assert_eq!(
            crate::script::loc_rib_import_v4(net("9.9.9.0/24"), &BgpAttr::default(), &peer())
                .action,
            Action::Failure
        );
        assert_eq!(
            crate::script::loc_rib_import_v4(net("8.8.8.0/24"), &BgpAttr::default(), &peer())
                .action,
            Action::NoMatch
        );
        // Unbind → NoMatch again (clean up the global for other tests).
        crate::script::set_import_binding_v4(None);
        assert_eq!(
            crate::script::loc_rib_import_v4(net("9.9.9.0/24"), &BgpAttr::default(), &peer())
                .action,
            Action::NoMatch
        );
    }

    #[test]
    fn write_back_med_and_local_pref() {
        let _g = install_one(
            "wb",
            r#"
            function loc_rib_import(prefix, attributes, peer, FAIL, NOMATCH, MATCH, CHANGE)
                attributes.med = 222
                attributes.local_pref = 333
                return { action = CHANGE, attributes = attributes }
            end
        "#,
        );
        let out = loc_rib_import("wb", net("10.0.0.0/24"), &BgpAttr::default(), &peer());
        assert_eq!(out.action, Action::MatchAndChange);
        let attr = out.attr.expect("MATCH_AND_CHANGE carries attributes");
        assert_eq!(attr.med.map(|m| m.med), Some(222));
        assert_eq!(attr.local_pref.map(|l| l.local_pref), Some(333));
    }

    #[test]
    fn write_back_appends_gpi_ext_community() {
        // The GBP origination move: append a GPI ext-community via the
        // typed `ecom.gpi` helper, then read it back on the Rust side.
        let _g = install_one(
            "gpi",
            r#"
            function loc_rib_import(prefix, attributes, peer, FAIL, NOMATCH, MATCH, CHANGE)
                table.insert(attributes.ext_community, ecom.gpi(300))
                return { action = CHANGE, attributes = attributes }
            end
        "#,
        );
        let out = loc_rib_import("gpi", net("10.0.0.0/24"), &BgpAttr::default(), &peer());
        assert_eq!(out.action, Action::MatchAndChange);
        let attr = out.attr.expect("attributes present");
        let ecom = attr.ecom.expect("ext-community installed");
        let gpi = ecom
            .0
            .iter()
            .find(|v| v.high_type == 0x03 && v.low_type == 0x17)
            .expect("GPI ext-community present");
        assert_eq!(u16::from_be_bytes([gpi.val[4], gpi.val[5]]), 300);
    }

    #[test]
    fn write_back_clears_med_on_nil() {
        let _g = install_one(
            "clr",
            r#"
            function loc_rib_import(prefix, attributes, peer, FAIL, NOMATCH, MATCH, CHANGE)
                attributes.med = nil
                return { action = CHANGE, attributes = attributes }
            end
        "#,
        );
        let base = BgpAttr {
            med: Some(bgp_packet::Med::new(100)),
            ..Default::default()
        };
        let out = loc_rib_import("clr", net("10.0.0.0/24"), &base, &peer());
        assert_eq!(out.action, Action::MatchAndChange);
        assert_eq!(out.attr.expect("attributes present").med, None);
    }

    #[test]
    fn nomatch_does_not_change_attrs() {
        // Mutating then returning NOMATCH must not fold anything back.
        let _g = install_one(
            "nm",
            r#"
            function loc_rib_import(prefix, attributes, peer, FAIL, NOMATCH, MATCH, CHANGE)
                attributes.med = 999
                return { action = NOMATCH }
            end
        "#,
        );
        let out = loc_rib_import("nm", net("10.0.0.0/24"), &BgpAttr::default(), &peer());
        assert_eq!(out.action, Action::NoMatch);
        assert!(out.attr.is_none());
    }

    #[test]
    fn withdraw_sees_stored_attrs() {
        // The headline capability FRR lacks: on withdraw the script gets
        // the *stored* attributes of the removed path, so it can recover
        // the GBP tag. The script `error()`s when it sees tag 300, which
        // the test surfaces as Err.
        let _g = install_one(
            "wd",
            r#"
            function loc_rib_withdraw(prefix, attributes, peer, FAIL, NOMATCH, MATCH, CHANGE)
                for _, ec in ipairs(attributes.ext_community) do
                    if ecom.parse_gpi(ec) == 300 then
                        error("saw gpi 300")
                    end
                end
            end
        "#,
        );
        let ecom = ExtCommunity::from([ExtCommunityValue {
            high_type: 0x03,
            low_type: 0x17,
            val: [0x00, 0x00, 0x00, 0x00, 0x01, 0x2c],
        }]);
        let attr = BgpAttr {
            ecom: Some(ecom),
            ..Default::default()
        };
        assert!(run_withdraw_test("wd", net("10.0.0.0/24"), &attr, &peer()).is_err());
        // No ext-community on the removed path → loop empty → Ok.
        assert!(run_withdraw_test("wd", net("10.0.0.0/24"), &BgpAttr::default(), &peer()).is_ok());
    }

    #[test]
    fn withdraw_missing_function_is_noop() {
        // A script that binds only the import hook is a silent no-op for
        // withdraw (not a logged error every time).
        let _g = install_one("wd2", "function loc_rib_import() return { action = 1 } end");
        assert!(run_withdraw_test("wd2", net("10.0.0.0/24"), &BgpAttr::default(), &peer()).is_ok());
    }

    #[test]
    fn withdraw_tables_are_read_only() {
        // The withdraw hook is observe-only: any write to prefix /
        // attributes / peer (top-level or nested) must raise an error.
        for body in [
            "attributes.med = 5",                  // overwrite a scalar attribute
            "attributes.foo = 1",                  // add a new key
            "prefix.network = \"x\"",              // mutate prefix
            "peer.remote_as = 0",                  // mutate peer
            "attributes.ext_community[1] = \"x\"", // mutate a nested list
        ] {
            let src = format!(
                "function loc_rib_withdraw(prefix, attributes, peer, F, N, M, C)\n{body}\nend"
            );
            let _g = install_one("ro", &src);
            // A write attempt raises a Lua error, surfaced here as Err
            // (the public entry would fail-safe and log it).
            assert!(
                run_withdraw_test("ro", net("10.0.0.0/24"), &BgpAttr::default(), &peer()).is_err(),
                "write `{body}` should be rejected by the read-only table",
            );
        }
    }

    #[test]
    fn withdraw_reads_still_work_under_freeze() {
        // Freezing must not break reads: field access + ipairs over a
        // nested list still work.
        let _g = install_one(
            "rd",
            r#"
            function loc_rib_withdraw(prefix, attributes, peer, F, N, M, C)
                local _ = prefix.network
                local n = 0
                for _, ec in ipairs(attributes.ext_community) do n = n + 1 end
                if peer.remote_as ~= 65001 or n ~= 1 then error("unexpected") end
            end
        "#,
        );
        let ecom = ExtCommunity::from([ExtCommunityValue {
            high_type: 0x03,
            low_type: 0x17,
            val: [0x00, 0x00, 0x00, 0x00, 0x01, 0x2c],
        }]);
        let attr = BgpAttr {
            ecom: Some(ecom),
            ..Default::default()
        };
        assert!(run_withdraw_test("rd", net("10.0.0.0/24"), &attr, &peer()).is_ok());
    }

    #[test]
    fn withdraw_v4_binding_smoke() {
        // Exercise the public dispatch: unbound → no-op, bound → runs.
        let _g = install_one("wb", "function loc_rib_withdraw(p, a, pe, F, N, M, C) end");
        crate::script::loc_rib_withdraw_v4(net("10.0.0.0/24"), &BgpAttr::default(), &peer());
        crate::script::set_withdraw_binding_v4(Some("wb".to_string()));
        crate::script::loc_rib_withdraw_v4(net("10.0.0.0/24"), &BgpAttr::default(), &peer());
        crate::script::set_withdraw_binding_v4(None);
    }

    #[test]
    fn sideeffect_nft_enqueues() {
        // A hook calling sideeffect.nft{...} enqueues an NftOp for the
        // background drainer (the GBP teardown move) without blocking.
        let _g = install_one(
            "se",
            r#"
            function loc_rib_import(prefix, attributes, peer, FAIL, NOMATCH, MATCH, CHANGE)
                sideeffect.nft{ op = "add", table = "bridge gbp_filter",
                                set = "tag_100", elem = "aa:bb:cc:dd:ee:01" }
                return { action = NOMATCH }
            end
        "#,
        );
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        crate::script::sideeffect::set_sender(tx);
        let _ = loc_rib_import("se", net("10.0.0.0/24"), &BgpAttr::default(), &peer());
        let op = rx.try_recv().expect("nft op enqueued");
        assert!(op.add);
        assert_eq!(op.table, "bridge gbp_filter");
        assert_eq!(op.set, "tag_100");
        assert_eq!(op.elem, "aa:bb:cc:dd:ee:01");
    }

    #[test]
    fn map_get_lookup() {
        // The GBP origination move: a script resolves a MAC → tag from a
        // config-seeded table via `map.get` (no blocking HTTP).
        let _g = install_one(
            "m",
            r#"
            function loc_rib_import(prefix, attributes, peer, FAIL, NOMATCH, MATCH, CHANGE)
                if map.get("sgt", "aa:bb:cc:dd:ee:01") == "100" then
                    return { action = FAIL }
                end
                return { action = NOMATCH }
            end
        "#,
        );
        let mut entries = std::collections::BTreeMap::new();
        entries.insert("aa:bb:cc:dd:ee:01".to_string(), "100".to_string());
        crate::script::map_set_namespace("sgt", entries);
        assert_eq!(
            import("m", "10.0.0.0/24", &BgpAttr::default()),
            Action::Failure
        );
        // Cleared namespace → nil → no match (and cleans up the global).
        crate::script::map_clear_namespace("sgt");
        assert_eq!(
            import("m", "10.0.0.0/24", &BgpAttr::default()),
            Action::NoMatch
        );
    }

    #[test]
    fn evpn_import_reads_mac_and_gpi() {
        // The GBP demo target: an EVPN Type-2 (MAC) route. The script
        // reads the structured `prefix.evpn.mac` (no regex) and the GPI
        // ext-community, exactly the talk's receive path.
        use bgp_packet::{EvpnMac, EvpnRoute, RouteDistinguisher};
        let _g = install_one(
            "evpn",
            r#"
            function loc_rib_import(prefix, attributes, peer, FAIL, NOMATCH, MATCH, CHANGE)
                if prefix.afi == "evpn"
                   and prefix.evpn.route_type == 2
                   and prefix.evpn.mac == "aa:bb:cc:dd:ee:01"
                   and prefix.evpn.vni == 100 then
                    for _, ec in ipairs(attributes.ext_community) do
                        if ecom.parse_gpi(ec) == 300 then
                            return { action = FAIL }
                        end
                    end
                end
                return { action = NOMATCH }
            end
        "#,
        );
        let mac = EvpnRoute::Mac(EvpnMac {
            label2: None,
            ip: None,
            id: 0,
            rd: "65000:1".parse::<RouteDistinguisher>().unwrap(),
            esi: [0; 10],
            ether_tag: 0,
            mac: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01],
            vni: 100,
        });
        let ecom = ExtCommunity::from([ExtCommunityValue {
            high_type: 0x03,
            low_type: 0x17,
            val: [0x00, 0x00, 0x00, 0x00, 0x01, 0x2c],
        }]);
        let attr = BgpAttr {
            ecom: Some(ecom),
            ..Default::default()
        };
        assert_eq!(
            loc_rib_import_evpn("evpn", &mac, &attr, &peer()).action,
            Action::Failure
        );
        // Same MAC but no GPI ext-community → no match.
        assert_eq!(
            loc_rib_import_evpn("evpn", &mac, &BgpAttr::default(), &peer()).action,
            Action::NoMatch
        );
    }

    /// A Type-2 with a whole SRv6 SID has Implicit NULL (0x30) in its label
    /// field: `prefix.evpn.vni` is the route target's VNI, as in the native
    /// `match evpn vni`.
    #[test]
    fn evpn_import_reads_the_vni_of_an_srv6_mac() {
        use bgp_packet::{
            EvpnMac, PrefixSid, PrefixSidTlv, SRV6_BEHAVIOR_END_DT2U, Srv6ServiceTlv, Srv6SidInfo,
        };
        let _g = install_one(
            "evpn_srv6",
            r#"
            function loc_rib_import(prefix, attributes, peer, FAIL, NOMATCH, MATCH, CHANGE)
                if prefix.evpn.vni == 100 then
                    return { action = FAIL }
                end
                return { action = NOMATCH }
            end
        "#,
        );
        let mac = EvpnRoute::Mac(EvpnMac {
            label2: None,
            ip: None,
            id: 0,
            rd: "65000:1".parse().unwrap(),
            esi: [0; 10],
            ether_tag: 0,
            mac: [2, 0, 0, 0, 1, 1],
            vni: 0x30,
        });
        let attr = BgpAttr {
            ecom: Some(ExtCommunity::from([ExtCommunityValue {
                high_type: 0x00,
                low_type: 0x02,
                val: [0xfd, 0xe8, 0, 0, 0, 100],
            }])),
            prefix_sid: Some(PrefixSid {
                tlvs: vec![PrefixSidTlv::Srv6L2Service(Srv6ServiceTlv {
                    reserved: 0,
                    sids: vec![Srv6SidInfo {
                        reserved1: 0,
                        sid: "fcbb:bbbb:1:41::".parse().unwrap(),
                        flags: 0,
                        behavior: SRV6_BEHAVIOR_END_DT2U,
                        reserved2: 0,
                        structure: None,
                        unknown_sub_sub_tlvs: Vec::new(),
                        ignored: false,
                    }],
                    unknown_sub_tlvs: Vec::new(),
                })],
            }),
            ..Default::default()
        };
        assert_eq!(
            loc_rib_import_evpn("evpn_srv6", &mac, &attr, &peer()).action,
            Action::Failure
        );
    }

    #[test]
    fn evpn_withdraw_sees_stored_attrs() {
        // The GBP teardown move: on EVPN withdraw the script recovers the
        // MAC (prefix.evpn.mac) and the GPI tag from the *stored* attrs of
        // the path leaving the Loc-RIB. The script `error()`s on tag 300,
        // which the test surfaces as Err.
        use bgp_packet::{EvpnMac, EvpnRoute, RouteDistinguisher};
        let _g = install_one(
            "evpnw",
            r#"
            function loc_rib_withdraw(prefix, attributes, peer, FAIL, NOMATCH, MATCH, CHANGE)
                if prefix.evpn.mac == "aa:bb:cc:dd:ee:01" then
                    for _, ec in ipairs(attributes.ext_community) do
                        if ecom.parse_gpi(ec) == 300 then
                            error("teardown mac 300")
                        end
                    end
                end
            end
        "#,
        );
        let mac = EvpnRoute::Mac(EvpnMac {
            label2: None,
            ip: None,
            id: 0,
            rd: "65000:1".parse::<RouteDistinguisher>().unwrap(),
            esi: [0; 10],
            ether_tag: 0,
            mac: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01],
            vni: 100,
        });
        let ecom = ExtCommunity::from([ExtCommunityValue {
            high_type: 0x03,
            low_type: 0x17,
            val: [0x00, 0x00, 0x00, 0x00, 0x01, 0x2c],
        }]);
        let attr = BgpAttr {
            ecom: Some(ecom),
            ..Default::default()
        };
        assert!(run_withdraw_evpn_test("evpnw", &mac, &attr, &peer()).is_err());
        // No GPI ext-community on the removed path → no-op.
        assert!(run_withdraw_evpn_test("evpnw", &mac, &BgpAttr::default(), &peer()).is_ok());
    }

    #[test]
    fn adj_rib_out_appends_gpi() {
        // The GBP origination move (advertise side): the egress hook adds
        // a GPI ext-community to the outbound attributes. Model B gives it
        // the full `peer` table.
        let _g = install_one(
            "eg",
            r#"
            function adj_rib_out(prefix, attributes, peer, FAIL, NOMATCH, MATCH, CHANGE)
                if peer.remote_as == 65001 then
                    table.insert(attributes.ext_community, ecom.gpi(300))
                    return { action = CHANGE, attributes = attributes }
                end
                return { action = NOMATCH }
            end
        "#,
        );
        let out = adj_rib_out("eg", net("10.0.0.0/24"), &BgpAttr::default(), &peer());
        assert_eq!(out.action, Action::MatchAndChange);
        let ecom = out
            .attr
            .expect("attributes present")
            .ecom
            .expect("ext-community installed");
        let gpi = ecom
            .0
            .iter()
            .find(|v| v.high_type == 0x03 && v.low_type == 0x17)
            .expect("GPI ext-community present");
        assert_eq!(u16::from_be_bytes([gpi.val[4], gpi.val[5]]), 300);
    }

    #[test]
    fn adj_rib_out_evpn_appends_gpi() {
        use bgp_packet::{EvpnMac, EvpnRoute, RouteDistinguisher};
        let _g = install_one(
            "ege",
            r#"
            function adj_rib_out(prefix, attributes, peer, FAIL, NOMATCH, MATCH, CHANGE)
                if prefix.evpn and prefix.evpn.mac == "aa:bb:cc:dd:ee:01" then
                    table.insert(attributes.ext_community, ecom.gpi(300))
                    return { action = CHANGE, attributes = attributes }
                end
                return { action = NOMATCH }
            end
        "#,
        );
        let mac = EvpnRoute::Mac(EvpnMac {
            label2: None,
            ip: None,
            id: 0,
            rd: "65000:1".parse::<RouteDistinguisher>().unwrap(),
            esi: [0; 10],
            ether_tag: 0,
            mac: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01],
            vni: 100,
        });
        let out = adj_rib_out_evpn("ege", &mac, &BgpAttr::default(), &peer());
        assert_eq!(out.action, Action::MatchAndChange);
        assert!(
            out.attr
                .unwrap()
                .ecom
                .unwrap()
                .0
                .iter()
                .any(|v| v.high_type == 0x03 && v.low_type == 0x17)
        );
    }

    #[test]
    fn shipped_gbp_example_loads_and_runs() {
        // The example script packaged at /usr/share/zebra-rs/lua/gbp-example.lua
        // must stay valid: `include_str!` pins the path at compile time,
        // and exercising the egress path (map.get → ecom.gpi →
        // MATCH_AND_CHANGE) proves it actually loaded and ran (a syntax
        // error would fail-safe to a *loaded-script-missing* NoMatch, so
        // we assert the positive transform).
        use bgp_packet::{EvpnMac, EvpnRoute, RouteDistinguisher};
        const EXAMPLE: &str = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../etc/zebra-rs/lua/gbp-example.lua"
        ));
        let _g = install_one("gbp_example", EXAMPLE);

        let mac = EvpnRoute::Mac(EvpnMac {
            label2: None,
            ip: None,
            id: 0,
            rd: "65000:1".parse::<RouteDistinguisher>().unwrap(),
            esi: [0; 10],
            ether_tag: 0,
            mac: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01],
            vni: 100,
        });
        let mut sgt = std::collections::BTreeMap::new();
        sgt.insert("aa:bb:cc:dd:ee:01".to_string(), "300".to_string());
        crate::script::map_set_namespace("sgt", sgt);

        // Egress: stamps the GPI ext-community looked up MAC → tag.
        let out = adj_rib_out_evpn("gbp_example", &mac, &BgpAttr::default(), &peer());
        assert_eq!(out.action, Action::MatchAndChange);
        let ecom = out.attr.unwrap().ecom.unwrap();
        assert!(
            ecom.0
                .iter()
                .any(|v| v.high_type == 0x03 && v.low_type == 0x17)
        );

        // Import + withdraw run on the stamped route without error.
        let stamped = BgpAttr {
            ecom: Some(ecom),
            ..Default::default()
        };
        assert_eq!(
            loc_rib_import_evpn("gbp_example", &mac, &stamped, &peer()).action,
            Action::NoMatch
        );
        assert!(run_withdraw_evpn_test("gbp_example", &mac, &stamped, &peer()).is_ok());

        crate::script::map_clear_namespace("sgt");
    }

    #[test]
    fn packaged_lua_scripts_load() {
        // The other example scripts shipped to /usr/share/zebra-rs/lua must stay
        // valid (they are packaged): `include_str!` pins each path at
        // compile time, and the positive transforms below prove each one
        // actually loaded and ran.
        use bgp_packet::{EvpnMac, EvpnRoute, RouteDistinguisher};
        const METRIC: &str = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../etc/zebra-rs/lua/metric.lua"
        ));
        const EXPORT: &str = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../etc/zebra-rs/lua/gbp-export.lua"
        ));
        const IMPORT: &str = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../etc/zebra-rs/lua/gbp-import.lua"
        ));

        // metric.lua — non-matching prefix bumps MED by 7 (proves it loaded).
        {
            let _g = install_one("metric_port", METRIC);
            let out = loc_rib_import(
                "metric_port",
                net("10.0.0.0/24"),
                &BgpAttr::default(),
                &peer(),
            );
            assert_eq!(out.action, Action::MatchAndChange);
            assert_eq!(out.attr.unwrap().med.map(|m| m.med), Some(7));
            assert_eq!(
                import("metric_port", "172.16.10.4/24", &BgpAttr::default()),
                Action::NoMatch
            );
        }

        let mac = EvpnRoute::Mac(EvpnMac {
            label2: None,
            ip: None,
            id: 0,
            rd: "65000:1".parse::<RouteDistinguisher>().unwrap(),
            esi: [0; 10],
            ether_tag: 0,
            mac: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01],
            vni: 100,
        });

        // gbp-export.lua — map.get → ecom.gpi → MATCH_AND_CHANGE (proves it loaded).
        {
            let _g = install_one("gbp_export", EXPORT);
            let mut sgt = BTreeMap::new();
            sgt.insert("aa:bb:cc:dd:ee:01".to_string(), "100".to_string());
            crate::script::map_set_namespace("sgt", sgt);
            let out = adj_rib_out_evpn("gbp_export", &mac, &BgpAttr::default(), &peer());
            assert_eq!(out.action, Action::MatchAndChange);
            assert!(
                out.attr
                    .unwrap()
                    .ecom
                    .unwrap()
                    .0
                    .iter()
                    .any(|v| v.high_type == 0x03 && v.low_type == 0x17)
            );
            crate::script::map_clear_namespace("sgt");
        }

        // gbp-import.lua — loads + import/withdraw run without error.
        {
            let _g = install_one("gbp_import", IMPORT);
            assert_eq!(
                loc_rib_import_evpn("gbp_import", &mac, &BgpAttr::default(), &peer()).action,
                Action::NoMatch
            );
            assert!(
                run_withdraw_evpn_test("gbp_import", &mac, &BgpAttr::default(), &peer()).is_ok()
            );
        }
    }
}
