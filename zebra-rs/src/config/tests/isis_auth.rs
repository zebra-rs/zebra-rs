//! The authentication of IS-IS in the schema: the default instance and the
//! one of a VRF take the same settings.

use libyang::to_entry;

use crate::config::ExecCode;
use crate::config::parse::{State, parse};

use super::YangStore;

#[test]
fn a_vrf_takes_the_authentication_of_the_default_instance() {
    let mut yang = YangStore::new();
    yang.add_path(concat!(env!("CARGO_MANIFEST_DIR"), "/yang"));
    yang.read_with_resolve("configure")
        .unwrap_or_else(|e| panic!("configure failed to load: {e:#}"));
    yang.identity_resolve();
    let module = yang.find_module("configure").unwrap();
    let entry = to_entry(&yang, module);
    let code = |cmd: &str| parse(cmd, entry.clone(), None, State::new()).0;

    for instance in ["router isis", "router isis vrf RED"] {
        for scope in [
            "area-password",
            "domain-password",
            "interface eth0 hello-authentication",
        ] {
            for leaf in [
                "",
                " password SECRET",
                " key-chain KC",
                " auth-type hmac-sha-256",
                " key-id 7",
                " send-only true",
            ] {
                let cmd = format!("set {instance} {scope}{leaf}");
                assert_eq!(code(&cmd), ExecCode::Success, "{cmd}");
            }
            let cmd = format!("set {instance} {scope} auth-type sha-3");
            assert_ne!(code(&cmd), ExecCode::Success, "{cmd}");
        }
    }
}
