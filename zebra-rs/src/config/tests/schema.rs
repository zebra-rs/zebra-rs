use super::*;
use crate::config::manager::test_support;
use serde_json::Value;

fn schema() -> Value {
    let cm = test_support::manager(
        std::path::Path::new("/dev/null"),
        Vec::new(),
        Default::default(),
    );
    let set = cm.set_entry().expect("set tree");
    schema_json(&set, &[])
}

fn child<'a>(node: &'a Value, name: &str) -> &'a Value {
    node["children"]
        .as_array()
        .unwrap_or_else(|| panic!("{} has no children", node["name"]))
        .iter()
        .find(|c| c["name"] == name)
        .unwrap_or_else(|| panic!("{} has no child {name}", node["name"]))
}

fn path<'a>(root: &'a Value, names: &[&str]) -> &'a Value {
    names.iter().fold(root, |node, name| child(node, name))
}

#[test]
fn document_header() {
    let doc = schema();
    assert_eq!(doc["format"], SCHEMA_FORMAT);
    assert_eq!(doc["zebra_rs_version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(doc["root"]["kind"], "container");
    for top in ["interface", "router", "system", "bridge", "vxlan"] {
        child(&doc["root"], top);
    }
}

#[test]
fn isis_interface_is_a_keyed_list() {
    let doc = schema();
    let interface = path(&doc["root"], &["router", "isis", "interface"]);
    assert_eq!(interface["kind"], "list");
    assert_eq!(interface["keys"], serde_json::json!(["if-name"]));
    let metric = child(interface, "metric");
    assert_eq!(metric["kind"], "leaf");
    assert!(
        metric["type"]["kind"].as_str().unwrap().starts_with("uint"),
        "{metric}"
    );
    let enabled = path(interface, &["ipv4", "enabled"]);
    assert_eq!(enabled["type"]["kind"], "boolean");
}

#[test]
fn types_carry_their_constraints() {
    let doc = schema();
    let isis = path(&doc["root"], &["router", "isis"]);
    let net = &child(isis, "net")["type"];
    assert_eq!(net["kind"], "string");
    assert!(net["pattern"].is_string(), "{net}");
    let is_type = &child(isis, "is-type")["type"];
    assert_eq!(is_type["kind"], "enumeration");
    assert!(
        is_type["enums"]
            .as_array()
            .unwrap()
            .contains(&serde_json::json!("level-2-only"))
    );
    // A list keyed by its only leaf: a document may give it as a
    // scalar (`address: 10.0.0.1/32`) or a sequence of them.
    let address = path(&doc["root"], &["interface", "ipv4", "address"]);
    assert_eq!(address["kind"], "list", "{address}");
    assert_eq!(address["keys"], serde_json::json!(["address"]));
    let member = &child(address, "address")["type"];
    assert_eq!(member["kind"], "union", "{member}");
}

#[test]
fn presence_containers_are_marked() {
    let doc = schema();
    let mpls = path(&doc["root"], &["router", "isis", "segment-routing", "mpls"]);
    assert_eq!(mpls["kind"], "presence-container", "{mpls}");
}
