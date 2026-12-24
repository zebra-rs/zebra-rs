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
    let hostname = &path(&doc["root"], &["system", "hostname"])["type"];
    assert_eq!(hostname["kind"], "string");
    assert!(hostname["pattern"].is_string(), "{hostname}");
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

/// A typedef the daemon has a matcher of its own for is exported as that
/// type, in a union too, and without the pattern it is not matched by.
#[test]
fn a_type_is_the_one_a_value_is_matched_as() {
    fn walk(t: &Value, seen: &mut std::collections::BTreeMap<String, usize>) {
        let kind = t["kind"].as_str().unwrap();
        let expected = match t["typedef"].as_str() {
            Some("inet:ipv4-address") => "ipv4-address",
            Some("inet:ipv4-prefix") => "ipv4-prefix",
            Some("inet:ipv6-address") => "ipv6-address",
            Some("inet:ipv6-prefix") => "ipv6-prefix",
            Some("yang:mac-address") => "mac-address",
            Some("isis:net") => "nsap-address",
            _ => "",
        };
        if !expected.is_empty() {
            assert_eq!(kind, expected, "{t}");
            assert!(t.get("pattern").is_none(), "{t}");
            *seen.entry(kind.to_string()).or_default() += 1;
        }
        for member in t["union"].as_array().into_iter().flatten() {
            walk(member, seen);
        }
    }
    fn nodes(node: &Value, seen: &mut std::collections::BTreeMap<String, usize>) {
        if let Some(t) = node.get("type") {
            walk(t, seen);
        }
        for c in node["children"].as_array().into_iter().flatten() {
            nodes(c, seen);
        }
    }
    let doc = schema();
    let mut seen = Default::default();
    nodes(&doc["root"], &mut seen);
    assert_eq!(seen.len(), 6, "{seen:?}");
    let router_id = &path(&doc["root"], &["system", "router-id"])["type"];
    assert_eq!(router_id["kind"], "ipv4-address");
    // A list key that is a union of the two families.
    let address = path(&doc["root"], &["interface", "ipv4", "address", "address"]);
    assert_eq!(address["type"]["kind"], "union");
    assert_eq!(address["type"]["union"][0]["kind"], "ipv4-prefix");
}

/// The limits of a list are exported as the module states them, and only
/// where it does.
#[test]
fn a_list_has_its_limits() {
    let doc = schema();
    let neighbor = path(&doc["root"], &["router", "bgp", "neighbor"]);
    let local_as = child(neighbor, "local-as");
    assert_eq!(local_as["max_elements"], 1, "{local_as}");
    assert!(local_as.get("min_elements").is_none());
    assert!(neighbor.get("max_elements").is_none());
}
