//! The configuration schema as JSON: `zebra-rs --dump-schema`.
//!
//! The `set` subtree of configure mode is what a config document is
//! walked against (`json::spanned_to_list`), resolved by the same
//! `libyang` store the daemon uses, so features, augments, groupings
//! and choices come out exactly as the daemon takes them. Tools that
//! generate or check config documents outside the daemon (a Go library
//! of typed structs, an editor's completion) build on this rather than
//! on the `.yang` files, which no other YANG parser reads the way this
//! one does.
//!
//! The document is `{"format", "zebra_rs_version", "features", "root"}`.
//! `root` is a node; a node is:
//!
//! * `name`: the key it has in a YAML or JSON document.
//! * `kind`: `container`, `presence-container`, `list`, `leaf`,
//!   `leaf-list` or `empty-leaf`.
//! * `children` (containers and lists): its nodes, in schema order.
//! * `keys` (lists): the key leaves, in the order the list names them.
//! * `mandatory`, `min_elements`, `max_elements`, `ordered_by_user`.
//! * `choice` / `case`: set when a `case` of a `choice` introduced it;
//!   nodes of two cases of one choice exclude each other.
//! * `help`: the `ext:help` text; `extensions`: every extension.
//! * `type` (leaves and leaf-lists): see [`type_json`].

use std::rc::Rc;

use libyang::{Entry, RangeNode, RangeVal, TypeNode, YangType};
use serde_json::{Map, Value, json};

use super::parse::ytype_from_typedef;

/// Version of the document layout, raised when a field changes meaning
/// or is taken away (adding one does not).
pub const SCHEMA_FORMAT: u32 = 1;

/// The schema document for the `set` subtree `set`.
pub fn schema_json(set: &Rc<Entry>, features: &[String]) -> Value {
    let mut root = node_json(set);
    if let Value::Object(map) = &mut root {
        map.insert("name".to_string(), json!(""));
    }
    json!({
        "format": SCHEMA_FORMAT,
        "zebra_rs_version": env!("CARGO_PKG_VERSION"),
        "features": features,
        "root": root,
    })
}

fn kind(e: &Entry) -> &'static str {
    if e.is_list() {
        "list"
    } else if e.is_container() {
        if e.presence {
            "presence-container"
        } else {
            "container"
        }
    } else if e.is_leaflist() {
        "leaf-list"
    } else if e.is_empty_leaf() {
        "empty-leaf"
    } else {
        "leaf"
    }
}

/// One schema node. Choice and action entries carry nothing a document
/// can hold (a choice's cases are flattened into its parent), so the
/// caller leaves them out.
pub fn node_json(e: &Rc<Entry>) -> Value {
    let mut m = Map::new();
    m.insert("name".to_string(), json!(e.name));
    m.insert("kind".to_string(), json!(kind(e)));
    if !e.key.is_empty() {
        m.insert("keys".to_string(), json!(e.key));
    }
    if e.mandatory {
        m.insert("mandatory".to_string(), json!(true));
    }
    if let Some(attr) = &e.list_attr {
        if attr.min_elements > 0 {
            m.insert("min_elements".to_string(), json!(attr.min_elements));
        }
        if attr.max_elements > 0 && attr.max_elements != u64::MAX {
            m.insert("max_elements".to_string(), json!(attr.max_elements));
        }
        if attr.ordered_by_user {
            m.insert("ordered_by_user".to_string(), json!(true));
        }
    }
    if let Some(choice) = e.choice.borrow().as_ref() {
        m.insert("choice".to_string(), json!(choice));
    }
    if let Some(case) = e.case.borrow().as_ref() {
        m.insert("case".to_string(), json!(case));
    }
    if let Some(help) = e.extension.get("ext:help") {
        m.insert("help".to_string(), json!(help));
    }
    if !e.extension.is_empty() {
        // Sorted, so the document is the same from run to run.
        let mut ext: Vec<_> = e.extension.iter().collect();
        ext.sort();
        let ext: Map<String, Value> = ext
            .into_iter()
            .map(|(k, v)| (k.clone(), json!(v)))
            .collect();
        m.insert("extensions".to_string(), Value::Object(ext));
    }
    if e.is_leaf_entry()
        && let Some(t) = &e.type_node
    {
        m.insert("type".to_string(), type_json(t));
    }
    if e.is_directory_entry() {
        let children: Vec<Value> = e
            .dir
            .borrow()
            .iter()
            .filter(|c| !c.is_choice() && !c.is_action())
            .map(node_json)
            .collect();
        m.insert("children".to_string(), Value::Array(children));
    }
    Value::Object(m)
}

/// The type name a document consumer switches on.
pub fn type_name(t: YangType) -> &'static str {
    match t {
        YangType::Binary => "binary",
        YangType::Bits => "bits",
        YangType::Boolean => "boolean",
        YangType::Decimal64 => "decimal64",
        YangType::Empty => "empty",
        YangType::Enumeration => "enumeration",
        YangType::Int8 => "int8",
        YangType::Int16 => "int16",
        YangType::Int32 => "int32",
        YangType::Int64 => "int64",
        YangType::String => "string",
        YangType::Uint8 => "uint8",
        YangType::Uint16 => "uint16",
        YangType::Uint32 => "uint32",
        YangType::Uint64 => "uint64",
        YangType::Union => "union",
        YangType::Leafref => "leafref",
        YangType::Identityref => "identityref",
        YangType::Path => "path",
        YangType::Ipv4Addr => "ipv4-address",
        YangType::Ipv4Prefix => "ipv4-prefix",
        YangType::Ipv6Addr => "ipv6-address",
        YangType::Ipv6Prefix => "ipv6-prefix",
        YangType::MacAddr => "mac-address",
        YangType::NsapAddr => "nsap-address",
    }
}

/// A leaf's type: `kind` (see [`type_name`]), and as the type has them
/// `typedef`, `pattern`, `length` and `range` (each a list of
/// `{"min", "max"}` intervals whose bounds are numbers, or the strings
/// `"min"` / `"max"`), `enums`, `union` (member types), `path` (a
/// leafref's) and `base` (an identityref's).
///
/// `kind` is what the daemon matches a value as, which for the typedefs
/// of an address, a prefix, a MAC address and a NET is a type of its own
/// and not the `string` they are derived from. Their `pattern` is left
/// out: the daemon does not match it, and it does not say the same
/// (`inet:ipv4-address` has one that takes a zone, `10.0.0.1%eth0`).
pub fn type_json(t: &TypeNode) -> Value {
    let matched_as = ytype_from_typedef(&t.typedef);
    let mut m = Map::new();
    m.insert(
        "kind".to_string(),
        json!(type_name(matched_as.unwrap_or(t.kind))),
    );
    if let Some(typedef) = &t.typedef {
        m.insert("typedef".to_string(), json!(typedef));
    }
    if let Some(pattern) = &t.pattern
        && matched_as.is_none()
    {
        m.insert("pattern".to_string(), json!(pattern));
    }
    if let Some(length) = &t.length {
        m.insert("length".to_string(), range_json(length));
    }
    if let Some(range) = &t.range {
        m.insert("range".to_string(), range_json(range));
    }
    if !t.enum_stmt.is_empty() {
        let enums: Vec<&str> = t.enum_stmt.iter().map(|e| e.name.as_str()).collect();
        m.insert("enums".to_string(), json!(enums));
    }
    if !t.union.is_empty() {
        let union: Vec<Value> = t.union.iter().map(type_json).collect();
        m.insert("union".to_string(), Value::Array(union));
    }
    if let Some(path) = &t.path {
        m.insert("path".to_string(), json!(path));
    }
    if let Some(base) = &t.base {
        m.insert("base".to_string(), json!(base));
    }
    Value::Object(m)
}

fn range_json(r: &RangeNode) -> Value {
    fn bound<T: Into<Value> + Clone>(v: &RangeVal<T>) -> Value {
        match v {
            RangeVal::Min => json!("min"),
            RangeVal::Max => json!("max"),
            RangeVal::Val(v) => v.clone().into(),
        }
    }
    fn intervals<T: Into<Value> + Clone>(ranges: &[libyang::Range<T>]) -> Value {
        Value::Array(
            ranges
                .iter()
                .map(|r| {
                    let min = bound(&r.start);
                    let max = r.end.as_ref().map_or_else(|| min.clone(), bound);
                    json!({ "min": min, "max": max })
                })
                .collect(),
        )
    }
    match r {
        RangeNode::I8(r) => intervals(r),
        RangeNode::I16(r) => intervals(r),
        RangeNode::I32(r) => intervals(r),
        RangeNode::I64(r) => intervals(r),
        RangeNode::U8(r) => intervals(r),
        RangeNode::U16(r) => intervals(r),
        RangeNode::U32(r) => intervals(r),
        RangeNode::U64(r) => intervals(r),
    }
}

#[cfg(test)]
#[path = "tests/schema.rs"]
mod schema_tests;
