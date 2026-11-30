use bgp_packet::{Afi, AfiSafi, Safi};

use super::Completion;
use super::parse::match_keyword;
use super::parse::{Match, MatchType};
use super::vty::{CommandPath, YangMatch};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use std::cell::RefCell;
use std::collections::{HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::rc::{Rc, Weak};

const INDENT_LEVEL: usize = 2;

/// Format a value for JSON output, preserving boolean and numeric types.
///
/// A number is what JSON calls one (RFC 8259 §6), and is written as it
/// is. Asking Rust's parsers instead took `007`, `+5`, `.5`, `nan` and
/// `inf` for numbers too, none of which a JSON reader takes: one such
/// value made the whole document unreadable. Anything else is a string,
/// with what a string has to escape escaped: a value is free text where
/// its leaf is (a description, a banner).
///
/// With `--feature sonic`, whose tables hold such values. Without it a
/// value is written as it was (`format_json_value_classic`).
fn format_json_value(value: &str) -> String {
    if !super::sonic::enabled() {
        return format_json_value_classic(value);
    }
    if value == "true" || value == "false" {
        return value.to_string();
    }
    if is_json_number(value) {
        return value.to_string();
    }
    serde_json::Value::String(value.to_string()).to_string()
}

/// A value for JSON output as it was written before `--feature sonic`:
/// a number where Rust's parsers take it for one, and a string as it is.
fn format_json_value_classic(value: &str) -> String {
    // Check if it's a boolean
    if value == "true" || value == "false" {
        return value.to_string();
    }

    // Check if it's an integer (positive or negative)
    if value.parse::<i64>().is_ok() {
        return value.to_string();
    }

    // Check if it's a floating point number
    if value.parse::<f64>().is_ok() {
        return value.to_string();
    }

    // Default case: treat as string and add quotes
    format!("\"{}\"", value)
}

/// Whether `text` is a JSON number: `-`, an integer with no leading
/// zero, a fraction, an exponent.
fn is_json_number(text: &str) -> bool {
    fn digits(text: &str) -> usize {
        text.bytes().take_while(u8::is_ascii_digit).count()
    }
    let rest = text.strip_prefix('-').unwrap_or(text);
    let int = digits(rest);
    if int == 0 || (int > 1 && rest.starts_with('0')) {
        return false;
    }
    let mut rest = &rest[int..];
    if let Some(fraction) = rest.strip_prefix('.') {
        let len = digits(fraction);
        if len == 0 {
            return false;
        }
        rest = &fraction[len..];
    }
    if let Some(exponent) = rest.strip_prefix(['e', 'E']) {
        let exponent = exponent.strip_prefix(['+', '-']).unwrap_or(exponent);
        let len = digits(exponent);
        if len == 0 {
            return false;
        }
        rest = &exponent[len..];
    }
    rest.is_empty()
}

#[derive(Clone, Debug)]
pub struct Args(pub VecDeque<String>);

macro_rules! arg_parse_type {
    ($self:expr, $typ:ty) => {
        let item = $self.0.pop_front()?;
        match item.parse::<$typ>() {
            Ok(arg) => {
                return Some(arg);
            }
            Err(_) => {
                $self.0.push_front(item);
                return None;
            }
        }
    };
}

impl Args {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn string(&mut self) -> Option<String> {
        self.0.pop_front()
    }

    /// Peek the next argument without consuming it. Used where a
    /// list-key position accepts a keyword (e.g. static `nexthop
    /// blackhole`) alongside a typed value.
    pub fn peek_str(&self) -> Option<&str> {
        self.0.front().map(|s| s.as_str())
    }

    pub fn u8(&mut self) -> Option<u8> {
        arg_parse_type!(self, u8);
    }

    pub fn u16(&mut self) -> Option<u16> {
        arg_parse_type!(self, u16);
    }

    pub fn u32(&mut self) -> Option<u32> {
        arg_parse_type!(self, u32);
    }

    pub fn u64(&mut self) -> Option<u64> {
        arg_parse_type!(self, u64);
    }

    pub fn v4addr(&mut self) -> Option<Ipv4Addr> {
        arg_parse_type!(self, Ipv4Addr);
    }

    pub fn v4net(&mut self) -> Option<Ipv4Net> {
        arg_parse_type!(self, Ipv4Net);
    }

    pub fn v6addr(&mut self) -> Option<Ipv6Addr> {
        arg_parse_type!(self, Ipv6Addr);
    }

    pub fn v6net(&mut self) -> Option<Ipv6Net> {
        arg_parse_type!(self, Ipv6Net);
    }

    /// Parse an `inet:ip-prefix` (IPv4 or IPv6) into an `IpNet`. Tries
    /// IPv4 first, then IPv6 — mirroring [`Self::addr`].
    pub fn ipnet(&mut self) -> Option<ipnet::IpNet> {
        let item = self.0.front()?;
        if let Ok(net) = item.parse::<Ipv4Net>() {
            self.0.pop_front();
            return Some(ipnet::IpNet::V4(net));
        }
        if let Ok(net) = item.parse::<Ipv6Net>() {
            self.0.pop_front();
            return Some(ipnet::IpNet::V6(net));
        }
        None
    }

    pub fn addr(&mut self) -> Option<IpAddr> {
        let item = self.0.front()?;
        if let Ok(addr) = item.parse::<Ipv4Addr>() {
            self.0.pop_front();
            return Some(IpAddr::V4(addr));
        }
        if let Ok(addr) = item.parse::<Ipv6Addr>() {
            self.0.pop_front();
            return Some(IpAddr::V6(addr));
        }
        None
    }

    pub fn net(&mut self) -> Option<IpNet> {
        let item = self.0.front()?;
        if let Ok(net) = item.parse::<Ipv4Net>() {
            self.0.pop_front();
            return Some(IpNet::V4(net));
        }
        if let Ok(net) = item.parse::<Ipv6Net>() {
            self.0.pop_front();
            return Some(IpNet::V6(net));
        }
        None
    }

    pub fn boolean(&mut self) -> Option<bool> {
        arg_parse_type!(self, bool);
    }

    pub fn afi_safi(&mut self) -> Option<AfiSafi> {
        let item = self.0.pop_front()?;
        match item.as_str() {
            "ipv4" => Some(AfiSafi::new(Afi::Ip, Safi::Unicast)),
            "ipv6" => Some(AfiSafi::new(Afi::Ip6, Safi::Unicast)),
            "label-v4" => Some(AfiSafi::new(Afi::Ip, Safi::MplsLabel)),
            "label-v6" => Some(AfiSafi::new(Afi::Ip6, Safi::MplsLabel)),
            "vpnv4" => Some(AfiSafi::new(Afi::Ip, Safi::MplsVpn)),
            "vpnv6" => Some(AfiSafi::new(Afi::Ip6, Safi::MplsVpn)),
            "evpn" => Some(AfiSafi::new(Afi::L2vpn, Safi::Evpn)),
            "rtcv4" => Some(AfiSafi::new(Afi::Ip, Safi::Rtc)),
            "rtcv6" => Some(AfiSafi::new(Afi::Ip6, Safi::Rtc)),
            "flowspec-ipv4" => Some(AfiSafi::new(Afi::Ip, Safi::Flowspec)),
            "flowspec-ipv6" => Some(AfiSafi::new(Afi::Ip6, Safi::Flowspec)),
            "sr-policy-v4" => Some(AfiSafi::new(Afi::Ip, Safi::SrTePolicy)),
            "sr-policy-v6" => Some(AfiSafi::new(Afi::Ip6, Safi::SrTePolicy)),
            "link-state" => Some(AfiSafi::new(Afi::LinkState, Safi::LinkState)),
            // MUP (draft-ietf-bess-mup-safi) is one config name that enables both the
            // IPv4 and IPv6 MUP families; (Ip, Mup) is the canonical
            // tuple returned here and `mp_family_expand` fans it out to
            // both AFIs at the `enabled` handlers.
            "mup" => Some(AfiSafi::new(Afi::Ip, Safi::Mup)),
            _ => None,
        }
    }
}

#[derive(Default, Debug)]
pub struct Config {
    pub name: String,
    pub prefix: String,
    pub value: RefCell<String>,
    pub list: RefCell<Vec<String>>,
    pub configs: RefCell<Vec<Rc<Config>>>,
    pub keys: RefCell<Vec<Rc<Config>>>,
    pub presence: bool,
    /// The node this one is under; dangling on a root. Not owned: a tree
    /// is owned from its root down, through `configs` and `keys`. Owned
    /// both ways, a tree the store replaced (every commit and discard
    /// replaces one) kept itself alive and was never freed.
    pub parent: Weak<Config>,
    pub mandatory: Vec<String>,
    pub sort_priority: RefCell<i32>,
    /// `ext:non-empty` requirement text (empty = unset). When set on a
    /// list node, every key entry must carry at least one child; a bare
    /// `... <key>` fails `validate` with this string as the hint.
    pub non_empty: String,
    /// On a list node, YANG `ordered-by user`: `keys` stay in the order
    /// the entries were set, which is then the order every rendering and
    /// the commit replay follow. Unset, they are sorted by key.
    pub ordered_by_user: bool,
}

impl Config {
    pub fn new(name: String, parent: Option<Rc<Config>>) -> Self {
        Config {
            name,
            parent: under(parent.as_ref()),
            ..Default::default()
        }
    }

    pub fn has_dir(&self) -> bool {
        !self.configs.borrow().is_empty() || !self.keys.borrow().is_empty()
    }

    /// Whether `other` is this tree node for node: every name, value,
    /// leaf-list member, list entry and child, in the same order.
    ///
    /// That is everything [`Self::list`] reads, so two trees this calls
    /// the same render the same lines. It is a way to know that without
    /// rendering either, for the usual case of a tree and its own copy.
    /// It is not a second definition: two trees it tells apart may still
    /// render alike, and whoever needs to know renders them.
    pub fn same_as(&self, other: &Config) -> bool {
        fn all_same(ours: &[Rc<Config>], theirs: &[Rc<Config>]) -> bool {
            ours.len() == theirs.len() && ours.iter().zip(theirs).all(|(a, b)| a.same_as(b))
        }
        self.name == other.name
            && self.prefix == other.prefix
            && self.presence == other.presence
            && *self.value.borrow() == *other.value.borrow()
            && *self.list.borrow() == *other.list.borrow()
            && all_same(&self.keys.borrow(), &other.keys.borrow())
            && all_same(&self.configs.borrow(), &other.configs.borrow())
    }

    pub fn lookup(&self, name: &String) -> Option<Rc<Config>> {
        for config in self.configs.borrow().iter() {
            if config.name == *name {
                return Some(config.clone());
            }
        }
        None
    }

    pub fn lookup_key(&self, name: &String) -> Option<Rc<Config>> {
        for key in self.keys.borrow().iter() {
            if key.name == *name {
                return Some(key.clone());
            }
        }
        None
    }

    pub fn prefix_write(&self, out: &mut String) {
        if self.prefix.is_empty() {
            return;
        }

        if let Some(parent) = self.parent.upgrade() {
            if !parent.prefix.is_empty() {
                parent.prefix_write(out);
            }
            out.push_str(&format!("{} ", parent.name));
        }
    }

    pub fn display_entry(&self) -> bool {
        self.keys.borrow().is_empty()
    }

    pub fn quote(&self) -> bool {
        // if c.Entry.Type.Kind == yang.Ystring {
        //     if len(c.Entry.Type.Pattern) == 0 {
        //         return true
        //     }
        // }
        false
    }

    pub fn write(&self, depth: usize, out: &mut String) {
        let configs = self.configs.borrow();
        let brace = !configs.is_empty();

        if self.display_entry() {
            if depth != 0 {
                out.push_str(&" ".repeat(depth * INDENT_LEVEL));
            }
            self.prefix_write(out);

            out.push_str(&self.name.to_string());

            if !self.value.borrow().is_empty() {
                if self.quote() {
                    out.push_str(&format!(" \"{}\"", self.value.borrow()));
                } else {
                    out.push_str(&format!(" {}", self.value.borrow()));
                }
            }

            // A member that begins with `#` would be read back as a
            // comment where a statement begins, which is where the block
            // below puts it. Such a leaf-list is written one statement
            // to a member, each after the name: the same lines to the
            // loader, in the same order.
            //
            // With `--feature sonic` only: without it the block format
            // is read and written as it was.
            let hash =
                super::sonic::enabled() && self.list.borrow().iter().any(|v| v.starts_with('#'));
            if hash && !brace {
                let indent = " ".repeat(depth * INDENT_LEVEL);
                for (at, value) in self.list.borrow().iter().enumerate() {
                    if at != 0 {
                        out.push_str(&indent);
                        self.prefix_write(out);
                        out.push_str(&self.name);
                    }
                    out.push_str(&format!(" {value};\n"));
                }
            } else if !self.list.borrow().is_empty() {
                out.push_str(" {\n");
                for value in self.list.borrow().iter() {
                    out.push_str(&" ".repeat((depth + 1) * INDENT_LEVEL));
                    if self.quote() {
                        out.push_str(&format!("\"{}\";\n", value));
                    } else {
                        out.push_str(&format!("{};\n", value));
                    }
                }
                out.push_str(&" ".repeat(depth * INDENT_LEVEL));
                out.push('}');
                if brace {
                    out.push_str(" {\n");
                } else {
                    // No trailing `;` after the closing brace: `};` made the
                    // loader emit a phantom `set` for the bare parent path
                    // (rejected at boot on every saved leaf-list). Close like
                    // every other block.
                    out.push('\n');
                }
            } else if brace {
                out.push_str(" {\n");
            } else {
                out.push_str(";\n");
            }
        }

        for key in self.keys.borrow().iter() {
            key.write(depth, out);
        }

        for config in configs.iter() {
            config.write(depth + 1, out);
        }

        if self.display_entry() && brace {
            if depth != 0 {
                out.push_str(&" ".repeat(depth * INDENT_LEVEL));
            }
            out.push_str("}\n");
        }
    }

    pub fn format(&self, out: &mut String) {
        for config in self.configs.borrow().iter() {
            config.write(0usize, out);
        }
    }

    pub fn has_prefix(&self) -> bool {
        !self.prefix.is_empty()
    }

    /// Helper method to append a comma if not the first element
    fn append_comma_if_needed(&self, pos: usize, out: &mut String) {
        if pos != 0 {
            out.push(',');
        }
    }

    /// Helper method to marshal a simple key-value pair
    fn marshal_key_value(&self, out: &mut String) {
        let value = self.value.borrow();
        if !value.is_empty() {
            out.push_str(&format!("\"{}\":{}", self.name, format_json_value(&value)));
        } else {
            let value_list = self.list.borrow();
            if !value_list.is_empty() {
                let formatted_values: Vec<String> =
                    value_list.iter().map(|x| format_json_value(x)).collect();
                out.push_str(&format!(
                    "\"{}\": [{}]",
                    self.name,
                    formatted_values.join(",")
                ));
            } else {
                out.push_str(&format!("\"{}\":", self.name));
            }
        }
    }

    /// Helper method to marshal keys (list entries)
    fn marshal_keys(&self, out: &mut String) {
        let keys = self.keys.borrow();
        for (pos, key) in keys.iter().enumerate() {
            key.json_marshal(pos, out);
        }
    }

    /// Helper method to marshal the entries of a list node. An entry is
    /// one object with all its keys, also where the list has several
    /// (RFC 7951 §5.4): the nodes of the keys before the last are not
    /// objects of their own.
    fn marshal_entries(&self, out: &mut String) {
        for (pos, (keys, entry)) in self.entries().iter().enumerate() {
            self.append_comma_if_needed(pos, out);
            out.push('{');
            let keys: Vec<String> = keys
                .iter()
                .map(|(leaf, value)| format!("\"{leaf}\":{}", format_json_value(value)))
                .collect();
            out.push_str(&keys.join(","));
            entry.marshal_configs(out);
            if entry.configs.borrow().is_empty() {
                out.push('}');
            }
        }
    }

    /// Helper method to marshal child configurations
    fn marshal_configs(&self, out: &mut String) {
        let configs = self.configs.borrow();
        if configs.is_empty() {
            return;
        }

        if !self.has_prefix() {
            out.push('{');
        }

        for (pos, config) in configs.iter().enumerate() {
            let adjusted_pos = if self.has_prefix() { pos + 1 } else { pos };
            config.json_marshal(adjusted_pos, out);
        }

        out.push('}');
    }

    /// Convert this Config node to JSON representation
    pub fn json_marshal(&self, pos: usize, out: &mut String) {
        self.append_comma_if_needed(pos, out);

        let has_keys = !self.keys.borrow().is_empty();
        let has_configs = !self.configs.borrow().is_empty();

        // Handle different node types
        // With `--feature sonic` a list is its entries, each with all
        // its keys. Without it a node is written as it was: a key node
        // an object by itself.
        let entries = super::sonic::enabled();
        if has_keys {
            // This is a list node
            out.push_str(&format!("\"{}\": [", self.name));
            if entries {
                self.marshal_entries(out);
            } else {
                self.marshal_keys(out);
            }
            out.push(']');
        } else if !entries && self.has_prefix() {
            // This is a keyed entry
            out.push('{');
            out.push_str(&format!(
                "\"{}\":{}",
                self.prefix,
                format_json_value(&self.name)
            ));
            self.marshal_keys(out);
            self.marshal_configs(out);
            if !has_configs && self.keys.borrow().is_empty() {
                out.push('}');
            }
        } else {
            // This is a regular node
            self.marshal_key_value(out);
            self.marshal_configs(out);

            // A `type empty` leaf or a childless presence container has
            // emitted only a dangling `"name":` so far. A presence
            // container closes as `{}` (it is a container in the YANG
            // data tree); a `type empty` leaf closes as null. Both
            // shapes round-trip: the config-document walk restores each
            // as the bare `set <path>`.
            if !has_configs && self.value.borrow().is_empty() && self.list.borrow().is_empty() {
                if self.presence {
                    out.push_str("{}");
                } else {
                    out.push_str("null");
                }
            }
        }
    }

    pub fn json(&self, out: &mut String) {
        if !self.keys.borrow().is_empty() {
            out.push('[');
            if super::sonic::enabled() {
                self.marshal_entries(out);
            } else {
                for (pos, key) in self.keys.borrow().iter().enumerate() {
                    if pos != 0 {
                        out.push(',');
                    }
                    key.json_marshal(0, out);
                }
            }
            out.push(']');
            return;
        }

        out.push('{');
        let configs = self.configs.borrow();
        for (pos, config) in configs.iter().enumerate() {
            if pos != 0 {
                out.push(',');
            }
            config.json_marshal(0, out);
        }
        out.push('}');
    }

    pub fn yaml(&self, out: &mut String) {
        let mut json = String::new();
        self.json(&mut json);
        // A marshaling bug must degrade to an error message in the show
        // output, not a panic — this runs inside the config manager loop.
        match serde_json::from_str::<serde_json::Value>(&json) {
            Ok(json_value) => match serde_yaml::to_string(&json_value) {
                Ok(yaml_str) => out.push_str(&yaml_str),
                Err(err) => out.push_str(&format!("% YAML serialization failed: {}\n", err)),
            },
            Err(err) => out.push_str(&format!("% JSON marshaling failed: {}\n", err)),
        }
    }

    /// Command-path tokens up to and including this node's name and (leaf)
    /// value — the prefix shared by every command line this node emits.
    /// Leaf-list values are deliberately NOT appended here: each one forms
    /// its own command line in [`Self::list`], because a leaf-list `set`
    /// command takes a single value. Bundling them (`… import A B`) produces
    /// a line that fails to re-parse, so the commit text-diff would skip it
    /// and silently drop every value.
    pub fn list_command(&self) -> Vec<String> {
        let mut commands = Vec::new();
        if let Some(parent) = self.parent.upgrade() {
            for com in parent.list_command().iter() {
                commands.push(com.clone());
            }
            commands.push(self.name.clone());
            if !self.value.borrow().is_empty() {
                commands.push(self.value.borrow().clone());
            }
        }
        commands
    }

    /// Whether this is the node of a key that is not its list's last:
    /// the first of `key "name port"`. The entry is a key node further
    /// down, and this one is only the way to it. It has no line and no
    /// leaves of its own, and does not outlive the entries under it.
    ///
    /// A key node holds key nodes only then: the lists inside an entry
    /// are among its `configs`.
    ///
    /// There are such nodes only with `--feature sonic`, where a list
    /// is addressed by all its keys.
    pub fn is_partial_key(&self) -> bool {
        super::sonic::enabled() && !self.prefix.is_empty() && !self.keys.borrow().is_empty()
    }

    /// The entries of this list node: the key nodes under it, or for a
    /// list with several keys the nodes of the last key. Each comes
    /// with all its keys in order, as (key leaf, value).
    pub fn entries(&self) -> Vec<(Vec<(String, String)>, Rc<Config>)> {
        type Entries = Vec<(Vec<(String, String)>, Rc<Config>)>;
        fn walk(node: &Config, keys: &[(String, String)], out: &mut Entries) {
            for key in node.keys.borrow().iter() {
                let mut keys = keys.to_vec();
                keys.push((key.prefix.clone(), key.name.clone()));
                if key.is_partial_key() {
                    walk(key, &keys, out);
                } else {
                    out.push((keys, key.clone()));
                }
            }
        }
        let mut out = Vec::new();
        walk(self, &[], &mut out);
        out
    }

    pub fn list(&self, output: &mut String) {
        if (!self.has_dir() || self.presence || !self.prefix.is_empty()) && !self.is_partial_key() {
            let commands = self.list_command();
            if !commands.is_empty() {
                let base = commands.join(" ");
                let list = self.list.borrow();
                if list.is_empty() {
                    output.push_str(&base);
                    output.push('\n');
                } else {
                    // Leaf-list: one command line per value. A single joined
                    // line (`… import A B`) does not re-parse as a leaf-list
                    // command, so the commit text-diff would skip it and
                    // silently drop every value (only single-value leaf-lists
                    // round-tripped). See [`Self::list_command`].
                    for value in list.iter() {
                        output.push_str(&base);
                        output.push(' ');
                        output.push_str(value);
                        output.push('\n');
                    }
                }
            }
        }
        for key in self.keys.borrow().iter() {
            key.list(output);
        }
        for config in self.configs.borrow().iter() {
            config.list(output);
        }
    }

    /// The operator-facing spelling of [`Self::list`]: every line
    /// carries the `set` keyword, so the output pastes straight into
    /// another vty's configure mode and, written to a file, sniffs as
    /// the set/delete format instead of falling through to YAML. This
    /// is what `show {running,candidate}-config formal` prints and what
    /// `save formal` writes; `list` stays bare because the commit
    /// text-diff and the config-tree parsers work on command bodies.
    pub fn formal(&self, output: &mut String) {
        let mut list = String::new();
        self.list(&mut list);
        for line in list.lines() {
            output.push_str("set ");
            output.push_str(line);
            output.push('\n');
        }
    }

    fn has_mandatory(&self, mandatory: &String) -> bool {
        for config in self.configs.borrow().iter() {
            if config.name == *mandatory {
                return true;
            }
        }
        false
    }

    pub fn parents(&self, p: &mut VecDeque<String>) {
        if let Some(parent) = self.parent.upgrade() {
            if !parent.name.is_empty() {
                p.push_front(parent.name.clone());
            }
            parent.parents(p);
        }
    }

    pub fn validate(&self, errors: &mut Vec<String>) {
        // A list's requirements are of its entries. A node of a key
        // that is not the last has entries under it and is not one.
        // Without `--feature sonic` every key node is an entry, of the
        // node it is under, as it was.
        let entries = if !super::sonic::enabled() {
            self.keys
                .borrow()
                .iter()
                .map(|key| (vec![(key.prefix.clone(), key.name.clone())], key.clone()))
                .collect()
        } else if self.prefix.is_empty() {
            self.entries()
        } else {
            Vec::new()
        };
        for m in self.mandatory.iter() {
            for (keys, key) in entries.iter() {
                if !key.has_mandatory(m) {
                    let mut parents = VecDeque::<String>::new();
                    self.parents(&mut parents);
                    parents.push_back(self.name.clone());
                    parents.extend(keys.iter().map(|(_, value)| value.clone()));
                    let parents = Vec::from(parents);
                    let parents = parents.join(" ");
                    errors.push(format!("'{}' missing mandatory node '{}'", parents, m));
                }
            }
            if !self.configs.borrow().is_empty() && !self.has_mandatory(m) {
                let mut parents = VecDeque::<String>::new();
                self.parents(&mut parents);
                parents.push_back(self.name.clone());
                let parents = Vec::from(parents);
                let parents = parents.join(" ");
                errors.push(format!("'{}' missing mandatory node '{}'", parents, m));
            }
        }
        // `ext:non-empty`: a list node that forbids key-only entries. Each
        // entry must carry at least one child (`configs`/`keys`) or a
        // leaf-list value (`list`); a bare `... <key>` is rejected.
        if !self.non_empty.is_empty() {
            for (keys, key) in entries.iter() {
                if !key.has_dir() && key.list.borrow().is_empty() {
                    let mut parents = VecDeque::<String>::new();
                    self.parents(&mut parents);
                    parents.push_back(self.name.clone());
                    parents.extend(keys.iter().map(|(_, value)| value.clone()));
                    let parents = Vec::from(parents);
                    let parents = parents.join(" ");
                    errors.push(format!("'{}' requires {}", parents, self.non_empty));
                }
            }
            // `ext:non-empty` on a presence container checks the node
            // itself: a bare `... redistribute` enables nothing, the same
            // dead config as a key-only list entry. A list node carrying
            // the tag never has `presence` set, so the two arms are
            // disjoint.
            if self.presence && !self.has_dir() && self.list.borrow().is_empty() {
                let mut parents = VecDeque::<String>::new();
                self.parents(&mut parents);
                parents.push_back(self.name.clone());
                let parents = Vec::from(parents);
                let parents = parents.join(" ");
                errors.push(format!("'{}' requires {}", parents, self.non_empty));
            }
        }
        for key in self.keys.borrow().iter() {
            key.validate(errors);
        }
        for config in self.configs.borrow().iter() {
            config.validate(errors);
        }
    }
}

/// The `parent` of a node under `parent`: a reference that does not own
/// it. A root has none.
fn under(parent: Option<&Rc<Config>>) -> Weak<Config> {
    parent.map(Rc::downgrade).unwrap_or_default()
}

/// Make the child `name` of `parent` a copy of `child`, or remove it
/// for `None`. The copy is `parent`'s own: `child` stays where it is.
pub fn replace_child(parent: &Rc<Config>, name: &str, child: Option<&Rc<Config>>) {
    let mut configs = parent.configs.borrow_mut();
    configs.retain(|config| config.name != name);
    if let Some(child) = child {
        configs.push(carbon_copy(child, Some(parent.clone())));
        configs.sort_by(compare_configs);
    }
}

pub fn carbon_copy(conf: &Rc<Config>, parent: Option<Rc<Config>>) -> Rc<Config> {
    let p = Rc::new(Config {
        name: conf.name.clone(),
        prefix: conf.prefix.clone(),
        value: conf.value.clone(),
        list: conf.list.clone(),
        presence: conf.presence,
        mandatory: conf.mandatory.clone(),
        sort_priority: conf.sort_priority.clone(),
        non_empty: conf.non_empty.clone(),
        ordered_by_user: conf.ordered_by_user,
        parent: under(parent.as_ref()),
        ..Default::default()
    });
    for conf in conf.configs.borrow().iter() {
        let c = carbon_copy(&conf.clone(), Some(p.clone()));
        p.configs.borrow_mut().push(c);
    }
    for key in conf.keys.borrow().iter() {
        let k = carbon_copy(&key.clone(), Some(p.clone()));
        p.keys.borrow_mut().push(k);
    }
    p
}

fn compare_configs(a: &Rc<Config>, b: &Rc<Config>) -> std::cmp::Ordering {
    b.sort_priority
        .cmp(&a.sort_priority)
        .then_with(|| alphanumeric_sort::compare_str(&a.name, &b.name))
}

// Config set.
fn config_set_dir(config: &Rc<Config>, cpath: &CommandPath) -> Rc<Config> {
    // Choice exclusivity (RFC 7950 §7.9.3): setting a node from one
    // `case` implicitly deletes the sibling nodes contributed by the
    // choice's other cases. The parser stamps those sibling names on the
    // path element (`choice_exclude`), so purge them from this parent
    // before creating/entering the node — the commit diff then emits the
    // corresponding delete events to the protocol daemons.
    for name in cpath.choice_exclude.iter() {
        config_delete(config.clone(), name);
    }
    let find = config.lookup(&cpath.name);
    match find {
        Some(find) => find,
        None => {
            let n = Rc::new(Config {
                name: cpath.name.clone(),
                parent: under(Some(config)),
                presence: (ymatch_enum(cpath.ymatch) == YangMatch::DirMatched),
                mandatory: cpath.mandatory.clone(),
                sort_priority: cpath.sort_priority.into(),
                non_empty: cpath.non_empty.clone(),
                ordered_by_user: cpath.ordered_by_user,
                ..Default::default()
            });
            config.configs.borrow_mut().push(n.clone());
            config.configs.borrow_mut().sort_by(compare_configs);

            n.clone()
        }
    }
}

fn config_set_key(config: &Rc<Config>, cpath: &CommandPath) -> Rc<Config> {
    if cpath.sort_priority != 0 {
        config.sort_priority.replace(cpath.sort_priority);
    }
    let find = config.lookup_key(&cpath.name);
    match find {
        Some(find) => find,
        None => {
            let n = Rc::new(Config {
                name: cpath.name.clone(),
                parent: under(Some(config)),
                prefix: cpath.key.clone(),
                mandatory: cpath.mandatory.clone(),
                sort_priority: cpath.sort_priority.into(),
                ..Default::default()
            });
            config.keys.borrow_mut().push(n.clone());
            // An `ordered-by user` list keeps the entries as entered.
            if !config.ordered_by_user {
                config.keys.borrow_mut().sort_by(compare_configs);
            }
            n.clone()
        }
    }
}

fn config_set_value(config: &Rc<Config>, cpath: &CommandPath) {
    if cpath.sort_priority != 0 {
        config.sort_priority.replace(cpath.sort_priority);
    }
    config.value.replace(cpath.name.to_owned());
}

fn config_set_list_value(config: &mut Rc<Config>, cpath: &CommandPath) {
    config.list.borrow_mut().push(cpath.name.clone());
}

pub fn ymatch_enum(ymatch: i32) -> YangMatch {
    match ymatch {
        0 => YangMatch::Dir,
        1 => YangMatch::DirMatched,
        2 => YangMatch::Key,
        3 => YangMatch::KeyMatched,
        4 => YangMatch::Leaf,
        5 => YangMatch::LeafMatched,
        6 => YangMatch::LeafList,
        _ => YangMatch::LeafListMatched,
    }
}

pub fn set(paths: Vec<CommandPath>, mut config: Rc<Config>) {
    for path in paths.iter() {
        match ymatch_enum(path.ymatch) {
            YangMatch::Dir
            | YangMatch::DirMatched
            | YangMatch::Key
            | YangMatch::Leaf
            | YangMatch::LeafList => {
                config = config_set_dir(&config, path);
            }
            YangMatch::KeyMatched => {
                config = config_set_key(&config, path);
            }
            YangMatch::LeafMatched => {
                config_set_value(&config, path);
            }
            YangMatch::LeafListMatched => {
                config_set_list_value(&mut config, path);
            }
        }
    }
}

fn config_delete(config: Rc<Config>, name: &String) {
    let mut configs = config.configs.borrow_mut();
    if let Some(remove_index) = configs.iter().position(|x| *x.name == *name) {
        configs.remove(remove_index);
    }
    let mut keys = config.keys.borrow_mut();
    if let Some(remove_index) = keys.iter().position(|x| *x.name == *name) {
        keys.remove(remove_index);
    }
}

/// Delete what `paths` names from the tree under `config`. `false`, and
/// nothing deleted, when the tree holds no such node: a list entry and a
/// leaf value are named in full.
///
/// The per-token guard in `parse` takes a token that is only the *start*
/// of a configured key or value (`eth1` of `eth10`), because that is how
/// a keyword is abbreviated. The path it hands over still spells the
/// token as typed, so the lookup here is what decides. A failed lookup
/// used to fall through to the cascade below from wherever the walk had
/// got to: `delete interface eth1` with only `eth10` configured removed
/// the whole `interface` list.
///
/// Leaf-list members are the one place a name may miss: of several
/// named, the ones that are there are removed and the others passed over
/// (more copies of a value than the list holds, say). `false` only when
/// none of them is there.
pub fn delete(paths: Vec<CommandPath>, mut config: Rc<Config>) -> bool {
    // Leaf-list members the path names, and how many of them were there.
    let (mut named, mut removed) = (0, 0);
    // The nodes on the way that are keys before their list's last: a
    // key value followed by another.
    let mut partial_keys: Vec<Rc<Config>> = Vec::new();
    let key_matched = |path: &CommandPath| ymatch_enum(path.ymatch) == YangMatch::KeyMatched;
    for (at, path) in paths.iter().enumerate() {
        match ymatch_enum(path.ymatch) {
            YangMatch::Dir | YangMatch::DirMatched | YangMatch::Leaf | YangMatch::Key => {
                let Some(next) = config.lookup(&path.name) else {
                    return false;
                };
                config = next;
            }
            YangMatch::KeyMatched => {
                let Some(next) = config.lookup_key(&path.name) else {
                    return false;
                };
                config = next;
                if super::sonic::enabled() && paths.get(at + 1).is_some_and(key_matched) {
                    partial_keys.push(config.clone());
                }
            }
            YangMatch::LeafMatched => {
                // `as_str()` (not `as_ref()`): the `lua` feature pulls in
                // `bstr`, whose `PartialEq<String> for &BStr` makes a bare
                // `as_ref()` here ambiguous. `as_str()` pins it to `&str`.
                if config.value.borrow().as_str() != path.name {
                    return false;
                }
            }
            YangMatch::LeafList => {
                let Some(next) = config.lookup(&path.name) else {
                    return false;
                };
                config = next;
            }
            YangMatch::LeafListMatched => {
                named += 1;
                let mut lists = config.list.borrow_mut();
                if let Some(remove_index) = lists.iter().position(|x| *x == path.name) {
                    lists.remove(remove_index);
                    removed += 1;
                }
            }
        }
    }

    // If specific leaf-list values were deleted but others remain, keep the
    // leaf-list node in place. Only cascade cleanup when the list is empty
    // (including the no-value `delete <leaf-list>` path, where no member
    // is named and cascade removes the whole node).
    if named > 0 {
        if removed == 0 {
            return false;
        }
        if !config.list.borrow().is_empty() {
            return true;
        }
    }

    while let Some(parent) = config.parent.upgrade() {
        config_delete(parent.clone(), &config.name);
        config = parent;
        // A key before the last, with no entry left under it, is not
        // an entry: it goes with the last of them.
        if !config.has_dir() && partial_keys.iter().any(|k| Rc::ptr_eq(k, &config)) {
            continue;
        }
        if config.has_dir() || config.has_prefix() || config.presence {
            // Exception: an empty entry of an `ext:non-empty` list is dead
            // config — a bare `... <key>` (e.g. `router isis afi-safi ipv4`)
            // that the same `ext:non-empty` rule rejects at commit. So when
            // deleting its last child empties a list-key entry, keep
            // cascading to prune the entry (and the list node, if it too
            // becomes empty) instead of leaving the bare key behind. Gated on
            // the parent list carrying the marker, so ordinary key entries
            // still stop the cascade as before. An `ext:non-empty` presence
            // container carries the marker on itself (e.g. a `redistribute`
            // whose last source was deleted) — prune it the same way.
            let prunable_empty_entry = !config.has_dir()
                && config.list.borrow().is_empty()
                && (config
                    .parent
                    .upgrade()
                    .is_some_and(|p| !p.non_empty.is_empty())
                    || (config.presence && !config.non_empty.is_empty()));
            if !prunable_empty_entry {
                break;
            }
        }
    }
    true
}

fn config_match_keyword(config: &Rc<Config>, name: &str, input: &str, mx: &mut Match) {
    let (m, p) = match_keyword(input, name);
    if m == MatchType::None {
        return;
    }
    if m > mx.matched_type {
        mx.count = 1;
        mx.pos = p;
        mx.matched_type = m;
        mx.matched_config = config.clone();
    } else if m == mx.matched_type {
        mx.count += 1;
    }
    mx.comps.push(Completion::new(name, ""));
}

fn config_match_dir(config: &Rc<Config>, input: &str, mx: &mut Match) {
    for config in config.configs.borrow().iter() {
        config_match_keyword(config, &config.name, input, mx);
    }
    for key in config.keys.borrow().iter() {
        config_match_keyword(key, &key.name, input, mx);
    }
}

fn config_match_value(config: &Rc<Config>, input: &str, mx: &mut Match) {
    if config.list.borrow().is_empty() {
        config_match_keyword(config, &config.value.borrow(), input, mx);
    } else {
        // Leaf-lists intentionally allow duplicate entries (e.g. MPLS label
        // stacks). Dedupe per distinct value so a repeated entry doesn't
        // inflate mx.count and misreport the input as Ambiguous.
        let mut seen: HashSet<String> = HashSet::new();
        for value in config.list.borrow().iter() {
            if seen.insert(value.clone()) {
                config_match_keyword(config, value, input, mx);
            }
        }
    }
}

pub fn config_match(config: &Rc<Config>, input: &str, mx: &mut Match) {
    if config.has_dir() {
        config_match_dir(config, input, mx);
    } else {
        config_match_value(config, input, mx);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::vty::CommandPath;

    #[test]
    fn afi_safi_parses_flowspec_families() {
        let mut args = Args(["flowspec-ipv4".to_string()].into_iter().collect());
        assert_eq!(args.afi_safi(), Some(AfiSafi::new(Afi::Ip, Safi::Flowspec)));
        let mut args = Args(["flowspec-ipv6".to_string()].into_iter().collect());
        assert_eq!(
            args.afi_safi(),
            Some(AfiSafi::new(Afi::Ip6, Safi::Flowspec))
        );
    }

    // YANG `ordered-by user` on a list node (carried as
    // `CommandPath.ordered_by_user`): its entries stay in the order they
    // were set, in every rendering, through the candidate → running copy,
    // and across a delete of one of them. A list without it sorts by key.
    #[test]
    fn ordered_by_user_list_keeps_entry_order() {
        let list = |name: &str, ordered_by_user: bool| CommandPath {
            name: name.to_string(),
            ymatch: YangMatch::Key as i32,
            ordered_by_user,
            ..Default::default()
        };
        let key = |name: &str| CommandPath {
            name: name.to_string(),
            ymatch: YangMatch::KeyMatched as i32,
            key: "name".to_string(),
            ..Default::default()
        };
        let lines = |config: &Rc<Config>| {
            let mut out = String::new();
            config.list(&mut out);
            out
        };

        let root = Rc::new(Config::new("".to_string(), None));
        for name in ["c", "a", "b", "a"] {
            set(vec![list("user", true), key(name)], root.clone());
            set(vec![list("system", false), key(name)], root.clone());
        }
        let expected = "system a\nsystem b\nsystem c\nuser c\nuser a\nuser b\n";
        assert_eq!(lines(&root), expected);

        let mut brace = String::new();
        root.format(&mut brace);
        assert_eq!(
            brace,
            "system a;\nsystem b;\nsystem c;\nuser c;\nuser a;\nuser b;\n"
        );
        let mut json = String::new();
        root.json(&mut json);
        assert_eq!(
            json,
            r#"{"system": [{"name":"a"},{"name":"b"},{"name":"c"}],"user": [{"name":"c"},{"name":"a"},{"name":"b"}]}"#
        );

        // What a commit does with the candidate.
        let copy = carbon_copy(&root, None);
        assert_eq!(lines(&copy), expected);
        // The copy is still user-ordered: a new entry goes last.
        set(vec![list("user", true), key("0")], copy.clone());
        set(vec![list("system", false), key("0")], copy.clone());
        assert_eq!(
            lines(&copy),
            "system 0\nsystem a\nsystem b\nsystem c\nuser c\nuser a\nuser b\nuser 0\n"
        );

        // Deleting from the middle keeps the rest in place; setting the
        // entry again appends it.
        delete(vec![list("user", true), key("a")], root.clone());
        assert_eq!(
            lines(&root),
            "system a\nsystem b\nsystem c\nuser c\nuser b\n"
        );
        set(vec![list("user", true), key("a")], root.clone());
        assert_eq!(
            lines(&root),
            "system a\nsystem b\nsystem c\nuser c\nuser b\nuser a\n"
        );
    }

    // `ext:non-empty` on a list node (carried as `CommandPath.non_empty`)
    // must reject a key-only entry at validate time, mirroring the IS-IS
    // `router isis afi-safi <ipv4|ipv6>` case where a bare entry is dead
    // config. An entry that gains a child validates clean.
    #[test]
    fn non_empty_rejects_bare_list_entry() {
        let dir = |name: &str| CommandPath {
            name: name.to_string(),
            ymatch: YangMatch::Dir as i32,
            ..Default::default()
        };
        let list = |name: &str| CommandPath {
            name: name.to_string(),
            ymatch: YangMatch::Key as i32,
            non_empty: "network or redistribute".to_string(),
            ..Default::default()
        };
        let key = |name: &str| CommandPath {
            name: name.to_string(),
            ymatch: YangMatch::KeyMatched as i32,
            ..Default::default()
        };

        let root = Rc::new(Config::new("".to_string(), None));

        // `set router isis afi-safi ipv4` — bare entry.
        set(
            vec![dir("router"), dir("isis"), list("afi-safi"), key("ipv4")],
            root.clone(),
        );
        let mut errors = Vec::new();
        root.validate(&mut errors);
        assert!(
            errors
                .iter()
                .any(|e| e.contains("afi-safi ipv4") && e.contains("network or redistribute")),
            "bare list entry should be rejected, got: {:?}",
            errors
        );

        // `... afi-safi ipv4 network 10.0.0.0/24` — entry now has a child.
        set(
            vec![
                dir("router"),
                dir("isis"),
                list("afi-safi"),
                key("ipv4"),
                CommandPath {
                    name: "network".to_string(),
                    ymatch: YangMatch::Key as i32,
                    ..Default::default()
                },
                key("10.0.0.0/24"),
            ],
            root.clone(),
        );
        let mut errors = Vec::new();
        root.validate(&mut errors);
        assert!(
            errors.is_empty(),
            "entry carrying a child must validate clean, got: {:?}",
            errors
        );
    }

    // Deleting the last child of an `ext:non-empty` list entry must prune
    // the now-empty entry rather than leave a bare `... <key>` behind (which
    // would then fail commit validation). A sibling entry that still has a
    // child is left untouched.
    #[test]
    fn delete_last_child_prunes_non_empty_list_entry() {
        let dir = |name: &str| CommandPath {
            name: name.to_string(),
            ymatch: YangMatch::Dir as i32,
            ..Default::default()
        };
        let list = |name: &str| CommandPath {
            name: name.to_string(),
            ymatch: YangMatch::Key as i32,
            non_empty: "network or redistribute".to_string(),
            ..Default::default()
        };
        let plain = |name: &str| CommandPath {
            name: name.to_string(),
            ymatch: YangMatch::Key as i32,
            ..Default::default()
        };
        let key = |name: &str| CommandPath {
            name: name.to_string(),
            ymatch: YangMatch::KeyMatched as i32,
            ..Default::default()
        };
        let net = |afi: &str, prefix: &str| {
            vec![
                dir("router"),
                dir("isis"),
                list("afi-safi"),
                key(afi),
                plain("network"),
                key(prefix),
            ]
        };

        let root = Rc::new(Config::new("".to_string(), None));
        set(net("ipv4", "10.0.0.0/24"), root.clone());
        set(net("ipv6", "2001:db8::/64"), root.clone());

        // Drop ipv4's only network. ipv4 becomes empty and must be pruned;
        // ipv6 (still carrying a network) and the afi-safi node survive.
        delete(net("ipv4", "10.0.0.0/24"), root.clone());

        let afi_safi = root
            .lookup(&"router".to_string())
            .and_then(|r| r.lookup(&"isis".to_string()))
            .and_then(|i| i.lookup(&"afi-safi".to_string()))
            .expect("afi-safi node should survive (ipv6 still present)");
        assert!(
            afi_safi.lookup_key(&"ipv4".to_string()).is_none(),
            "empty ipv4 entry must be pruned"
        );
        assert!(
            afi_safi.lookup_key(&"ipv6".to_string()).is_some(),
            "ipv6 entry with a child must be untouched"
        );

        // Dropping ipv6's network too empties the whole afi-safi subtree,
        // which cascades away (no bare entry, no empty afi-safi node left).
        delete(net("ipv6", "2001:db8::/64"), root.clone());
        let afi_safi_gone = match root
            .lookup(&"router".to_string())
            .and_then(|r| r.lookup(&"isis".to_string()))
        {
            None => true,
            Some(isis) => isis.lookup(&"afi-safi".to_string()).is_none(),
        };
        assert!(
            afi_safi_gone,
            "afi-safi node must be gone once its last entry is pruned"
        );
    }

    #[test]
    fn afi_safi_parses_mobile_uplane_as_v4_mup() {
        // The single `mup` name canonicalizes to (Ip, Mup);
        // the enabled handlers fan it out to both MUP AFIs (draft-ietf-bess-mup-safi).
        let mut args = Args(["mup".to_string()].into_iter().collect());
        assert_eq!(args.afi_safi(), Some(AfiSafi::new(Afi::Ip, Safi::Mup)));
    }

    /// A member of a leaf-list is written where a statement begins, and
    /// one that begins with a bracket or a quote is read back as it was
    /// written. One that begins with `#` would be read as a comment
    /// there, so a leaf-list that has one is written a statement to a
    /// member, after the name. Either way the file loads into the lines
    /// the tree lists, in their order.
    #[test]
    fn a_leaf_list_member_is_read_back_whatever_it_begins_with() {
        // The behaviour of `--feature sonic`; without it, see below.
        crate::config::sonic::set_enabled(true);
        let member = |root: &Rc<Config>, list: &str, value: &str| {
            let paths = vec![
                CommandPath {
                    name: "prefix-test".to_string(),
                    ymatch: YangMatch::Dir as i32,
                    ..Default::default()
                },
                CommandPath {
                    name: list.to_string(),
                    ymatch: YangMatch::LeafList as i32,
                    ..Default::default()
                },
                CommandPath {
                    name: value.to_string(),
                    ymatch: YangMatch::LeafListMatched as i32,
                    ..Default::default()
                },
            ];
            set(paths, root.clone());
        };
        let root = Rc::new(Config::new("".to_string(), None));
        for value in ["[0-9]+:100", "]x", "\"quoted\"", "plain"] {
            member(&root, "member", value);
        }
        for value in ["first", "#3", "[spare]", "last"] {
            member(&root, "tag", value);
        }

        let mut file = String::new();
        root.format(&mut file);
        assert_eq!(
            file,
            "prefix-test {\n\
             \x20 member {\n\
             \x20   [0-9]+:100;\n\
             \x20   ]x;\n\
             \x20   \"quoted\";\n\
             \x20   plain;\n\
             \x20 }\n\
             \x20 tag first;\n\
             \x20 tag #3;\n\
             \x20 tag [spare];\n\
             \x20 tag last;\n\
             }\n"
        );
        let mut formal = String::new();
        root.formal(&mut formal);
        let listed: Vec<&str> = formal.lines().collect();
        assert_eq!(crate::config::files::load_config_file(file), listed);
    }

    #[test]
    fn test_leaf_list_round_trip() {
        // Create a config with leaf-list values
        let root = Rc::new(Config::new("".to_string(), None));

        // Simulate parsing "set prefix-test member 10.0.0.1/32" three times
        let paths1 = vec![
            CommandPath {
                name: "prefix-test".to_string(),
                ymatch: YangMatch::Dir as i32,
                ..Default::default()
            },
            CommandPath {
                name: "member".to_string(),
                ymatch: YangMatch::LeafList as i32,
                ..Default::default()
            },
            CommandPath {
                name: "10.0.0.1/32".to_string(),
                ymatch: YangMatch::LeafListMatched as i32,
                ..Default::default()
            },
        ];
        set(paths1, root.clone());

        let paths2 = vec![
            CommandPath {
                name: "prefix-test".to_string(),
                ymatch: YangMatch::Dir as i32,
                ..Default::default()
            },
            CommandPath {
                name: "member".to_string(),
                ymatch: YangMatch::LeafList as i32,
                ..Default::default()
            },
            CommandPath {
                name: "10.0.0.2/32".to_string(),
                ymatch: YangMatch::LeafListMatched as i32,
                ..Default::default()
            },
        ];
        set(paths2, root.clone());

        // Format the config
        let mut output = String::new();
        root.format(&mut output);

        // Verify the output matches our new multi-line format
        assert!(output.contains("prefix-test {"));
        assert!(output.contains("  member {"));
        assert!(output.contains("    10.0.0.1/32;"));
        assert!(output.contains("    10.0.0.2/32;"));
        assert!(output.contains("  }"));
        // The leaf-list block must close with a bare `}` — the old `};`
        // form made the loader emit a phantom `set prefix-test` that the
        // schema rejected on every boot.
        assert!(
            !output.contains("};"),
            "leaf-list close leaked a trailing semicolon:\n{}",
            output
        );

        // True round-trip: the file we save must load back into exactly
        // the commands that built it, phantom-free.
        let cmds = crate::config::files::load_config_file(output);
        assert_eq!(
            cmds,
            vec![
                "set prefix-test member 10.0.0.1/32",
                "set prefix-test member 10.0.0.2/32",
            ]
        );
    }

    /// Regression: `list()` (the flat "set command" form the commit
    /// text-diff compares) must emit ONE line per leaf-list value. Bundling
    /// every value onto one line (`… member A B`) produced a command that
    /// failed to re-parse as a leaf-list set, so the commit text-diff skipped
    /// it and silently dropped all values — only single-value leaf-lists
    /// survived a commit. Hit `vrf … route-target import` across every AFI.
    #[test]
    fn test_leaf_list_list_emits_one_line_per_value() {
        let root = Rc::new(Config::new("".to_string(), None));

        for value in ["10.0.0.1/32", "10.0.0.2/32"] {
            let paths = vec![
                CommandPath {
                    name: "prefix-test".to_string(),
                    ymatch: YangMatch::Dir as i32,
                    ..Default::default()
                },
                CommandPath {
                    name: "member".to_string(),
                    ymatch: YangMatch::LeafList as i32,
                    ..Default::default()
                },
                CommandPath {
                    name: value.to_string(),
                    ymatch: YangMatch::LeafListMatched as i32,
                    ..Default::default()
                },
            ];
            set(paths, root.clone());
        }

        let mut output = String::new();
        root.list(&mut output);

        let lines: Vec<&str> = output.lines().collect();
        assert!(
            lines.contains(&"prefix-test member 10.0.0.1/32"),
            "expected a per-value line for the first value; output:\n{output}"
        );
        assert!(
            lines.contains(&"prefix-test member 10.0.0.2/32"),
            "expected a per-value line for the second value; output:\n{output}"
        );
        // The bug rendered both values on one line, which fails to re-parse
        // and is dropped by the commit diff.
        assert!(
            !output.contains("10.0.0.1/32 10.0.0.2/32"),
            "leaf-list values must not be bundled onto one line; output:\n{output}"
        );
    }

    #[test]
    fn test_leaf_list_delete_all() {
        // Build: prefix-test { member 10.0.0.1/32 10.0.0.2/32 10.0.0.3/32; other 42; }
        let root = Rc::new(Config::new("".to_string(), None));

        for value in ["10.0.0.1/32", "10.0.0.2/32", "10.0.0.3/32"] {
            let paths = vec![
                CommandPath {
                    name: "prefix-test".to_string(),
                    ymatch: YangMatch::Dir as i32,
                    ..Default::default()
                },
                CommandPath {
                    name: "member".to_string(),
                    ymatch: YangMatch::LeafList as i32,
                    ..Default::default()
                },
                CommandPath {
                    name: value.to_string(),
                    ymatch: YangMatch::LeafListMatched as i32,
                    ..Default::default()
                },
            ];
            set(paths, root.clone());
        }

        let sibling_paths = vec![
            CommandPath {
                name: "prefix-test".to_string(),
                ymatch: YangMatch::Dir as i32,
                ..Default::default()
            },
            CommandPath {
                name: "other".to_string(),
                ymatch: YangMatch::Leaf as i32,
                ..Default::default()
            },
            CommandPath {
                name: "42".to_string(),
                ymatch: YangMatch::LeafMatched as i32,
                ..Default::default()
            },
        ];
        set(sibling_paths, root.clone());

        // Pre-delete sanity.
        let pre_delete = {
            let prefix_test = root.lookup(&"prefix-test".to_string()).unwrap();
            let member = prefix_test.lookup(&"member".to_string()).unwrap();
            member.list.borrow().clone()
        };
        assert_eq!(
            pre_delete,
            vec!["10.0.0.1/32", "10.0.0.2/32", "10.0.0.3/32"]
        );

        // Delete the whole leaf-list by referencing only the leaf-list node.
        let delete_paths = vec![
            CommandPath {
                name: "prefix-test".to_string(),
                ymatch: YangMatch::Dir as i32,
                ..Default::default()
            },
            CommandPath {
                name: "member".to_string(),
                ymatch: YangMatch::LeafList as i32,
                ..Default::default()
            },
        ];
        delete(delete_paths, root.clone());

        // `member` should be gone; `other` (sibling leaf) must remain untouched.
        let prefix_test = root.lookup(&"prefix-test".to_string()).unwrap();
        assert!(prefix_test.lookup(&"member".to_string()).is_none());
        let other = prefix_test.lookup(&"other".to_string()).unwrap();
        assert_eq!(*other.value.borrow(), "42");
    }

    fn build_label_fixture() -> Rc<Config> {
        let root = Rc::new(Config::new("".to_string(), None));
        for value in ["100", "200", "100"] {
            set(
                vec![
                    CommandPath {
                        name: "lsp".to_string(),
                        ymatch: YangMatch::Dir as i32,
                        ..Default::default()
                    },
                    CommandPath {
                        name: "label".to_string(),
                        ymatch: YangMatch::LeafList as i32,
                        ..Default::default()
                    },
                    CommandPath {
                        name: value.to_string(),
                        ymatch: YangMatch::LeafListMatched as i32,
                        ..Default::default()
                    },
                ],
                root.clone(),
            );
        }
        // sibling leaf so cascade stops at the parent
        set(
            vec![
                CommandPath {
                    name: "lsp".to_string(),
                    ymatch: YangMatch::Dir as i32,
                    ..Default::default()
                },
                CommandPath {
                    name: "nexthop".to_string(),
                    ymatch: YangMatch::Leaf as i32,
                    ..Default::default()
                },
                CommandPath {
                    name: "192.168.100.2".to_string(),
                    ymatch: YangMatch::LeafMatched as i32,
                    ..Default::default()
                },
            ],
            root.clone(),
        );
        root
    }

    fn delete_label_values(root: &Rc<Config>, values: &[&str]) {
        let mut paths = vec![
            CommandPath {
                name: "lsp".to_string(),
                ymatch: YangMatch::Dir as i32,
                ..Default::default()
            },
            CommandPath {
                name: "label".to_string(),
                ymatch: YangMatch::LeafList as i32,
                ..Default::default()
            },
        ];
        for v in values {
            paths.push(CommandPath {
                name: v.to_string(),
                ymatch: YangMatch::LeafListMatched as i32,
                ..Default::default()
            });
        }
        delete(paths, root.clone());
    }

    #[test]
    fn test_leaf_list_delete_one_duplicate() {
        let root = build_label_fixture();
        delete_label_values(&root, &["100"]);

        let lsp = root.lookup(&"lsp".to_string()).unwrap();
        let label = lsp.lookup(&"label".to_string()).unwrap();
        assert_eq!(
            *label.list.borrow(),
            vec!["200".to_string(), "100".to_string()]
        );
        // sibling intact
        assert_eq!(
            *lsp.lookup(&"nexthop".to_string()).unwrap().value.borrow(),
            "192.168.100.2"
        );
    }

    #[test]
    fn test_leaf_list_delete_two_values() {
        let root = build_label_fixture();
        delete_label_values(&root, &["100", "200"]);

        let lsp = root.lookup(&"lsp".to_string()).unwrap();
        let label = lsp.lookup(&"label".to_string()).unwrap();
        assert_eq!(*label.list.borrow(), vec!["100".to_string()]);
    }

    #[test]
    fn test_leaf_list_delete_all_enumerated() {
        let root = build_label_fixture();
        delete_label_values(&root, &["100", "200", "100"]);

        let lsp = root.lookup(&"lsp".to_string()).unwrap();
        assert!(lsp.lookup(&"label".to_string()).is_none());
        assert_eq!(
            *lsp.lookup(&"nexthop".to_string()).unwrap().value.borrow(),
            "192.168.100.2"
        );
    }

    #[test]
    fn test_leaf_list_delete_extra_value_is_noop() {
        // Deleting more copies of "100" than exist leaves the unmatched ones untouched.
        let root = build_label_fixture();
        delete_label_values(&root, &["100", "100", "100"]);

        let lsp = root.lookup(&"lsp".to_string()).unwrap();
        let label = lsp.lookup(&"label".to_string()).unwrap();
        assert_eq!(*label.list.borrow(), vec!["200".to_string()]);
    }

    /// A tree is owned from its root down. A node does not keep its
    /// parent alive, so a tree nobody holds the root of is freed, and a
    /// copy stands on its own.
    #[test]
    fn a_tree_is_freed_with_its_root() {
        let step = |name: &str, ymatch: YangMatch| CommandPath {
            name: name.to_string(),
            ymatch: ymatch as i32,
            ..Default::default()
        };
        let hostname = vec![
            step("system", YangMatch::Dir),
            step("hostname", YangMatch::Leaf),
            step("r1", YangMatch::LeafMatched),
        ];
        let root = Rc::new(Config::new("".to_string(), None));
        set(hostname, root.clone());
        let copy = carbon_copy(&root, None);

        // References that hold nothing: to the root, a container, a leaf.
        let (root_ref, system, leaf) = {
            let system = root.lookup(&"system".to_string()).unwrap();
            let leaf = system.lookup(&"hostname".to_string()).unwrap();
            (
                Rc::downgrade(&root),
                Rc::downgrade(&system),
                Rc::downgrade(&leaf),
            )
        };
        // The way up still works while the root is held.
        assert_eq!(
            leaf.upgrade().unwrap().list_command(),
            ["system", "hostname", "r1"]
        );

        drop(root);
        assert!(root_ref.upgrade().is_none(), "the root");
        assert!(system.upgrade().is_none(), "a container under it");
        assert!(leaf.upgrade().is_none(), "a leaf under that");

        // The copy is its own tree, whole.
        let mut lines = String::new();
        copy.list(&mut lines);
        assert_eq!(lines, "system hostname r1\n");
    }

    /// `same_as` tells two trees apart by anything `list` reads, and
    /// calls a tree and its copy the same.
    #[test]
    fn same_as_is_a_tree_and_its_copy() {
        let step = |name: &str, ymatch: YangMatch| CommandPath {
            name: name.to_string(),
            ymatch: ymatch as i32,
            ..Default::default()
        };
        let hostname = |value: &str| {
            vec![
                step("system", YangMatch::Dir),
                step("hostname", YangMatch::Leaf),
                step(value, YangMatch::LeafMatched),
            ]
        };
        let label = |value: &str| {
            vec![
                step("lsp", YangMatch::Dir),
                step("label", YangMatch::LeafList),
                step(value, YangMatch::LeafListMatched),
            ]
        };
        let user = |name: &str| {
            vec![
                step("user", YangMatch::Key),
                CommandPath {
                    key: "name".to_string(),
                    ..step(name, YangMatch::KeyMatched)
                },
            ]
        };
        let tree = |paths: Vec<Vec<CommandPath>>| {
            let root = Rc::new(Config::new("".to_string(), None));
            for path in paths {
                set(path, root.clone());
            }
            root
        };
        let base = || vec![hostname("r1"), label("100"), label("200"), user("a")];
        let one = tree(base());

        assert!(one.same_as(&one));
        assert!(one.same_as(&carbon_copy(&one, None)));
        assert!(one.same_as(&tree(base())));

        // A leaf value, a leaf-list member, the order of two members, a
        // list entry, and a node more.
        let differ = [
            vec![hostname("r2"), label("100"), label("200"), user("a")],
            vec![hostname("r1"), label("100"), label("300"), user("a")],
            vec![hostname("r1"), label("200"), label("100"), user("a")],
            vec![hostname("r1"), label("100"), label("200"), user("b")],
            vec![
                hostname("r1"),
                label("100"),
                label("200"),
                user("a"),
                user("b"),
            ],
            vec![hostname("r1"), label("100"), label("200")],
        ];
        for other in differ {
            let other = tree(other);
            let (mut ours, mut theirs) = (String::new(), String::new());
            one.list(&mut ours);
            other.list(&mut theirs);
            assert_ne!(ours, theirs);
            assert!(!one.same_as(&other), "{theirs}");
            assert!(!other.same_as(&one), "{theirs}");
        }
    }

    /// A delete names its target in full. A key that is only the start
    /// of a configured one, or a value that is, names nothing: the tree
    /// is left alone and `delete` says so. It used to remove the node the
    /// walk had reached, which for a missing list entry is the list.
    #[test]
    fn delete_of_what_is_not_there_deletes_nothing() {
        let dir = |name: &str| CommandPath {
            name: name.to_string(),
            ymatch: YangMatch::Dir as i32,
            ..Default::default()
        };
        let list = |name: &str| CommandPath {
            name: name.to_string(),
            ymatch: YangMatch::Key as i32,
            ..Default::default()
        };
        let key = |name: &str| CommandPath {
            name: name.to_string(),
            ymatch: YangMatch::KeyMatched as i32,
            key: "name".to_string(),
            ..Default::default()
        };
        let leaf = |name: &str| CommandPath {
            name: name.to_string(),
            ymatch: YangMatch::Leaf as i32,
            ..Default::default()
        };
        let value = |name: &str| CommandPath {
            name: name.to_string(),
            ymatch: YangMatch::LeafMatched as i32,
            ..Default::default()
        };
        let mtu =
            |ifname: &str, mtu: &str| vec![list("interface"), key(ifname), leaf("mtu"), value(mtu)];

        let lines = |root: &Rc<Config>| {
            let mut out = String::new();
            root.list(&mut out);
            out
        };

        let root = Rc::new(Config::new("".to_string(), None));
        set(mtu("eth10", "1500"), root.clone());
        set(mtu("lo", "65536"), root.clone());
        set(
            vec![dir("system"), leaf("hostname"), value("r10")],
            root.clone(),
        );
        let before = lines(&root);

        // An entry that is not there, `eth1` of `eth10`.
        assert!(!delete(vec![list("interface"), key("eth1")], root.clone()));
        assert!(!delete(mtu("eth1", "1500"), root.clone()));
        // A value that is not the leaf's, `r1` of `r10` and `150` of `1500`.
        assert!(!delete(
            vec![dir("system"), leaf("hostname"), value("r1")],
            root.clone()
        ));
        assert!(!delete(mtu("eth10", "150"), root.clone()));
        // A node that is not there at all.
        assert!(!delete(vec![dir("router"), dir("bgp")], root.clone()));
        assert_eq!(lines(&root), before);

        // What is there is deleted, and the list keeps its other entry.
        assert!(delete(mtu("eth10", "1500"), root.clone()));
        assert!(delete(vec![list("interface"), key("eth10")], root.clone()));
        assert_eq!(
            lines(&root),
            "interface lo\ninterface lo mtu 65536\nsystem hostname r10\n"
        );
    }

    /// Of several leaf-list members named, the ones that are there are
    /// removed. `delete` answers `false` only when none of them is.
    #[test]
    fn delete_of_leaf_list_members_says_when_none_was_there() {
        let label = |values: &[&str]| {
            let mut paths = vec![
                CommandPath {
                    name: "lsp".to_string(),
                    ymatch: YangMatch::Dir as i32,
                    ..Default::default()
                },
                CommandPath {
                    name: "label".to_string(),
                    ymatch: YangMatch::LeafList as i32,
                    ..Default::default()
                },
            ];
            paths.extend(values.iter().map(|v| CommandPath {
                name: v.to_string(),
                ymatch: YangMatch::LeafListMatched as i32,
                ..Default::default()
            }));
            paths
        };
        let members = |root: &Rc<Config>| {
            let lsp = root.lookup(&"lsp".to_string()).unwrap();
            lsp.lookup(&"label".to_string())
                .map(|label| label.list.borrow().clone())
        };
        let all = |values: &[&str]| Some(values.iter().map(|v| v.to_string()).collect::<Vec<_>>());

        // [100, 200, 100]
        let root = build_label_fixture();
        assert!(!delete(label(&["10"]), root.clone()), "`10` of `100`");
        assert!(!delete(label(&["300", "400"]), root.clone()));
        assert_eq!(members(&root), all(&["100", "200", "100"]));

        assert!(
            delete(label(&["300", "200"]), root.clone()),
            "200 was there"
        );
        assert_eq!(members(&root), all(&["100", "100"]));
        // No member named: the whole leaf-list.
        assert!(delete(label(&[]), root.clone()));
        assert_eq!(members(&root), None);
    }

    /// Without `--feature sonic` a value is written for JSON as it was.
    #[test]
    fn without_the_feature_a_value_is_written_as_it_was() {
        assert!(!crate::config::sonic::enabled());
        assert_eq!(format_json_value("9100"), "9100");
        assert_eq!(format_json_value("uplink"), "\"uplink\"");
        assert_eq!(format_json_value("007"), "007");
        assert_eq!(format_json_value("a\"b"), "\"a\"b\"");
    }

    /// A value is written as a JSON number only where it is one, and as
    /// a string with its quotes, backslashes and control characters
    /// escaped: whatever the value, what is written is JSON, and reads
    /// back as the value.
    #[test]
    fn a_value_is_written_as_json() {
        // The behaviour of `--feature sonic`; without it, see below.
        crate::config::sonic::set_enabled(true);
        for (value, written) in [
            ("9100", "9100"),
            ("0", "0"),
            ("-5", "-5"),
            ("1.5", "1.5"),
            ("1e5", "1e5"),
            ("-0.5E-3", "-0.5E-3"),
            ("true", "true"),
            ("false", "false"),
            // What Rust's parsers take for a number and JSON does not.
            ("007", "\"007\""),
            ("+5", "\"+5\""),
            (".5", "\".5\""),
            ("5.", "\"5.\""),
            ("1e", "\"1e\""),
            ("-", "\"-\""),
            ("nan", "\"nan\""),
            ("inf", "\"inf\""),
            ("-inf", "\"-inf\""),
            ("infinity", "\"infinity\""),
            // Free text.
            ("uplink", "\"uplink\""),
            ("rack \"A\"", "\"rack \\\"A\\\"\""),
            ("a\\b", "\"a\\\\b\""),
            ("tab\there", "\"tab\\there\""),
        ] {
            assert_eq!(format_json_value(value), written, "{value:?}");
            let read: serde_json::Value =
                serde_json::from_str(&format_json_value(value)).expect(value);
            if let serde_json::Value::String(read) = read {
                assert_eq!(read, value);
            }
        }

        // A tree with such values is a JSON document, and a YAML one.
        let root = Rc::new(Config::new("".to_string(), None));
        let leaf = |name: &str, value: &str| {
            vec![
                CommandPath {
                    name: "port".to_string(),
                    ymatch: YangMatch::Dir as i32,
                    ..Default::default()
                },
                CommandPath {
                    name: name.to_string(),
                    ymatch: YangMatch::Leaf as i32,
                    ..Default::default()
                },
                CommandPath {
                    name: value.to_string(),
                    ymatch: YangMatch::LeafMatched as i32,
                    ..Default::default()
                },
            ]
        };
        set(leaf("description", "rack \"A\", row \\7"), root.clone());
        set(leaf("alias", "007"), root.clone());
        set(leaf("gain", "nan"), root.clone());
        set(leaf("mtu", "9100"), root.clone());
        let mut json = String::new();
        root.json(&mut json);
        let read: serde_json::Value = serde_json::from_str(&json).expect(&json);
        assert_eq!(
            read,
            serde_json::json!({"port": {
                "alias": "007",
                "description": "rack \"A\", row \\7",
                "gain": "nan",
                "mtu": 9100,
            }})
        );
        let mut yaml = String::new();
        root.yaml(&mut yaml);
        assert!(!yaml.contains("failed"), "{yaml}");
        let read: serde_json::Value = serde_yaml::from_str(&yaml).expect(&yaml);
        assert_eq!(read["port"]["description"], "rack \"A\", row \\7");
    }

    #[test]
    fn test_json_marshal_leaf_list() {
        // Create a config with leaf-list values
        let root = Rc::new(Config::new("".to_string(), None));

        // Build a simple structure with leaf-list
        let paths = vec![
            CommandPath {
                name: "prefix-test".to_string(),
                ymatch: YangMatch::Dir as i32,
                ..Default::default()
            },
            CommandPath {
                name: "member".to_string(),
                ymatch: YangMatch::LeafList as i32,
                ..Default::default()
            },
            CommandPath {
                name: "10.0.0.1/32".to_string(),
                ymatch: YangMatch::LeafListMatched as i32,
                ..Default::default()
            },
        ];
        set(paths, root.clone());

        let paths2 = vec![
            CommandPath {
                name: "prefix-test".to_string(),
                ymatch: YangMatch::Dir as i32,
                ..Default::default()
            },
            CommandPath {
                name: "member".to_string(),
                ymatch: YangMatch::LeafList as i32,
                ..Default::default()
            },
            CommandPath {
                name: "10.0.0.2/32".to_string(),
                ymatch: YangMatch::LeafListMatched as i32,
                ..Default::default()
            },
        ];
        set(paths2, root.clone());

        // Test JSON output
        let mut json_output = String::new();
        root.json(&mut json_output);

        // Verify JSON structure
        assert!(json_output.contains("\"prefix-test\""));
        assert!(json_output.contains("\"member\""));
        assert!(json_output.contains("[\"10.0.0.1/32\",\"10.0.0.2/32\"]"));
    }

    #[test]
    fn test_json_marshal_nested() {
        // Create a more complex nested structure
        let root = Rc::new(Config::new("".to_string(), None));

        // Create: bgp { as 65000; }
        let paths = vec![
            CommandPath {
                name: "bgp".to_string(),
                ymatch: YangMatch::Dir as i32,
                ..Default::default()
            },
            CommandPath {
                name: "as".to_string(),
                ymatch: YangMatch::Leaf as i32,
                ..Default::default()
            },
            CommandPath {
                name: "65000".to_string(),
                ymatch: YangMatch::LeafMatched as i32,
                ..Default::default()
            },
        ];
        set(paths, root.clone());

        // Test JSON output
        let mut json_output = String::new();
        root.json(&mut json_output);

        // Parse and verify JSON is valid
        let parsed: serde_json::Value =
            serde_json::from_str(&json_output).expect("JSON output should be valid");

        assert_eq!(parsed["bgp"]["as"], 65000);
    }

    #[test]
    fn test_empty_leaf_json_yaml() {
        // `set router bgp neighbor 2001:db8::8 remove-private-as all` —
        // a `type empty` leaf (`all`) ends the path at YangMatch::Leaf
        // with no value. The marshaled JSON used to stop at a dangling
        // `"name":`, and `show running-config yaml` panicked the daemon
        // on it. The leaf sits inside a presence container, so this also
        // pins the presence-with-child shape: an object, not `{}`.
        let root = Rc::new(Config::new("".to_string(), None));

        let paths = vec![
            CommandPath {
                name: "router".to_string(),
                ymatch: YangMatch::Dir as i32,
                ..Default::default()
            },
            CommandPath {
                name: "bgp".to_string(),
                ymatch: YangMatch::Dir as i32,
                ..Default::default()
            },
            CommandPath {
                name: "neighbor".to_string(),
                ymatch: YangMatch::Key as i32,
                ..Default::default()
            },
            CommandPath {
                name: "2001:db8::8".to_string(),
                ymatch: YangMatch::KeyMatched as i32,
                key: "address".to_string(),
                ..Default::default()
            },
            CommandPath {
                name: "remove-private-as".to_string(),
                ymatch: YangMatch::DirMatched as i32,
                ..Default::default()
            },
            CommandPath {
                name: "all".to_string(),
                ymatch: YangMatch::Leaf as i32,
                ..Default::default()
            },
        ];
        set(paths, root.clone());

        let mut json_output = String::new();
        root.json(&mut json_output);
        let parsed: serde_json::Value =
            serde_json::from_str(&json_output).expect("JSON output should be valid");
        let neighbor = &parsed["router"]["bgp"]["neighbor"][0];
        assert_eq!(neighbor["address"], "2001:db8::8");
        assert_eq!(
            neighbor["remove-private-as"]["all"],
            serde_json::Value::Null
        );

        let mut yaml_output = String::new();
        root.yaml(&mut yaml_output);
        assert!(yaml_output.contains("all: null"));
        assert!(!yaml_output.contains("% "));
    }

    #[test]
    fn test_presence_container_json_empty_object() {
        // A childless presence container (e.g. `set router bgp
        // segment-routing srv6 ipv6-unicast`) marshals as `{}`, not
        // null — null is reserved for `type empty` leaves. The
        // config-document walk restores an empty object as the bare
        // `set <path>` on re-apply.
        let root = Rc::new(Config::new("".to_string(), None));

        let paths = vec![
            CommandPath {
                name: "srv6".to_string(),
                ymatch: YangMatch::Dir as i32,
                ..Default::default()
            },
            CommandPath {
                name: "ipv6-unicast".to_string(),
                ymatch: YangMatch::DirMatched as i32,
                ..Default::default()
            },
        ];
        set(paths, root.clone());

        let mut json_output = String::new();
        root.json(&mut json_output);
        let parsed: serde_json::Value =
            serde_json::from_str(&json_output).expect("JSON output should be valid");
        assert_eq!(parsed["srv6"]["ipv6-unicast"], serde_json::json!({}));

        let mut yaml_output = String::new();
        root.yaml(&mut yaml_output);
        assert!(yaml_output.contains("ipv6-unicast: {}"));
        assert!(!yaml_output.contains("% "));
    }
}
