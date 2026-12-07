//! `rpki static …`: locally configured VRPs.
//!
//! ```text
//! set rpki static 192.0.2.0/24 origin-as 65001 max-length 28
//! set rpki static 192.0.2.0/24 origin-as 65002
//! set rpki static 2001:db8:100::/40 origin-as 0
//! ```
//!
//! A commit reaches this as the lines that differ, one per node and in
//! no promised order: a new entry is three `Set` lines (the prefix, the
//! origin AS, the max-length), a changed max-length a `Delete` of the old
//! value and a `Set` of the new one. So each line edits the configured
//! entries on its own, and what they come to is read once, at the end of
//! the commit ([`StaticConfig::vrps`]).

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, bail};
use ipnet::IpNet;

use crate::config::{Args, ConfigOp};

use super::table::Vrp;

const STATIC: &str = "/rpki/static";
const ORIGIN_AS: &str = "/rpki/static/origin-as";
const MAX_LENGTH: &str = "/rpki/static/origin-as/max-length";

/// One `origin-as` entry of a prefix.
struct Origin {
    asn: u32,
    /// The max-length as written and its value; `None` stands for the
    /// prefix's own length.
    max_len: Option<(String, u8)>,
}

/// One entry of the `rpki static` list.
struct StaticPrefix {
    net: IpNet,
    /// By the origin AS as written.
    origins: BTreeMap<String, Origin>,
}

/// The `rpki static` list as configured.
///
/// Entries are kept under the words of the configuration, not under
/// their values. `2001:db8::/32` and `2001:DB8::/32` are two entries of
/// the list for one prefix, and deleting one of them must leave the VRPs
/// the other still asks for: [`StaticConfig::vrps`] is where the two
/// come to one.
#[derive(Default)]
pub struct StaticConfig {
    entries: BTreeMap<String, StaticPrefix>,
}

impl StaticConfig {
    /// Whether `path` is a node of the `rpki static` list.
    pub fn handles(path: &str) -> bool {
        path == STATIC
            || path
                .strip_prefix(STATIC)
                .is_some_and(|rest| rest.starts_with('/'))
    }

    /// The entry of `word`, made if it is not there: a line of a child
    /// node may come before its parent's.
    fn prefix_mut(&mut self, word: String, net: IpNet) -> &mut StaticPrefix {
        self.entries.entry(word).or_insert_with(|| StaticPrefix {
            net,
            origins: BTreeMap::new(),
        })
    }

    /// Take one configuration line: `Set` or `Delete` of a node of the
    /// list. A `Delete` of what is not there is not an error (deleting an
    /// entry sends a line for each node under it as well).
    pub fn exec(&mut self, path: &str, mut args: Args, op: ConfigOp) -> Result<()> {
        let set = match op {
            ConfigOp::Set => true,
            ConfigOp::Delete => false,
            _ => bail!("rpki static: neither a set nor a delete"),
        };
        let word = args.string().context("rpki static: missing prefix")?;
        let net: IpNet = word
            .parse()
            .ok()
            .with_context(|| format!("rpki static {word}: not a prefix"))?;
        if path == STATIC {
            if set {
                // The prefix alone authorizes nobody: it is there for
                // the origin AS lines that follow.
                self.prefix_mut(word, net);
            } else {
                self.entries.remove(&word);
            }
            return Ok(());
        }

        let as_word = args
            .string()
            .with_context(|| format!("rpki static {word}: missing origin AS"))?;
        let asn: u32 = as_word
            .parse()
            .ok()
            .with_context(|| format!("rpki static {word} origin-as {as_word}: not an AS number"))?;
        match path {
            ORIGIN_AS if set => {
                self.prefix_mut(word, net)
                    .origins
                    .entry(as_word)
                    .or_insert(Origin { asn, max_len: None });
            }
            ORIGIN_AS => {
                if let Some(prefix) = self.entries.get_mut(&word) {
                    prefix.origins.remove(&as_word);
                }
            }
            MAX_LENGTH => {
                let len_word = args.string().with_context(|| {
                    format!("rpki static {word} origin-as {as_word}: missing max-length")
                })?;
                let len: u8 = len_word.parse().ok().with_context(|| {
                    format!(
                        "rpki static {word} origin-as {as_word} max-length {len_word}: \
                         not a length"
                    )
                })?;
                if set {
                    self.prefix_mut(word, net)
                        .origins
                        .entry(as_word)
                        .or_insert(Origin { asn, max_len: None })
                        .max_len = Some((len_word, len));
                } else if let Some(origin) = self
                    .entries
                    .get_mut(&word)
                    .and_then(|prefix| prefix.origins.get_mut(&as_word))
                    && origin
                        .max_len
                        .as_ref()
                        .is_some_and(|(held, _)| *held == len_word)
                {
                    // Only the value this line names is taken back: when
                    // a max-length is changed, the `Set` of the new value
                    // may have come first.
                    origin.max_len = None;
                }
            }
            _ => bail!("rpki static: no handler for {path}"),
        }
        Ok(())
    }

    /// The VRPs the configured entries stand for, and a line for each
    /// entry that stands for none: a max-length outside the prefix's
    /// range. A commit refuses those (`config::check::rpki_static`), so
    /// one here got past that check.
    pub fn vrps(&self) -> (BTreeSet<Vrp>, Vec<String>) {
        let mut vrps = BTreeSet::new();
        let mut refused = Vec::new();
        for (word, prefix) in &self.entries {
            for (as_word, origin) in &prefix.origins {
                let max_len = origin
                    .max_len
                    .as_ref()
                    .map_or(prefix.net.prefix_len(), |(_, len)| *len);
                match Vrp::new(prefix.net, max_len, origin.asn) {
                    Some(vrp) => {
                        vrps.insert(vrp);
                    }
                    None => refused.push(format!(
                        "rpki static {word} origin-as {as_word} max-length {max_len}: \
                         max-length is outside {}..={}",
                        prefix.net.prefix_len(),
                        prefix.net.max_prefix_len()
                    )),
                }
            }
        }
        (vrps, refused)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    fn args(words: &[&str]) -> Args {
        Args(words.iter().map(|w| w.to_string()).collect::<VecDeque<_>>())
    }

    fn set(config: &mut StaticConfig, path: &str, words: &[&str]) {
        config.exec(path, args(words), ConfigOp::Set).unwrap();
    }

    fn del(config: &mut StaticConfig, path: &str, words: &[&str]) {
        config.exec(path, args(words), ConfigOp::Delete).unwrap();
    }

    fn listed(config: &StaticConfig) -> Vec<String> {
        let (vrps, refused) = config.vrps();
        assert_eq!(refused, Vec::<String>::new());
        vrps.iter()
            .map(|v| format!("{} {} {}", v.prefix, v.max_len, v.asn))
            .collect()
    }

    const NONE: [&str; 0] = [];

    #[test]
    fn the_paths_of_the_list_are_handled_and_no_others() {
        assert!(StaticConfig::handles("/rpki/static"));
        assert!(StaticConfig::handles("/rpki/static/origin-as"));
        assert!(StaticConfig::handles("/rpki/static/origin-as/max-length"));
        assert!(!StaticConfig::handles("/rpki"));
        assert!(!StaticConfig::handles("/rpki/cache"));
        assert!(!StaticConfig::handles("/rpki/statics"));
        assert!(!StaticConfig::handles("/router/static"));
    }

    /// A new entry as a commit sends it: the prefix, the origin AS, the
    /// max-length.
    #[test]
    fn an_entry_is_built_from_its_three_lines() {
        let mut c = StaticConfig::default();
        set(&mut c, STATIC, &["192.0.2.0/24"]);
        assert_eq!(listed(&c), NONE, "a prefix alone authorizes nobody");
        set(&mut c, ORIGIN_AS, &["192.0.2.0/24", "65001"]);
        // Without a max-length it is the prefix's own length.
        assert_eq!(listed(&c), ["192.0.2.0/24 24 65001"]);
        set(&mut c, MAX_LENGTH, &["192.0.2.0/24", "65001", "28"]);
        assert_eq!(listed(&c), ["192.0.2.0/24 28 65001"]);

        // Said again, nothing changes: the parents' lines do not reset
        // what is under them.
        set(&mut c, STATIC, &["192.0.2.0/24"]);
        set(&mut c, ORIGIN_AS, &["192.0.2.0/24", "65001"]);
        set(&mut c, MAX_LENGTH, &["192.0.2.0/24", "65001", "28"]);
        assert_eq!(listed(&c), ["192.0.2.0/24 28 65001"]);
    }

    /// The lines of one entry in any order give the same entry: a child
    /// line makes its parents.
    #[test]
    fn a_child_line_alone_makes_the_entry() {
        let mut c = StaticConfig::default();
        set(&mut c, MAX_LENGTH, &["2001:db8::/32", "65002", "48"]);
        set(&mut c, ORIGIN_AS, &["2001:db8::/32", "65002"]);
        set(&mut c, STATIC, &["2001:db8::/32"]);
        assert_eq!(listed(&c), ["2001:db8::/32 48 65002"]);
    }

    #[test]
    fn several_origins_and_as_zero() {
        let mut c = StaticConfig::default();
        set(&mut c, ORIGIN_AS, &["192.0.2.0/24", "65002"]);
        set(&mut c, ORIGIN_AS, &["192.0.2.0/24", "65001"]);
        set(&mut c, MAX_LENGTH, &["192.0.2.0/24", "65001", "24"]);
        set(&mut c, ORIGIN_AS, &["2001:db8:100::/40", "0"]);
        set(&mut c, ORIGIN_AS, &["10.0.0.0/8", "4200000000"]);
        assert_eq!(
            listed(&c),
            [
                "10.0.0.0/8 8 4200000000",
                "192.0.2.0/24 24 65001",
                "192.0.2.0/24 24 65002",
                "2001:db8:100::/40 40 0",
            ]
        );
    }

    /// A max-length changed in one commit is a `Delete` of the old value
    /// and a `Set` of the new, in either order.
    #[test]
    fn a_changed_max_length_takes_the_new_value_in_either_order() {
        for delete_first in [true, false] {
            let mut c = StaticConfig::default();
            set(&mut c, MAX_LENGTH, &["192.0.2.0/24", "65001", "25"]);
            if delete_first {
                del(&mut c, MAX_LENGTH, &["192.0.2.0/24", "65001", "25"]);
                assert_eq!(listed(&c), ["192.0.2.0/24 24 65001"]);
                set(&mut c, MAX_LENGTH, &["192.0.2.0/24", "65001", "28"]);
            } else {
                set(&mut c, MAX_LENGTH, &["192.0.2.0/24", "65001", "28"]);
                del(&mut c, MAX_LENGTH, &["192.0.2.0/24", "65001", "25"]);
            }
            assert_eq!(listed(&c), ["192.0.2.0/24 28 65001"], "{delete_first}");
        }
    }

    #[test]
    fn deleting_the_max_length_leaves_the_entry_at_its_prefix_length() {
        let mut c = StaticConfig::default();
        set(&mut c, MAX_LENGTH, &["192.0.2.0/24", "65001", "28"]);
        del(&mut c, MAX_LENGTH, &["192.0.2.0/24", "65001", "28"]);
        assert_eq!(listed(&c), ["192.0.2.0/24 24 65001"]);
        del(&mut c, MAX_LENGTH, &["192.0.2.0/24", "65001", "28"]);
        assert_eq!(listed(&c), ["192.0.2.0/24 24 65001"]);
    }

    /// Deleting an entry sends a `Delete` for each of its lines, parents
    /// first: the later ones find nothing, and must make nothing.
    #[test]
    fn deleting_an_origin_or_a_prefix_removes_what_is_under_it() {
        let mut c = StaticConfig::default();
        set(&mut c, MAX_LENGTH, &["192.0.2.0/24", "65001", "28"]);
        set(&mut c, ORIGIN_AS, &["192.0.2.0/24", "65002"]);
        set(&mut c, ORIGIN_AS, &["198.51.100.0/24", "65003"]);

        // One origin AS of two.
        del(&mut c, ORIGIN_AS, &["192.0.2.0/24", "65001"]);
        del(&mut c, MAX_LENGTH, &["192.0.2.0/24", "65001", "28"]);
        assert_eq!(
            listed(&c),
            ["192.0.2.0/24 24 65002", "198.51.100.0/24 24 65003"]
        );

        // The whole prefix.
        del(&mut c, STATIC, &["192.0.2.0/24"]);
        del(&mut c, ORIGIN_AS, &["192.0.2.0/24", "65002"]);
        assert_eq!(listed(&c), ["198.51.100.0/24 24 65003"]);
        assert_eq!(c.entries.len(), 1);

        // Nothing that was not there, and nothing made by asking.
        del(&mut c, STATIC, &["203.0.113.0/24"]);
        del(&mut c, ORIGIN_AS, &["203.0.113.0/24", "1"]);
        del(&mut c, MAX_LENGTH, &["203.0.113.0/24", "1", "24"]);
        del(&mut c, ORIGIN_AS, &["198.51.100.0/24", "65009"]);
        del(&mut c, MAX_LENGTH, &["198.51.100.0/24", "65009", "24"]);
        assert_eq!(listed(&c), ["198.51.100.0/24 24 65003"]);
        assert_eq!(c.entries.len(), 1);
        assert_eq!(c.entries["198.51.100.0/24"].origins.len(), 1);

        // A prefix left with no origin AS authorizes nobody.
        del(&mut c, ORIGIN_AS, &["198.51.100.0/24", "65003"]);
        assert_eq!(listed(&c), NONE);
        del(&mut c, STATIC, &["198.51.100.0/24"]);
        assert!(c.entries.is_empty());
    }

    /// A max-length outside the prefix's range stands for no VRP, and is
    /// said: the entry is not installed with another length.
    #[test]
    fn a_max_length_outside_the_range_is_refused_not_bent() {
        let mut c = StaticConfig::default();
        set(&mut c, MAX_LENGTH, &["192.0.2.0/24", "65001", "23"]);
        set(&mut c, MAX_LENGTH, &["192.0.2.0/24", "65002", "33"]);
        set(&mut c, MAX_LENGTH, &["192.0.2.0/24", "65003", "32"]);
        set(&mut c, MAX_LENGTH, &["2001:db8::/32", "65004", "129"]);
        let (vrps, refused) = c.vrps();
        let vrps: Vec<String> = vrps.iter().map(|v| v.asn.to_string()).collect();
        assert_eq!(vrps, ["65003"]);
        assert_eq!(
            refused,
            [
                "rpki static 192.0.2.0/24 origin-as 65001 max-length 23: \
                 max-length is outside 24..=32",
                "rpki static 192.0.2.0/24 origin-as 65002 max-length 33: \
                 max-length is outside 24..=32",
                "rpki static 2001:db8::/32 origin-as 65004 max-length 129: \
                 max-length is outside 32..=128",
            ]
        );
    }

    /// Two spellings of one prefix, or of one AS, are two entries of the
    /// list and one VRP — which stays while either entry asks for it.
    #[test]
    fn two_spellings_are_two_entries_and_one_vrp() {
        let mut c = StaticConfig::default();
        set(&mut c, ORIGIN_AS, &["2001:db8::/32", "65001"]);
        set(&mut c, ORIGIN_AS, &["2001:DB8::/32", "65001"]);
        set(&mut c, ORIGIN_AS, &["2001:0db8::/32", "065001"]);
        assert_eq!(c.entries.len(), 3);
        assert_eq!(listed(&c), ["2001:db8::/32 32 65001"]);

        del(&mut c, STATIC, &["2001:db8::/32"]);
        assert_eq!(listed(&c), ["2001:db8::/32 32 65001"]);
        del(&mut c, ORIGIN_AS, &["2001:DB8::/32", "65001"]);
        assert_eq!(listed(&c), ["2001:db8::/32 32 65001"]);
        // The AS as it was written names the entry, not its value.
        del(&mut c, ORIGIN_AS, &["2001:0db8::/32", "65001"]);
        assert_eq!(listed(&c), ["2001:db8::/32 32 65001"]);
        del(&mut c, ORIGIN_AS, &["2001:0db8::/32", "065001"]);
        assert_eq!(listed(&c), NONE);

        // Two spellings of one AS under one prefix, each with its own
        // max-length: two VRPs.
        let mut c = StaticConfig::default();
        set(&mut c, MAX_LENGTH, &["192.0.2.0/24", "65001", "25"]);
        set(&mut c, MAX_LENGTH, &["192.0.2.0/24", "065001", "26"]);
        assert_eq!(
            listed(&c),
            ["192.0.2.0/24 25 65001", "192.0.2.0/24 26 65001"]
        );
    }

    /// The max-length a `Delete` takes back is the one it names as it was
    /// written: `028` set after `28` is not undone by the delete of `28`.
    #[test]
    fn a_respelled_max_length_survives_the_delete_of_the_old_spelling() {
        let mut c = StaticConfig::default();
        set(&mut c, MAX_LENGTH, &["192.0.2.0/24", "65001", "28"]);
        set(&mut c, MAX_LENGTH, &["192.0.2.0/24", "65001", "028"]);
        del(&mut c, MAX_LENGTH, &["192.0.2.0/24", "65001", "28"]);
        assert_eq!(listed(&c), ["192.0.2.0/24 28 65001"]);
        del(&mut c, MAX_LENGTH, &["192.0.2.0/24", "65001", "028"]);
        assert_eq!(listed(&c), ["192.0.2.0/24 24 65001"]);
    }

    /// A prefix written with host bits is the VRP of its network. (A
    /// commit refuses the spelling; this is what the table would hold.)
    #[test]
    fn host_bits_are_cleared_in_the_vrp() {
        let mut c = StaticConfig::default();
        set(&mut c, ORIGIN_AS, &["192.0.2.9/24", "65001"]);
        assert_eq!(listed(&c), ["192.0.2.0/24 24 65001"]);
    }

    #[test]
    fn a_line_without_its_arguments_is_an_error_and_changes_nothing() {
        let mut c = StaticConfig::default();
        let bad: [(&str, &[&str]); 9] = [
            (STATIC, &[]),
            (STATIC, &["nonsense"]),
            (ORIGIN_AS, &["192.0.2.0/24"]),
            (ORIGIN_AS, &["192.0.2.0/24", "x"]),
            (ORIGIN_AS, &["192.0.2.0/24", "4294967296"]),
            (MAX_LENGTH, &["192.0.2.0/24", "1"]),
            (MAX_LENGTH, &["192.0.2.0/24", "1", "x"]),
            (MAX_LENGTH, &["192.0.2.0/24", "1", "256"]),
            ("/rpki/static/nope", &["192.0.2.0/24", "1"]),
        ];
        for (path, words) in bad {
            for op in [ConfigOp::Set, ConfigOp::Delete] {
                assert!(c.exec(path, args(words), op).is_err(), "{path} {words:?}");
            }
        }
        // Neither a `Set` nor a `Delete`: not a line of the list.
        assert!(
            c.exec(STATIC, args(&["192.0.2.0/24"]), ConfigOp::CommitEnd)
                .is_err()
        );
        assert!(c.entries.is_empty());

        let err = c
            .exec(MAX_LENGTH, args(&["192.0.2.0/24", "1", "x"]), ConfigOp::Set)
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "rpki static 192.0.2.0/24 origin-as 1 max-length x: not a length"
        );
    }
}
