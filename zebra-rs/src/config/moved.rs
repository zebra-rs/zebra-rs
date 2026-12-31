//! Settings that have another place in the configuration than they had in
//! an earlier release, and are still taken at the old one.
//!
//! The schema has the old place too, so that every format of a config
//! document is read there. A setting is put at the new place as it enters
//! the candidate: the configuration has it there alone, whichever way it was
//! written, and so have `show running-config`, `save` and the callbacks.
//!
//! The one there is: `router bgp vrf <name> evpn` is
//! `router bgp vrf <name> afi-safi evpn`.

use std::borrow::Cow;

use super::vty::CommandPath;

/// The path of a `set`, at the place the setting has now.
pub(super) fn set_paths(mut paths: Vec<CommandPath>) -> Vec<CommandPath> {
    let names: Vec<&str> = paths.iter().map(|path| path.name.as_str()).collect();
    let ["router", "bgp", "vrf", vrf, "evpn", ..] = names[..] else {
        return paths;
    };
    tracing::warn!(
        "`router bgp vrf {vrf} evpn` is deprecated: \
         it is taken as `router bgp vrf {vrf} afi-safi evpn`"
    );
    // A container, as `evpn` is.
    let afi_safi = CommandPath {
        name: "afi-safi".to_string(),
        ..paths[4].clone()
    };
    paths.insert(4, afi_safi);
    paths
}

/// A `delete` line that names the old place names the new one. The words of
/// a `delete` are looked up in the configuration, which has nothing at the
/// old place, so this is done before the line is parsed. The words of the
/// path have to be spelled out.
pub(super) fn delete_command(input: &str) -> Cow<'_, str> {
    let words: Vec<&str> = input.split_whitespace().collect();
    match &words[..] {
        ["delete", "router", "bgp", "vrf", vrf, rest @ ..] if rest.first() == Some(&"evpn") => {
            Cow::Owned(format!(
                "delete router bgp vrf {vrf} afi-safi {}",
                rest.join(" ")
            ))
        }
        _ => Cow::Borrowed(input),
    }
}

#[cfg(test)]
#[path = "tests/moved.rs"]
mod moved_tests;
