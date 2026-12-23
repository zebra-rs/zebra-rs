//! `neighbor X afi-safi evpn default-encapsulation`, and a neighbor-group's.

use super::neighbor_group_wiring_tests::{arg_words, drain_stop_events, fresh_bgp};
use super::*;
use crate::bgp::neighbor_group::{
    config_neighbor_group, config_neighbor_group_afi_safi,
    config_neighbor_group_afi_safi_default_encapsulation as config_group,
    config_neighbor_group_afi_safi_enabled,
};
use crate::bgp::peer::{State, reader_parse_option};

const PEER: &str = "10.0.0.1";

fn default_vxlan(bgp: &Bgp) -> bool {
    let peer = bgp.peers.get(&PEER.parse().unwrap()).unwrap();
    reader_parse_option(peer).evpn_default_vxlan
}

/// The reader of the next session has the option, and a session whose reader
/// has another value is reset. `mpls` is the default: setting it is no change.
#[tokio::test]
async fn a_change_reaches_the_reader_and_resets_the_session() {
    for (state, resets) in [(State::Active, false), (State::Established, true)] {
        let mut bgp = fresh_bgp();
        config_peer(&mut bgp, arg_words(&[PEER]), ConfigOp::Set).unwrap();
        let peer = bgp.peers.get_mut(&PEER.parse().unwrap()).unwrap();
        peer.state = state;
        let ident = peer.ident;
        let _ = drain_stop_events(&mut bgp);

        for (family, value, op, vxlan, changes) in [
            ("evpn", "mpls", ConfigOp::Set, false, false),
            ("ipv4", "vxlan", ConfigOp::Set, false, false),
            ("evpn", "vxlan", ConfigOp::Set, true, true),
            ("evpn", "vxlan", ConfigOp::Set, true, false),
            ("evpn", "vxlan", ConfigOp::Delete, false, true),
        ] {
            let what = format!("{state:?}: {op:?} {family} {value}");
            config_default_encapsulation(&mut bgp, arg_words(&[PEER, family, value]), op).unwrap();
            assert_eq!(default_vxlan(&bgp), vxlan, "{what}");
            assert_eq!(
                drain_stop_events(&mut bgp).contains(&ident),
                changes && resets,
                "{what}"
            );
        }
    }
}

type Callback = fn(&mut Bgp, Args, ConfigOp) -> Option<()>;

/// An Established member of group G, or of none.
fn established_member(group: bool) -> (Bgp, usize) {
    let mut bgp = fresh_bgp();
    config_neighbor_group(&mut bgp, arg_words(&["G"]), ConfigOp::Set).unwrap();
    config_peer(&mut bgp, arg_words(&[PEER]), ConfigOp::Set).unwrap();
    if group {
        config_peer_neighbor_group(&mut bgp, arg_words(&[PEER, "G"]), ConfigOp::Set).unwrap();
    }
    let peer = bgp.peers.get_mut(&PEER.parse().unwrap()).unwrap();
    peer.state = State::Established;
    let ident = peer.ident;
    let _ = drain_stop_events(&mut bgp);
    (bgp, ident)
}

/// Run each step: the callback, its words, the operation, and whether the
/// member then reads as VXLAN. The session is reset when that changes, and
/// only then.
fn run(bgp: &mut Bgp, ident: usize, steps: &[(Callback, &[&str], ConfigOp, bool)]) {
    for (callback, words, op, vxlan) in steps {
        let before = default_vxlan(bgp);
        callback(bgp, arg_words(words), *op).unwrap();
        assert_eq!(default_vxlan(bgp), *vxlan, "{op:?} {words:?}");
        assert_eq!(
            drain_stop_events(bgp).contains(&ident),
            before != *vxlan,
            "{op:?} {words:?}: reset"
        );
    }
}

#[tokio::test]
async fn a_member_takes_the_groups_value_unless_it_has_its_own() {
    use ConfigOp::{Delete, Set};
    let own = config_default_encapsulation as Callback;
    let (mut bgp, ident) = established_member(true);
    run(
        &mut bgp,
        ident,
        &[
            (config_group, &["G", "ipv4", "vxlan"], Set, false),
            (config_group, &["G", "evpn", "vxlan"], Set, true),
            (own, &[PEER, "evpn", "vxlan"], Set, true),
            (own, &[PEER, "evpn", "mpls"], Set, false),
            (own, &[PEER, "evpn", "mpls"], Delete, true),
            (config_group, &["G", "evpn", "vxlan"], Delete, false),
        ],
    );
}

/// A neighbor that joins, leaves, or loses its group gets the value that
/// then applies.
#[tokio::test]
async fn joining_and_leaving_a_group_changes_the_value() {
    use ConfigOp::{Delete, Set};
    let attach = config_peer_neighbor_group as Callback;
    let (mut bgp, ident) = established_member(false);
    run(
        &mut bgp,
        ident,
        &[
            (config_group, &["G", "evpn", "vxlan"], Set, false),
            (attach, &[PEER, "G"], Set, true),
            (attach, &[PEER, "G"], Delete, false),
            (attach, &[PEER, "G"], Set, true),
            (config_neighbor_group, &["G"], Delete, false),
        ],
    );
}

/// Changing `enabled` is a Delete and then a Set of that leaf, with the
/// group's other leaves not in the diff: they have to stay. Deleting the
/// family entry takes them away.
#[tokio::test]
async fn the_groups_value_outlives_a_change_of_enabled() {
    use ConfigOp::{Delete, Set};
    let enabled = config_neighbor_group_afi_safi_enabled as Callback;
    let (mut bgp, _) = established_member(true);
    for (callback, words, op, vxlan) in [
        (enabled, &["G", "evpn", "false"][..], Set, false),
        (config_group, &["G", "evpn", "vxlan"], Set, true),
        (enabled, &["G", "evpn", "false"], Delete, true),
        (enabled, &["G", "evpn", "true"], Set, true),
        (
            config_neighbor_group_afi_safi,
            &["G", "evpn"],
            Delete,
            false,
        ),
    ] {
        callback(&mut bgp, arg_words(words), op).unwrap();
        assert_eq!(default_vxlan(&bgp), vxlan, "{op:?} {words:?}");
    }
}
