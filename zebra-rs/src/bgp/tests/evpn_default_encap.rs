//! `neighbor X afi-safi evpn default-encapsulation`.

use super::neighbor_group_wiring_tests::{arg_words, drain_stop_events, fresh_bgp};
use super::*;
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
