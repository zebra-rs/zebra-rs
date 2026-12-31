//! `network <prefix> wait-for <family>`.
use super::addpath_nht_review_tests::{add_peer, fresh_bgp};
use super::*;
use crate::bgp::network_wait::{
    WITHOUT_END_OF_RIB, config_network, config_network_wait_for, show_bgp_network,
};
use crate::bgp::peer::{Event, State};
use crate::config::{Args, ConfigOp, ConfigRequest};
use bgp_packet::{Afi, AfiSafi, MpUnreachAttr, Safi, UpdatePacket};
use std::time::{Duration, Instant};

const EVPN: AfiSafi = AfiSafi {
    afi: Afi::L2vpn,
    safi: Safi::Evpn,
};
const V6U: AfiSafi = AfiSafi {
    afi: Afi::Ip6,
    safi: Safi::Unicast,
};
const LOCATOR: &str = "fd00:dc1:b::/48";
const PLAIN: &str = "2001:db8::/32";

fn args(words: &[&str]) -> Args {
    Args(words.iter().map(|w| w.to_string()).collect())
}

fn set_network(bgp: &mut Bgp, prefix: &str) {
    config_network(bgp, args(&["ipv6", prefix]), ConfigOp::Set).unwrap();
}

fn set_wait(bgp: &mut Bgp, prefix: &str, family: &str) -> Option<()> {
    config_network_wait_for(bgp, args(&["ipv6", prefix, family]), ConfigOp::Set)
}

fn commit(bgp: &mut Bgp, statements: impl FnOnce(&mut Bgp)) {
    bgp.process_cm_msg(ConfigRequest::new(vec![], ConfigOp::CommitStart));
    statements(bgp);
    bgp.process_cm_msg(ConfigRequest::new(vec![], ConfigOp::CommitEnd));
}

/// In the Loc-RIB, whatever the bookkeeping here says.
fn originated(bgp: &mut Bgp, prefix: &str) -> bool {
    let prefix = prefix.parse().unwrap();
    !bgp.shard.select_best_path_v6(prefix).is_empty()
}

fn waiting_bgp() -> Bgp {
    let mut bgp = fresh_bgp();
    commit(&mut bgp, |bgp| {
        set_network(bgp, PLAIN);
        set_network(bgp, LOCATOR);
        set_wait(bgp, LOCATOR, "evpn").unwrap();
        assert!(!originated(bgp, LOCATOR), "not between the two statements");
    });
    bgp
}

fn peer(bgp: &mut Bgp, addr: &str, families: &[AfiSafi]) -> usize {
    let (ident, rx) = add_peer(bgp, addr, 65004, families, &[]);
    Box::leak(Box::new(rx));
    bgp.peers.get_mut_by_idx(ident).unwrap().instant = Some(Instant::now());
    ident
}

fn end_of_rib(bgp: &mut Bgp, ident: usize, marker: MpUnreachAttr) {
    let mut packet = UpdatePacket::new();
    packet.mp_withdraw = Some(marker);
    bgp.process_msg(Message::Event(ident, Event::UpdateMsg(packet)));
}

fn shown(bgp: &Bgp) -> String {
    show_bgp_network(bgp, args(&[]), false).unwrap()
}

#[tokio::test]
async fn the_end_of_rib_of_the_family_announces_and_the_last_session_withdraws() {
    let mut bgp = waiting_bgp();
    assert!(
        originated(&mut bgp, PLAIN),
        "a network that waits for nothing"
    );
    assert!(!originated(&mut bgp, LOCATOR));
    assert!(shown(&bgp).contains("withheld: no evpn session is up"));

    let a = peer(&mut bgp, "10.0.0.4", &[EVPN, V6U]);
    let b = peer(&mut bgp, "10.0.0.5", &[EVPN, V6U]);
    end_of_rib(&mut bgp, a, MpUnreachAttr::Ipv6Eor);
    assert!(
        !originated(&mut bgp, LOCATOR),
        "End-of-RIB of another family"
    );
    assert!(shown(&bgp).contains("withheld: waiting for the evpn routes"));

    end_of_rib(&mut bgp, a, MpUnreachAttr::EvpnEor);
    assert!(originated(&mut bgp, LOCATOR), "one session is enough");

    end_of_rib(&mut bgp, b, MpUnreachAttr::EvpnEor);
    bgp.process_msg(Message::Event(a, Event::Stop));
    assert!(originated(&mut bgp, LOCATOR), "the other session has them");
    bgp.process_msg(Message::Event(b, Event::Stop));
    assert!(!originated(&mut bgp, LOCATOR));
    assert!(originated(&mut bgp, PLAIN));
}

/// A session that is up again has not delivered its routes again.
#[tokio::test]
async fn an_end_of_rib_counts_for_its_session_alone() {
    let mut bgp = waiting_bgp();
    let a = peer(&mut bgp, "10.0.0.4", &[EVPN]);
    end_of_rib(&mut bgp, a, MpUnreachAttr::EvpnEor);
    assert!(originated(&mut bgp, LOCATOR));
    bgp.process_msg(Message::Event(a, Event::Stop));
    assert!(!originated(&mut bgp, LOCATOR));

    let peer = bgp.peers.get_mut_by_idx(a).unwrap();
    peer.state = State::OpenConfirm;
    peer.primary_conn_id = Some(7);
    let family = peer
        .cap_map
        .entries
        .entry(bgp_packet::CapMultiProtocol::new(&EVPN.afi, &EVPN.safi))
        .or_default();
    (family.send, family.recv) = (true, true);
    bgp.process_msg(Message::Event(a, Event::KeepAliveMsg(7)));
    assert!(bgp.peers.get_by_idx(a).unwrap().state.is_established());
    assert!(!originated(&mut bgp, LOCATOR));
    end_of_rib(&mut bgp, a, MpUnreachAttr::EvpnEor);
    assert!(originated(&mut bgp, LOCATOR));
}

#[tokio::test]
async fn a_session_without_end_of_rib_counts_after_a_while() {
    let mut bgp = waiting_bgp();
    let a = peer(&mut bgp, "10.0.0.4", &[EVPN]);
    bgp.networks_reconcile();
    assert!(!originated(&mut bgp, LOCATOR));
    let due = bgp.networks.wake.expect("a wake-up is due");

    bgp.networks_wake(due - Duration::from_secs(1));
    assert!(!originated(&mut bgp, LOCATOR), "not the wake-up asked for");
    bgp.peers.get_mut_by_idx(a).unwrap().instant = Instant::now().checked_sub(WITHOUT_END_OF_RIB);
    commit(&mut bgp, |bgp| {
        bgp.networks_wake(due);
        assert!(!originated(bgp, LOCATOR), "a commit is left to its end");
    });
    assert!(originated(&mut bgp, LOCATOR));
}

#[tokio::test]
async fn a_session_without_the_family_does_not_count() {
    let mut bgp = waiting_bgp();
    let a = peer(&mut bgp, "10.0.0.4", &[V6U]);
    bgp.peers.get_mut_by_idx(a).unwrap().instant = Instant::now().checked_sub(WITHOUT_END_OF_RIB);
    bgp.networks_reconcile();
    assert!(!originated(&mut bgp, LOCATOR));
}

#[tokio::test]
async fn the_setting_on_a_network_that_is_announced() {
    let mut bgp = waiting_bgp();
    commit(&mut bgp, |bgp| {
        set_wait(bgp, PLAIN, "vpnv4").unwrap();
    });
    assert!(!originated(&mut bgp, PLAIN), "held back from now on");
    commit(&mut bgp, |bgp| {
        config_network_wait_for(bgp, args(&["ipv6", PLAIN]), ConfigOp::Delete).unwrap();
    });
    assert!(originated(&mut bgp, PLAIN), "waits for nothing again");
    commit(&mut bgp, |bgp| {
        config_network(bgp, args(&["ipv6", PLAIN]), ConfigOp::Delete).unwrap();
    });
    assert!(!originated(&mut bgp, PLAIN));
    assert!(!shown(&bgp).contains(PLAIN));
}

#[tokio::test]
async fn a_prefix_or_a_family_that_does_not_fit_is_refused() {
    let mut bgp = fresh_bgp();
    let v4_in_v6 = args(&["ipv6", "10.0.0.0/8"]);
    assert!(config_network(&mut bgp, v4_in_v6, ConfigOp::Set).is_none());
    assert!(set_wait(&mut bgp, LOCATOR, "ipv4").is_none());
    assert!(bgp.networks.configured.is_empty());
}
