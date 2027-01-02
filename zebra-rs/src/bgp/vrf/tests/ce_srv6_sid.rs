//! The SRv6 service SID on a route from a neighbor of a VRF (a CE) is not
//! where this PE sends the traffic for it, unless the neighbor is
//! configured for SRv6: the CE would choose any SID of the provider's
//! network, that of another VPN too.

use std::net::Ipv6Addr;

use bgp_packet::{
    Afi, AfiSafi, BgpNexthop, Ipv4Nlri, Ipv6Nlri, MpReachAttr, PrefixSidTlv,
    SRV6_BEHAVIOR_END_DT46, Safi, UpdatePacket,
};

use super::ce_import_fallback_tests::{Fib, Vrf, attr};
use crate::bgp::Message;
use crate::bgp::peer::{AfiSafiEncapType, Event, State};
use crate::bgp::vrf::msg::BgpVrfMsg;

const CE: &str = "10.0.0.2";
const CE6: &str = "2001:db8:ffff::2";
const P4: &str = "192.0.2.0/24";
const P6: &str = "2001:db8:1::/48";
/// The SID of a VPN at another PE.
const SID: &str = "fcbb:bbbb:2:40::";

fn sid() -> Ipv6Addr {
    SID.parse().unwrap()
}

/// The CE announces `P4` and `P6`, with the SID and, beside it, `other`.
fn announce(vrf: &mut Vrf, other: Option<PrefixSidTlv>) {
    let mut attr = attr("65002");
    attr.nexthop = Some(BgpNexthop::Ipv4(CE.parse().unwrap()));
    let mut ps = crate::bgp::inst::srv6_l3_service_prefix_sid(sid(), None, SRV6_BEHAVIOR_END_DT46);
    ps.tlvs.extend(other);
    attr.prefix_sid = Some(ps);
    let mut packet = UpdatePacket::new();
    packet.ipv4_update.push(Ipv4Nlri {
        id: 0,
        prefix: P4.parse().unwrap(),
    });
    packet.mp_update = Some(MpReachAttr::Ipv6 {
        snpa: 0,
        nhop: CE6.parse().unwrap(),
        updates: vec![Ipv6Nlri {
            id: 0,
            prefix: P6.parse().unwrap(),
        }],
    });
    packet.bgp_attr = Some(attr);
    vrf.receive_from_ce(packet);
}

fn encapsulation_type(vrf: &mut Vrf, encap: AfiSafiEncapType) {
    let ce = vrf.ce;
    let peer = vrf.vrf.peers.get_mut_by_idx(ce).unwrap();
    peer.config
        .sub
        .entry(AfiSafi::new(Afi::Ip6, Safi::Unicast))
        .or_default()
        .encapsulation_type = Some(encap);
}

/// The attribute the VRF keeps with the CE's route to `P6`.
fn kept(vrf: &Vrf) -> std::sync::Arc<bgp_packet::BgpAttr> {
    let paths = vrf.vrf.shard.v6.0.get(&P6.parse().unwrap()).unwrap();
    paths[0].attr.clone()
}

#[test]
fn a_customers_sid_is_ignored_and_its_route_is_not() {
    let mut vrf = Vrf::new();
    announce(&mut vrf, None);
    assert_eq!(vrf.fib(P6), Fib::Via(CE6.parse().unwrap(), vec![]));
    assert_eq!(vrf.fib(P4), Fib::Via(CE.parse().unwrap(), vec![]));
    assert!(kept(&vrf).prefix_sid.is_none());
}

/// The rest of the attribute is not about SRv6.
#[test]
fn the_other_parts_of_the_prefix_sid_stay() {
    let mut vrf = Vrf::new();
    let index = PrefixSidTlv::LabelIndex {
        flags: 0,
        label_index: 7,
    };
    announce(&mut vrf, Some(index.clone()));
    assert_eq!(vrf.fib(P6), Fib::Via(CE6.parse().unwrap(), vec![]));
    assert_eq!(kept(&vrf).prefix_sid.as_ref().unwrap().tlvs, [index]);
}

#[test]
fn a_neighbor_configured_for_srv6_is_sent_to_by_its_sid() {
    for encap in [AfiSafiEncapType::Srv6, AfiSafiEncapType::Srv6Relax] {
        let mut vrf = Vrf::new();
        encapsulation_type(&mut vrf, encap);
        announce(&mut vrf, None);
        assert_eq!(vrf.fib(P6), Fib::Srv6(vec![sid()]), "{encap:?}");
    }
}

/// Whether the CE's session is reset by a commit that gives it `encap`.
fn resets(vrf: &mut Vrf, encap: Option<AfiSafiEncapType>) -> bool {
    let addr = CE.parse().unwrap();
    let neighbor = crate::bgp::vrf_config::BgpVrfNeighborConfig {
        remote_as: Some(65002),
        ..Default::default()
    };
    let (remote_as, mut config, knobs) = crate::bgp::vrf::spawn::resolve_vrf_peer_config(
        &addr,
        &neighbor,
        &std::collections::BTreeMap::new(),
    )
    .unwrap();
    let v6 = AfiSafi::new(Afi::Ip6, Safi::Unicast);
    config.mp.set(v6, true);
    config.sub.entry(v6).or_default().encapsulation_type = encap;
    vrf.vrf.peers.get_mut_by_idx(vrf.ce).unwrap().state = State::Established;
    while vrf.vrf.rx.try_recv().is_ok() {}
    vrf.vrf.process_global_msg(BgpVrfMsg::ReconfigurePeer {
        addr,
        remote_as,
        config: Box::new(config),
        knobs: Box::new(knobs),
        policy_refs: Default::default(),
    });
    let mut stopped = false;
    while let Ok(msg) = vrf.vrf.rx.try_recv() {
        stopped |= matches!(msg, Message::Event(i, Event::Stop) if i == vrf.ce);
    }
    stopped
}

/// The SIDs received so far were kept, or removed, by the setting of that
/// time: the neighbor has to send its routes again.
#[tokio::test]
async fn a_change_of_the_setting_resets_the_session() {
    let mut vrf = Vrf::new();
    resets(&mut vrf, None);
    assert!(!resets(&mut vrf, None));
    assert!(resets(&mut vrf, Some(AfiSafiEncapType::Srv6Relax)));
    assert!(!resets(&mut vrf, Some(AfiSafiEncapType::Srv6Relax)));
    assert!(resets(&mut vrf, None), "no longer configured for SRv6");
}
