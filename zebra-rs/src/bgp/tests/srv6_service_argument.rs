//! RFC 9252 §3.2.1: the Argument Length is 0 on an SRv6 service SID whose
//! behavior takes no argument. Under a REPLACE-C-SID locator, whose End and
//! End.X SIDs have one, zebra-rs sent the length of the locator with every
//! service SID.
use super::vrf_rt_change_review_tests::{fresh_bgp_and_rib, instance, vrf_created};
use bgp_packet::*;

/// The behavior and the argument length of the only SID of `ps`, which a
/// receiver takes as valid.
fn sent(ps: &PrefixSid) -> (u16, u8) {
    let (PrefixSidTlv::Srv6L3Service(svc) | PrefixSidTlv::Srv6L2Service(svc)) = &ps.tlvs[0] else {
        panic!("no SRv6 service: {ps:?}");
    };
    assert!(!ps.has_invalid_srv6_sid(Srv6LabelBits { l2: 24, l3: 20 }));
    let info = &svc.sids[0];
    (info.behavior, info.structure.unwrap().argument_len)
}

#[tokio::test]
async fn a_service_sid_has_no_argument_with_any_locator() {
    use crate::rib::LocatorBehavior::{Replace, Usid};
    for behavior in [None, Some(Usid), Some(Replace)] {
        for transpose in [true, false] {
            let (mut bgp, _asked) = fresh_bgp_and_rib();
            bgp.srv6_transposition = transpose;
            bgp.srv6_locator_name = Some("LOC1".to_string());
            let locator = crate::rib::Locator {
                prefix: Some("2001:db8:1:1::/64".parse().unwrap()),
                behavior: behavior.clone(),
                ..Default::default()
            };
            bgp.process_sr_rx(crate::rib::RibSrRx::Locator {
                name: "LOC1".to_string(),
                locator: Some(locator),
            });
            instance(&mut bgp, "red", "65000:2", true);
            vrf_created(&mut bgp, "red", 10, 7);
            bgp.set_srv6_ipv6_unicast(true);

            // L3VPN, IPv6 unicast, a MUP segment.
            let mut vpn = BgpAttr::default();
            bgp.srv6_export_nexthop("red", &mut vpn).expect("SRv6 VRF");
            let prefix = bgp_packet::MupPrefix::Dsd {
                address: "10.0.0.9".parse().unwrap(),
            };
            assert!(bgp.mup_export("red".to_string(), prefix, None, BgpAttr::default()));
            let mup = bgp.local_rib.mup.values().flat_map(|t| t.cands.values());
            let mup = mup.flatten().next().unwrap().attr.clone();
            // EVPN.
            let dt2u = bgp.vni_dt2u_prefix_sid(100).unwrap().0;
            let dt2m = bgp.vni_dt2m_prefix_sid(100, true).unwrap().0;
            let dx2 = bgp.vpws_dx2_prefix_sid("w1").unwrap().0;
            let v6 = &bgp.srv6_ipv6_export.as_ref().unwrap().prefix_sid;

            for (ps, sid) in [
                (vpn.prefix_sid.as_ref().unwrap(), SRV6_BEHAVIOR_END_DT46),
                (v6, SRV6_BEHAVIOR_END_DT6),
                (mup.prefix_sid.as_ref().unwrap(), SRV6_BEHAVIOR_END_DT46),
                (&dt2u, SRV6_BEHAVIOR_END_DT2U),
                (&dt2m, SRV6_BEHAVIOR_END_DT2M),
                (&dx2, SRV6_BEHAVIOR_END_DX2),
            ] {
                assert_eq!(sent(ps), (sid, 0), "{behavior:?} {transpose}");
            }

            // The E-Tree leaf argument is a real one.
            bgp.etree_dt2m_arg_vnis.insert(200);
            let leaf = bgp.vni_dt2m_prefix_sid(200, true).unwrap().0;
            assert_eq!(sent(&leaf), (SRV6_BEHAVIOR_END_DT2M, 16), "{behavior:?}");
        }
    }
}
